// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package gpu

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
)

// The VM report of these tests is an SEV-SNP ATTESTATION_REPORT signed at
// test time by a VCEK under a test AMD ARK and ASK, carrying the recorded
// H100 report's nonce, and verified by vmevidence.Verifier: its signature,
// its chain to a vm-vendor root of the trust-root store and its nonce. The
// offsets are the SEV-SNP firmware ABI's, as pkg/attestation/vmevidence's
// tests write them.
const (
	tsnpReportSize     = 0x4A0
	tsnpOffVersion     = 0x00
	tsnpOffGuestSVN    = 0x04
	tsnpOffSigAlgo     = 0x34
	tsnpOffFlags       = 0x48
	tsnpOffReportData  = 0x50
	tsnpOffMeasurement = 0x90
	tsnpOffReportedTCB = 0x180
	tsnpOffCPUIDFamily = 0x188
	tsnpOffChipID      = 0x1A0
	tsnpOffSignature   = 0x2A0
	tsnpSigComponent   = 72
	tsnpP384Size       = 48

	tsnpTCBBoot  = 3
	tsnpTCBTee   = 0
	tsnpTCBSnp   = 20
	tsnpTCBUcode = 209
)

// snpVM is a test AMD chain (ARK, ASK, VCEK) and the VCEK's key.
type snpVM struct {
	ark, ask, vcek *x509.Certificate
	vcekKey        *ecdsa.PrivateKey
	chipID         [64]byte
}

func newSNPVM(t *testing.T) *snpVM {
	t.Helper()
	arkKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate ARK key: %v", err)
	}
	askKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate ASK key: %v", err)
	}
	vcekKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate VCEK key: %v", err)
	}
	now := time.Now()
	amd := []string{"Advanced Micro Devices"}
	arkTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ARK-Milan", Organization: amd},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	ark := issue(t, arkTmpl, arkTmpl, &arkKey.PublicKey, arkKey)
	askTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "SEV-Milan", Organization: amd},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	ask := issue(t, askTmpl, ark, &askKey.PublicKey, arkKey)
	var chip [64]byte
	for i := range chip {
		chip[i] = byte(0xC0 + i)
	}
	spl := func(arc int, v int) pkix.Extension {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatalf("marshal SPL: %v", err)
		}
		return pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, arc}, Value: der}
	}
	vcekTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "SEV-VCEK", Organization: amd},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
		ExtraExtensions: []pkix.Extension{
			spl(1, tsnpTCBBoot), spl(2, tsnpTCBTee), spl(3, tsnpTCBSnp), spl(8, tsnpTCBUcode),
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 4}, Value: append([]byte(nil), chip[:]...)},
		},
	}
	vcek := issue(t, vcekTmpl, ask, &vcekKey.PublicKey, askKey)
	return &snpVM{ark: ark, ask: ask, vcek: vcek, vcekKey: vcekKey, chipID: chip}
}

func issue(t *testing.T, tmpl, parent *x509.Certificate, pub, priv any) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	if err != nil {
		t.Fatalf("create certificate %q: %v", tmpl.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate %q: %v", tmpl.Subject.CommonName, err)
	}
	return cert
}

// report is a version 3 SNP report over the nonce, signed by the VCEK.
func (s *snpVM) report(t *testing.T, nonce []byte) VMReport {
	t.Helper()
	r := make([]byte, tsnpReportSize)
	binary.LittleEndian.PutUint32(r[tsnpOffVersion:], 3)
	binary.LittleEndian.PutUint32(r[tsnpOffGuestSVN:], 1)
	binary.LittleEndian.PutUint32(r[tsnpOffSigAlgo:], 1)
	binary.LittleEndian.PutUint32(r[tsnpOffFlags:], 0) // signed by the VCEK
	copy(r[tsnpOffReportData:tsnpOffReportData+64], nonce)
	for i := 0; i < tsnpP384Size; i++ {
		r[tsnpOffMeasurement+i] = byte(0x40 + i)
	}
	tcb := uint64(tsnpTCBBoot) | uint64(tsnpTCBTee)<<8 | uint64(tsnpTCBSnp)<<48 | uint64(tsnpTCBUcode)<<56
	binary.LittleEndian.PutUint64(r[tsnpOffReportedTCB:], tcb)
	r[tsnpOffCPUIDFamily] = 0x19
	copy(r[tsnpOffChipID:tsnpOffChipID+64], s.chipID[:])
	digest := sha512.Sum384(r[:tsnpOffSignature])
	sr, ss, err := ecdsa.Sign(rand.Reader, s.vcekKey, digest[:])
	if err != nil {
		t.Fatalf("sign SNP report: %v", err)
	}
	putLittleEndian(r[tsnpOffSignature:tsnpOffSignature+tsnpSigComponent], sr)
	putLittleEndian(r[tsnpOffSignature+tsnpSigComponent:tsnpOffSignature+2*tsnpSigComponent], ss)
	return VMReport{Format: VMFormatSEVSNPReport, Data: r}
}

func putLittleEndian(dst []byte, v *big.Int) {
	be := v.FillBytes(make([]byte, tsnpP384Size))
	for i := range be {
		dst[i] = be[len(be)-1-i]
	}
}

// vmVendorRoots is a trust-root store holding the given vm-vendor roots.
type vmVendorRoots []*x509.Certificate

func (r vmVendorRoots) CertificatesByPurpose(p truststore.CertPurpose) ([]*x509.Certificate, error) {
	if p != truststore.PurposeVMVendor {
		return nil, nil
	}
	return append([]*x509.Certificate(nil), r...), nil
}

// vmVerifier is the Options.VerifyVMReport of a verifier that checks the VM
// report with vmevidence.Verifier against the store's vm-vendor roots, over
// the 64-byte report data the verifier expects (boundReportData of its own nonce
// and the GPU report) and the VM's certificate chain. It counts calls.
func vmVerifier(t *testing.T, roots vmVendorRoots, chain [][]byte, reportData [2 * NonceSize]byte, asked *int) func(VMReport) error {
	t.Helper()
	v, err := vmevidence.NewVerifier(roots)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return func(vm VMReport) error {
		*asked++
		_, err := v.Verify(context.Background(), enclave.Evidence{Format: vm.Format, Data: vm.Data}, chain, reportData[:])
		return err
	}
}

// recordedEvidenceDigest is the evidence digest of the recorded H100 report
// and chain under the encoding the package documentation defines, computed
// independently of this package: a guest implementing the documented
// encoding produces these bytes (#3133).
const recordedEvidenceDigest = "f013e386d160c95c74880ffac902bd556fa541cc14b466e9f3a12be84b77136a"

// recordedReportData is the 64-byte report data a guest binding the recorded
// H100 report under nonce asks its platform to attest over: nonce followed
// by recordedEvidenceDigest, built from the fixed vector and not by the
// implementation under test. It first asserts the implementation computes
// the fixed digest for the recording.
func recordedReportData(t *testing.T, nonce [NonceSize]byte, ev Evidence) [2 * NonceSize]byte {
	t.Helper()
	want, err := hex.DecodeString(recordedEvidenceDigest)
	if err != nil {
		t.Fatal(err)
	}
	if got := evidenceDigest(ev); !bytes.Equal(got[:], want) {
		t.Fatalf("evidence digest of the recorded H100 report = %x, want %s", got, recordedEvidenceDigest)
	}
	var rd [2 * NonceSize]byte
	copy(rd[:NonceSize], nonce[:])
	copy(rd[NonceSize:], want)
	return rd
}

// TestEvidenceDigest_RecordedH100MatchesFixedVector pins the report-data
// encoding to a fixed vector: a changed domain label, length encoding or
// field order fails here, not only in a guest built independently (#3133).
func TestEvidenceDigest_RecordedH100MatchesFixedVector(t *testing.T) {
	ev, nonce, _ := recorded(t)
	want := recordedReportData(t, nonce, ev)
	if got := boundReportData(nonce, ev); got != want {
		t.Fatalf("report data = %x, want %x", got, want)
	}
}

func TestVerify_RecordedH100ReportBoundToSignedSNPReportYieldsConfidentialClaims(t *testing.T) {
	ev, nonce, roots := recorded(t)
	vm := newSNPVM(t)
	asked := 0
	rd := recordedReportData(t, nonce, ev)
	verify := vmVerifier(t, vmVendorRoots{vm.ark}, [][]byte{vm.vcek.Raw, vm.ask.Raw}, rd, &asked)
	claims, err := Verify(ev, vm.report(t, rd[:]), Options{Roots: roots, Nonce: nonce, VerifyVMReport: verify})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Profile != ClaimsProfile || !claims.VMReportVerified || asked != 1 {
		t.Fatalf("Profile %q verified %v asked %d, want %s verified once", claims.Profile, claims.VMReportVerified, asked, ClaimsProfile)
	}
	if claims.Nonce != nonce || len(claims.Measurements) != recordedMeasurements {
		t.Fatalf("Nonce %x, %d measurements; want %s, %d", claims.Nonce, len(claims.Measurements), recordedNonce, recordedMeasurements)
	}
	if claims.Device == nil || claims.Device.Subject.CommonName != "GH100 A01 GSP FMC LF" {
		t.Fatalf("Device %v, want the GH100 GSP FMC leaf", claims.Device)
	}
}

func TestVerify_RefusesRecordedH100ReportBoundToUnverifiableSNPReport(t *testing.T) {
	ev, nonce, roots := recorded(t)
	vm := newSNPVM(t)
	other := newSNPVM(t)
	chain := [][]byte{vm.vcek.Raw, vm.ask.Raw}
	rd := recordedReportData(t, nonce, ev)
	forged := vm.report(t, rd[:])
	forged.Data[tsnpOffMeasurement] ^= 0xFF // a signed byte, after signing
	cases := map[string]struct {
		roots  vmVendorRoots
		report VMReport
	}{
		"VM report under a root the store lacks": {vmVendorRoots{other.ark}, vm.report(t, rd[:])},
		"no vm-vendor root":                      {nil, vm.report(t, rd[:])},
		"VM report changed after signing":        {vmVendorRoots{vm.ark}, forged},
		"VM report signed by another VCEK":       {vmVendorRoots{vm.ark}, other.report(t, rd[:])},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			asked := 0
			verify := vmVerifier(t, tc.roots, chain, rd, &asked)
			claims, err := Verify(ev, tc.report, Options{Roots: roots, Nonce: nonce, VerifyVMReport: verify})
			if !errors.Is(err, ErrVMReport) || claims != nil {
				t.Fatalf("Verify = %v, %v; want ErrVMReport and no claims", claims, err)
			}
			if asked != 1 {
				t.Fatalf("VM verifier asked %d times, want 1", asked)
			}
		})
	}
}

func TestVerify_RefusesRecordedH100ReportUnboundToSignedSNPReport(t *testing.T) {
	ev, nonce, roots := recorded(t)
	vm := newSNPVM(t)
	other := nonce
	other[0] ^= 0xFF
	asked := 0
	otherRD := recordedReportData(t, other, ev)
	verify := vmVerifier(t, vmVendorRoots{vm.ark}, [][]byte{vm.vcek.Raw, vm.ask.Raw}, otherRD, &asked)
	// The SNP report is genuine and over the verifier's nonce, but the GPU
	// report carries the recorded nonce: the two are not bound.
	claims, err := Verify(ev, vm.report(t, otherRD[:]), Options{Roots: roots, Nonce: nonce, VerifyVMReport: verify})
	if !errors.Is(err, ErrUnbound) || claims != nil {
		t.Fatalf("Verify = %v, %v; want ErrUnbound and no claims", claims, err)
	}
	if asked != 0 {
		t.Fatalf("VM verifier asked %d times about an unbound report, want 0", asked)
	}
}

// TestVerify_RefusesGPUReportSubstitutedUnderSignedSNPReport shows a signed
// SNP report binds the one GPU report its guest asked for, not the shared
// challenge: a second GPU report, genuinely signed by another device for the
// same nonce, does not inherit the binding, in either direction.
func TestVerify_RefusesGPUReportSubstitutedUnderSignedSNPReport(t *testing.T) {
	h100, nonce, nvidiaRoots := recorded(t)
	device := newChain(t)
	req := request(nonce)
	substitute := Evidence{Request: req, Response: response(t, device.leafKey, req, testBlocks(), nil), CertChain: device.certs}
	vm := newSNPVM(t)
	chain := [][]byte{vm.vcek.Raw, vm.ask.Raw}

	// The substitute is genuine: bound to a signed SNP report of its own, it
	// verifies.
	asked := 0
	ownRD := boundReportData(nonce, substitute)
	verify := vmVerifier(t, vmVendorRoots{vm.ark}, chain, ownRD, &asked)
	if _, err := Verify(substitute, vm.report(t, ownRD[:]), Options{Roots: device.roots, Nonce: nonce, VerifyVMReport: verify}); err != nil || asked != 1 {
		t.Fatalf("substitute bound to its own SNP report: %v (asked %d), want verified", err, asked)
	}

	cases := map[string]struct {
		bound, presented Evidence
		roots            *x509.CertPool
	}{
		"other device's report under the H100's SNP report": {bound: h100, presented: substitute, roots: device.roots},
		"H100 report under the other device's SNP report":   {bound: substitute, presented: h100, roots: nvidiaRoots},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rd := boundReportData(nonce, tc.bound)
			asked := 0
			verify := vmVerifier(t, vmVendorRoots{vm.ark}, chain, rd, &asked)
			claims, err := Verify(tc.presented, vm.report(t, rd[:]), Options{Roots: tc.roots, Nonce: nonce, VerifyVMReport: verify})
			if !errors.Is(err, ErrUnbound) || claims != nil {
				t.Fatalf("Verify = %v, %v; want ErrUnbound and no claims", claims, err)
			}
			if asked != 0 {
				t.Fatalf("VM verifier asked %d times about a substituted GPU report, want 0", asked)
			}
		})
	}
}
