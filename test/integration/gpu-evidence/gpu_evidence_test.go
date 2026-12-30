//go:build integration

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

// Package gpuevidence_test drives the gpu-evidence row end to end, in process
// like test/integration/trust-roots: a GPU report recorded from an NVIDIA
// H100, verified against NVIDIA's Device Identity CA root, bound to an
// SEV-SNP report that pkg/attestation/vmevidence verifies against the
// vm-vendor roots of a trust-root store. The store is a DAOStore over an
// on-disk datastore, its roots imported through the service's TrustRootImport
// verb and read back after a restart.
//
// No public recording carries a GPU report together with the VM report of
// the same confidential VM, so the SNP report is signed at test time by a
// VCEK under a test AMD ARK and ASK, around the recorded report's nonce.
package gpuevidence_test

import (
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
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/gpu"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/file"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// recordedDir holds the recorded H100 report, its GPU chain and the NVIDIA
// Device Identity CA root (testdata/README.md there gives their source).
var recordedDir = filepath.Join("..", "..", "..", "pkg", "attestation", "gpu", "testdata")

// recordedNonce is the requester nonce of the recorded H100 report.
const recordedNonce = "931d8dd0add203ac3d8b4fbde75e115278eefcdceac5b87671a748f32364dfcb"

// recordedMeasurements is the number of measurement blocks the recorded
// H100 report carries.
const recordedMeasurements = 64

// recordedRequestLen is the length of the SPDM GET_MEASUREMENTS request that
// opens the recorded report; the MEASUREMENTS response follows it.
const recordedRequestLen = 37

// recordedEvidenceDigest is the digest of the recorded H100 report, request
// and chain under the encoding the gpu package documentation defines (#3133):
// a guest binds the report by asking for its VM report over the nonce
// followed by these bytes.
const recordedEvidenceDigest = "f013e386d160c95c74880ffac902bd556fa541cc14b466e9f3a12be84b77136a"

// SEV-SNP ATTESTATION_REPORT offsets (firmware ABI) and the VCEK's TCB.
const (
	snpReportSize     = 0x4A0
	snpOffVersion     = 0x00
	snpOffGuestSVN    = 0x04
	snpOffSigAlgo     = 0x34
	snpOffFlags       = 0x48
	snpOffReportData  = 0x50
	snpOffMeasurement = 0x90
	snpOffReportedTCB = 0x180
	snpOffCPUIDFamily = 0x188
	snpOffChipID      = 0x1A0
	snpOffSignature   = 0x2A0
	snpSigComponent   = 72
	snpP384Size       = 48

	snpTCBBoot  = 3
	snpTCBTee   = 0
	snpTCBSnp   = 20
	snpTCBUcode = 209
)

// node is one server's view of the trust-root store.
type node struct {
	svc     *xkms.XKMSService
	store   *truststore.DAOStore
	backend storage.Backend
}

func startNode(t *testing.T, dir string) *node {
	t.Helper()
	backend, err := file.New(dir)
	require.NoError(t, err)
	kv, err := kvadapter.New(backend)
	require.NoError(t, err)
	store, err := truststore.NewDAOStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	svc := &xkms.XKMSService{}
	svc.SetTrustRootStore(store)
	n := &node{svc: svc, store: store, backend: backend}
	t.Cleanup(n.stop)
	return n
}

// stop closes the store and its datastore; it is safe to call twice.
func (n *node) stop() {
	if n.backend == nil {
		return
	}
	_ = n.store.Close()
	_ = n.backend.Close()
	n.backend = nil
}

func systemCtx() context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "so@example.com", TenantID: qrdbsdk.SystemTenantID,
	})
}

// importVMVendorRoot imports cert as a vm-vendor root through the service.
func importVMVendorRoot(t *testing.T, n *node, cert *x509.Certificate) {
	t.Helper()
	resp, err := n.svc.TrustRootImport(systemCtx(), &transport.TrustRootImportRequest{
		PEM:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		Purpose: string(truststore.PurposeVMVendor),
		Source:  "gpu-evidence integration test",
	})
	require.NoError(t, err)
	require.Equal(t, 1, resp.Added)
}

// recorded is the recorded H100 report, its nonce and a pool holding the
// NVIDIA Device Identity CA root.
func recorded(t *testing.T) (gpu.Evidence, [gpu.NonceSize]byte, *x509.CertPool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(recordedDir, "nvidia-h100-report.hex"))
	require.NoError(t, err)
	report, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	require.NoError(t, err)
	require.Greater(t, len(report), recordedRequestLen)
	var nonce [gpu.NonceSize]byte
	n, err := hex.DecodeString(recordedNonce)
	require.NoError(t, err)
	copy(nonce[:], n)
	rootDER := readPEMCerts(t, "nvidia-device-root.pem")
	require.Len(t, rootDER, 1)
	root, err := x509.ParseCertificate(rootDER[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	ev := gpu.Evidence{
		Request:   report[:recordedRequestLen],
		Response:  report[recordedRequestLen:],
		CertChain: readPEMCerts(t, "nvidia-h100-chain.pem"),
	}
	return ev, nonce, roots
}

// reportData is the 64-byte report data a VM asks its platform to attest over
// to bind the recorded H100 report requested with nonce: the nonce followed by
// the recorded report's evidence digest.
func reportData(t *testing.T, nonce [gpu.NonceSize]byte) [2 * gpu.NonceSize]byte {
	t.Helper()
	digest, err := hex.DecodeString(recordedEvidenceDigest)
	require.NoError(t, err)
	require.Len(t, digest, gpu.NonceSize)
	var rd [2 * gpu.NonceSize]byte
	copy(rd[:gpu.NonceSize], nonce[:])
	copy(rd[gpu.NonceSize:], digest)
	return rd
}

// readPEMCerts returns the DER certificates of a PEM file in file order.
func readPEMCerts(t *testing.T, name string) [][]byte {
	t.Helper()
	rest, err := os.ReadFile(filepath.Join(recordedDir, name))
	require.NoError(t, err)
	var ders [][]byte
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			ders = append(ders, block.Bytes)
		}
	}
	require.NotEmpty(t, ders, name)
	return ders
}

// snpVM is a test AMD chain (ARK, ASK, VCEK) and the VCEK's key.
type snpVM struct {
	ark, ask, vcek *x509.Certificate
	vcekKey        *ecdsa.PrivateKey
	chipID         [64]byte
}

func newSNPVM(t *testing.T) *snpVM {
	t.Helper()
	arkKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	askKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	vcekKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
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
		require.NoError(t, err)
		return pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, arc}, Value: der}
	}
	vcekTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "SEV-VCEK", Organization: amd},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
		ExtraExtensions: []pkix.Extension{
			spl(1, snpTCBBoot), spl(2, snpTCBTee), spl(3, snpTCBSnp), spl(8, snpTCBUcode),
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 4}, Value: append([]byte(nil), chip[:]...)},
		},
	}
	vcek := issue(t, vcekTmpl, ask, &vcekKey.PublicKey, askKey)
	return &snpVM{ark: ark, ask: ask, vcek: vcek, vcekKey: vcekKey, chipID: chip}
}

func issue(t *testing.T, tmpl, parent *x509.Certificate, pub, priv any) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	require.NoError(t, err, tmpl.Subject.CommonName)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err, tmpl.Subject.CommonName)
	return cert
}

// chain is the VM's certificate chain, VCEK first.
func (s *snpVM) chain() [][]byte { return [][]byte{s.vcek.Raw, s.ask.Raw} }

// report is a version 3 SNP report over reportData, signed by the VCEK.
func (s *snpVM) report(t *testing.T, reportData []byte) gpu.VMReport {
	t.Helper()
	r := make([]byte, snpReportSize)
	binary.LittleEndian.PutUint32(r[snpOffVersion:], 3)
	binary.LittleEndian.PutUint32(r[snpOffGuestSVN:], 1)
	binary.LittleEndian.PutUint32(r[snpOffSigAlgo:], 1)
	binary.LittleEndian.PutUint32(r[snpOffFlags:], 0) // signed by the VCEK
	copy(r[snpOffReportData:snpOffReportData+64], reportData)
	for i := 0; i < snpP384Size; i++ {
		r[snpOffMeasurement+i] = byte(0x40 + i)
	}
	tcb := uint64(snpTCBBoot) | uint64(snpTCBTee)<<8 | uint64(snpTCBSnp)<<48 | uint64(snpTCBUcode)<<56
	binary.LittleEndian.PutUint64(r[snpOffReportedTCB:], tcb)
	r[snpOffCPUIDFamily] = 0x19
	copy(r[snpOffChipID:snpOffChipID+64], s.chipID[:])
	digest := sha512.Sum384(r[:snpOffSignature])
	sr, ss, err := ecdsa.Sign(rand.Reader, s.vcekKey, digest[:])
	require.NoError(t, err)
	putLittleEndian(r[snpOffSignature:snpOffSignature+snpSigComponent], sr)
	putLittleEndian(r[snpOffSignature+snpSigComponent:snpOffSignature+2*snpSigComponent], ss)
	return gpu.VMReport{Format: gpu.VMFormatSEVSNPReport, Data: r}
}

func putLittleEndian(dst []byte, v *big.Int) {
	be := v.FillBytes(make([]byte, snpP384Size))
	for i := range be {
		dst[i] = be[len(be)-1-i]
	}
}

// vmVerifier is the Options.VerifyVMReport of a verifier that checks the VM
// report with vmevidence.Verifier against the store's vm-vendor roots, over
// the report data it expects and the VM's chain. It counts calls.
func vmVerifier(t *testing.T, store truststore.PurposeLister, chain [][]byte, reportData [2 * gpu.NonceSize]byte, asked *int) func(gpu.VMReport) error {
	t.Helper()
	v, err := vmevidence.NewVerifier(store)
	require.NoError(t, err)
	return func(vm gpu.VMReport) error {
		*asked++
		_, err := v.Verify(context.Background(), enclave.Evidence{Format: vm.Format, Data: vm.Data}, chain, reportData[:])
		return err
	}
}

// TestGPUEvidence_BoundReportYieldsConfidentialClaims: the recorded H100
// report, bound to an SNP report whose AMD root the store holds across a
// restart, verifies and yields gpu-confidential claims.
func TestGPUEvidence_BoundReportYieldsConfidentialClaims(t *testing.T) {
	dir := t.TempDir()
	vm := newSNPVM(t)
	first := startNode(t, dir)
	importVMVendorRoot(t, first, vm.ark)
	first.stop()
	n := startNode(t, dir)

	ev, nonce, nvidiaRoots := recorded(t)
	rd := reportData(t, nonce)
	asked := 0
	claims, err := gpu.Verify(ev, vm.report(t, rd[:]), gpu.Options{
		Roots: nvidiaRoots, Nonce: nonce,
		VerifyVMReport: vmVerifier(t, n.store, vm.chain(), rd, &asked),
	})
	require.NoError(t, err)
	require.NotNil(t, claims)
	assert.Equal(t, gpu.ClaimsProfile, claims.Profile)
	assert.True(t, claims.VMReportVerified)
	assert.Equal(t, 1, asked, "the VM report verifier is asked once")
	assert.Equal(t, nonce, claims.Nonce)
	require.Len(t, claims.Measurements, recordedMeasurements)
	for _, m := range claims.Measurements {
		assert.Equal(t, gpu.ClassMeasured, m.Class, "block %d", m.Index)
	}
	require.NotNil(t, claims.Device)
	assert.Equal(t, "GH100 A01 GSP FMC LF", claims.Device.Subject.CommonName)
}

// TestGPUEvidence_UnboundReportRefused: a genuine SNP report over another
// nonce does not bind the recorded H100 report; the VM report verifier is
// never asked.
func TestGPUEvidence_UnboundReportRefused(t *testing.T) {
	vm := newSNPVM(t)
	n := startNode(t, t.TempDir())
	importVMVendorRoot(t, n, vm.ark)

	ev, nonce, nvidiaRoots := recorded(t)
	other := nonce
	other[0] ^= 0xFF
	otherRD := reportData(t, other)
	asked := 0
	claims, err := gpu.Verify(ev, vm.report(t, otherRD[:]), gpu.Options{
		Roots: nvidiaRoots, Nonce: nonce,
		VerifyVMReport: vmVerifier(t, n.store, vm.chain(), otherRD, &asked),
	})
	require.ErrorIs(t, err, gpu.ErrUnbound)
	assert.Nil(t, claims)
	assert.Zero(t, asked, "the VM report verifier is not asked about an unbound report")
}

// TestGPUEvidence_VMRootRemovedRefused: once the AMD root is removed from the
// store, the same bound report is refused as an unverifiable VM report.
func TestGPUEvidence_VMRootRemovedRefused(t *testing.T) {
	vm := newSNPVM(t)
	n := startNode(t, t.TempDir())
	importVMVendorRoot(t, n, vm.ark)
	require.NoError(t, n.svc.TrustRootRemove(systemCtx(), &transport.TrustRootRequest{
		Fingerprint: truststore.Fingerprint(vm.ark),
	}))

	ev, nonce, nvidiaRoots := recorded(t)
	rd := reportData(t, nonce)
	asked := 0
	claims, err := gpu.Verify(ev, vm.report(t, rd[:]), gpu.Options{
		Roots: nvidiaRoots, Nonce: nonce,
		VerifyVMReport: vmVerifier(t, n.store, vm.chain(), rd, &asked),
	})
	require.ErrorIs(t, err, gpu.ErrVMReport)
	assert.Nil(t, claims)
	assert.Equal(t, 1, asked)
}

// TestGPUEvidence_ReportOutsideGPUVendorRootRefused: the bound report is
// refused when the GPU vendor root given is not NVIDIA's.
func TestGPUEvidence_ReportOutsideGPUVendorRootRefused(t *testing.T) {
	vm := newSNPVM(t)
	n := startNode(t, t.TempDir())
	importVMVendorRoot(t, n, vm.ark)

	ev, nonce, _ := recorded(t)
	otherRoots := x509.NewCertPool()
	otherRoots.AddCert(newSNPVM(t).ark)
	rd := reportData(t, nonce)
	asked := 0
	claims, err := gpu.Verify(ev, vm.report(t, rd[:]), gpu.Options{
		Roots: otherRoots, Nonce: nonce,
		VerifyVMReport: vmVerifier(t, n.store, vm.chain(), rd, &asked),
	})
	require.ErrorIs(t, err, gpu.ErrChain)
	assert.Nil(t, claims)
	assert.Zero(t, asked, "the VM report verifier is not asked about an unverified GPU report")
}
