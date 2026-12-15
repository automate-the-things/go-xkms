package vmevidence_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/veraison/corim/comid"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
)

// TD report body and QE report fields the appraisal reads, written out
// independently of the code: offsets into the body, then into the QE report.
const (
	tdBodyOffTEETCBSVN    = 0
	tdBodyOffTDAttributes = 120
	tdBodyOffRTMR0        = 328
	tdRTMRLen             = 48
	tdAttributeDebug      = 1 << 0
	tdQEOffISVSVN         = 258

	// testQESVN is the QE ISVSVN every appraisal fixture quote carries.
	testQESVN = 4
)

// testTEETCB is the TEE_TCB_SVN every appraisal fixture quote carries.
func testTEETCB() vmevidence.TDXTCB {
	return vmevidence.TDXTCB{3, 1, 7, 0, 2, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 1}
}

// rtmr is the value of RTMR[n] in an appraisal fixture quote.
func rtmr(n int) []byte {
	return bytes.Repeat([]byte{0xB0 + byte(n)}, tdRTMRLen)
}

// tdBody gives the quote testTEETCB, a non-debug TD, rtmr(n) in each RTMR
// and testQESVN, then applies edit to the body.
func tdBody(edit func(body []byte)) func(*quoteParts) {
	return func(p *quoteParts) {
		p.bodyEdit = func(body []byte) {
			tcb := testTEETCB()
			copy(body[tdBodyOffTEETCBSVN:], tcb[:])
			binary.LittleEndian.PutUint64(body[tdBodyOffTDAttributes:], 0x10000000) // SEPT_VE_DISABLE only
			for n := range 4 {
				copy(body[tdBodyOffRTMR0+n*tdRTMRLen:], rtmr(n))
			}
			if edit != nil {
				edit(body)
			}
		}
		prev := p.qeReportEdit
		p.qeReportEdit = func(r []byte) {
			binary.LittleEndian.PutUint16(r[tdQEOffISVSVN:], testQESVN)
			if prev != nil {
				prev(r)
			}
		}
	}
}

// tdxBinding binds testNonce, a protocol and recipientKey.
func tdxBinding() vmevidence.TDXBinding {
	return vmevidence.TDXBinding{Challenge: testNonce, Protocol: "ek-issuance/v1", RecipientKey: &recipientKey.PublicKey}
}

// tdxBound is the REPORTDATA tdxBinding names.
func tdxBound(t *testing.T) []byte {
	t.Helper()
	rd, err := tdxBinding().ReportData()
	if err != nil {
		t.Fatalf("ReportData: %v", err)
	}
	return rd[:]
}

// fakeTDXCollateral is a tenant's TDX collateral cache: a CRL per issuing
// CA, signed CoRIMs by name and the reference signers' pinned keys.
type fakeTDXCollateral struct {
	crls    map[string][]byte
	err     error
	corims  map[string][]byte
	signers []crypto.PublicKey
}

func (c fakeTDXCollateral) IntelCRL(_ context.Context, issuer string) ([]byte, error) {
	return c.crls[issuer], c.err
}

func (c fakeTDXCollateral) ReferenceValues(_ context.Context, name string) ([]byte, error) {
	return c.corims[name], nil
}

func (c fakeTDXCollateral) ReferenceSigners(context.Context) ([]*x509.Certificate, []crypto.PublicKey, error) {
	return nil, c.signers, nil
}

// intelCRL issues spec as issuer, signed by key (ECDSA, as Intel's CAs).
func intelCRL(t *testing.T, spec crlSpec, issuer *x509.Certificate, key crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: spec.thisUpdate, NextUpdate: spec.nextUpdate}
	for _, serial := range spec.revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: spec.thisUpdate})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, issuer, key)
	if err != nil {
		t.Fatalf("create CRL: %v", err)
	}
	return der
}

// tdxRefValue names digest in register reg of the Intel TDX environment.
func tdxRefValue(reg uint64, digest []byte) comid.ReferenceValue {
	return launchIn(vmevidence.TDXReferenceVendor, vmevidence.TDXReferenceModel, reg, swid.Sha384, digest)
}

// tdxCollateralFor caches current, empty CRLs of f's root and platform CA,
// and reference values "td-guest", signed by refSignerKey, naming f's MRTD
// and another, RTMR[0] and two values of RTMR[2]; RTMR[1] and RTMR[3] are
// not named.
func tdxCollateralFor(t *testing.T, f *tdxFixture, rvs ...comid.ReferenceValue) fakeTDXCollateral {
	t.Helper()
	if rvs == nil {
		rvs = []comid.ReferenceValue{
			tdxRefValue(vmevidence.TDXMRTDRegister, bytes.Repeat([]byte{0x01}, 48)),
			tdxRefValue(vmevidence.TDXMRTDRegister, tdxMRTD()),
			tdxRefValue(vmevidence.TDXRTMR0Register, rtmr(0)),
			tdxRefValue(vmevidence.TDXRTMR0Register+2, bytes.Repeat([]byte{0x02}, 48)),
			tdxRefValue(vmevidence.TDXRTMR0Register+2, rtmr(2)),
		}
	}
	return fakeTDXCollateral{
		crls: map[string][]byte{
			"Intel SGX Root CA":         intelCRL(t, currentCRL(), f.root, f.rootKey),
			"Intel SGX PCK Platform CA": intelCRL(t, currentCRL(), f.platformCA, f.caKey),
		},
		corims:  map[string][]byte{"td-guest": signedSNPCoRIM(t, refSignerKey, rvs...)},
		signers: []crypto.PublicKey{&refSignerKey.PublicKey},
	}
}

// tdxReference accepts the fixture's quote.
func tdxReference() vmevidence.TDXReference {
	return vmevidence.TDXReference{ReferenceValues: "td-guest", TEETCBFloor: testTEETCB(), QESVNFloor: testQESVN}
}

func TestAppraiseTDX_AffirmsAQuoteMeetingItsReference(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	quote := f.quote(t, tdxBound(t), tdBody(nil))

	got, err := v.AppraiseTDX(context.Background(), tdxCollateralFor(t, f), quote, tdxBinding(), tdxReference())
	if err != nil {
		t.Fatalf("AppraiseTDX: %v", err)
	}
	if !bytes.Equal(got.Result.Measurement, tdxMRTD()) {
		t.Errorf("MRTD = %x, want %x", got.Result.Measurement, tdxMRTD())
	}
	if got.TCB != testTEETCB() || got.QESVN != testQESVN {
		t.Errorf("TCB %v QE SVN %d, want %v and %d", got.TCB, got.QESVN, testTEETCB(), testQESVN)
	}
	if !slices.Equal(got.AppraisedRTMRs, []int{0, 2}) {
		t.Errorf("appraised RTMRs = %v, want [0 2]", got.AppraisedRTMRs)
	}
	for n := range 4 {
		if !bytes.Equal(got.RTMRs[n], rtmr(n)) {
			t.Errorf("RTMR[%d] = %x, want %x", n, got.RTMRs[n], rtmr(n))
		}
	}

	// A TCB above the floor in every component, and a newer QE, affirm.
	above := f.quote(t, tdxBound(t), tdBody(func(b []byte) {
		for i := range 16 {
			b[tdBodyOffTEETCBSVN+i]++
		}
	}), func(p *quoteParts) {
		prev := p.qeReportEdit
		p.qeReportEdit = func(r []byte) { prev(r); binary.LittleEndian.PutUint16(r[tdQEOffISVSVN:], testQESVN+1) }
	})
	if _, err := v.AppraiseTDX(context.Background(), tdxCollateralFor(t, f), above, tdxBinding(), tdxReference()); err != nil {
		t.Fatalf("AppraiseTDX above the floor: %v", err)
	}
}

func TestAppraiseTDX_Refuses(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	good := f.quote(t, tdxBound(t), tdBody(nil))
	qeSVN := func(svn uint16) func(*quoteParts) {
		return func(p *quoteParts) {
			prev := p.qeReportEdit
			p.qeReportEdit = func(r []byte) { prev(r); binary.LittleEndian.PutUint16(r[tdQEOffISVSVN:], svn) }
		}
	}
	otherKey := tdxBinding()
	otherKey.RecipientKey = &otherRecipientKey.PublicKey
	unbound := tdxBinding()
	unbound.Protocol = ""
	// The SEV-SNP binding of the same inputs is not the TDX one.
	snpData, err := vmevidence.SNPBinding(tdxBinding()).ReportData()
	if err != nil {
		t.Fatal(err)
	}
	otherSigner := mustP256()
	unsigned := tdxCollateralFor(t, f)
	unsigned.signers = []crypto.PublicKey{&otherSigner.PublicKey}
	noMRTD := tdxCollateralFor(t, f, tdxRefValue(vmevidence.TDXRTMR0Register, rtmr(0)))
	snpOnly := tdxCollateralFor(t, f, snpLaunch(swid.Sha384, tdxMRTD()))
	ref := func(edit func(*vmevidence.TDXReference)) vmevidence.TDXReference {
		r := tdxReference()
		edit(&r)
		return r
	}

	cases := []struct {
		name    string
		quote   []byte
		binding vmevidence.TDXBinding
		ref     vmevidence.TDXReference
		coll    vmevidence.TDXCollateral
		want    error
	}{
		{name: "debug TD", quote: f.quote(t, tdxBound(t), tdBody(func(b []byte) { b[tdBodyOffTDAttributes] |= tdAttributeDebug })), want: vmevidence.ErrDebugPolicy},
		// The last component is below its floor though the first, the
		// most significant in a packed comparison, is above.
		{name: "TEE TCB below the floor in one component", quote: f.quote(t, tdxBound(t), tdBody(func(b []byte) {
			b[tdBodyOffTEETCBSVN] = 9
			b[tdBodyOffTEETCBSVN+15] = 0
		})), want: vmevidence.ErrTCBBelowFloor},
		{name: "QE SVN below the floor", quote: f.quote(t, tdxBound(t), tdBody(nil), qeSVN(testQESVN-1)), want: vmevidence.ErrTCBBelowFloor},
		{name: "MRTD not named", quote: f.quote(t, tdxBound(t), tdBody(func(b []byte) { b[136] ^= 0xFF })), want: vmevidence.ErrMeasurement},
		{name: "RTMR[0] not named", quote: f.quote(t, tdxBound(t), tdBody(func(b []byte) { b[tdBodyOffRTMR0] ^= 0xFF })), want: vmevidence.ErrMeasurement},
		{name: "RTMR[2] not named", quote: f.quote(t, tdxBound(t), tdBody(func(b []byte) { b[tdBodyOffRTMR0+2*tdRTMRLen] ^= 0xFF })), want: vmevidence.ErrMeasurement},
		{name: "REPORTDATA of the bare nonce", quote: f.quote(t, testNonce, tdBody(nil)), want: vmevidence.ErrNonceMismatch},
		{name: "REPORTDATA of the SNP binding", quote: f.quote(t, snpData[:], tdBody(nil)), want: vmevidence.ErrNonceMismatch},
		{name: "presented with another key", binding: otherKey, want: vmevidence.ErrNonceMismatch},
		{name: "binding with no protocol", binding: unbound, want: vmevidence.ErrUnbound},
		{name: "no reference values named", ref: ref(func(r *vmevidence.TDXReference) { r.ReferenceValues = "" }), want: vmevidence.ErrReference},
		{name: "reference values not stored", ref: ref(func(r *vmevidence.TDXReference) { r.ReferenceValues = "other" }), want: vmevidence.ErrReference},
		{name: "no TEE TCB floor", ref: ref(func(r *vmevidence.TDXReference) { r.TEETCBFloor = vmevidence.TDXTCB{} }), want: vmevidence.ErrReference},
		{name: "no QE SVN floor", ref: ref(func(r *vmevidence.TDXReference) { r.QESVNFloor = 0 }), want: vmevidence.ErrReference},
		{name: "reference values naming no MRTD", coll: noMRTD, want: vmevidence.ErrReference},
		{name: "reference values naming only an SEV-SNP measurement", coll: snpOnly, want: vmevidence.ErrReference},
		{name: "reference values by no current signer", coll: unsigned, want: vmevidence.ErrReferenceSigner},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q, b, r, c := good, tdxBinding(), tdxReference(), vmevidence.TDXCollateral(tdxCollateralFor(t, f))
			if tc.quote != nil {
				q = tc.quote
			}
			if tc.binding.Challenge != nil {
				b = tc.binding
			}
			if tc.ref != (vmevidence.TDXReference{}) {
				r = tc.ref
			}
			if tc.coll != nil {
				c = tc.coll
			}
			got, err := v.AppraiseTDX(context.Background(), c, q, b, r)
			if !errors.Is(err, tc.want) {
				t.Fatalf("AppraiseTDX error = %v, want %v", err, tc.want)
			}
			if got != nil {
				t.Errorf("AppraiseTDX returned %+v with a refusal", got)
			}
		})
	}
}

func TestAppraiseTDX_RefusesWithoutCurrentRevocationCollateral(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	quote := f.quote(t, tdxBound(t), tdBody(nil))
	now := time.Now()
	with := func(issuer string, der []byte) fakeTDXCollateral {
		c := tdxCollateralFor(t, f)
		c.crls = map[string][]byte{"Intel SGX Root CA": c.crls["Intel SGX Root CA"], "Intel SGX PCK Platform CA": c.crls["Intel SGX PCK Platform CA"]}
		if der == nil {
			delete(c.crls, issuer)
		} else {
			c.crls[issuer] = der
		}
		return c
	}
	cacheDown := tdxCollateralFor(t, f)
	cacheDown.err = errors.New("cache down")
	revoking := func(serial *big.Int) crlSpec {
		return crlSpec{revoked: []*big.Int{big.NewInt(99), serial}, thisUpdate: now.Add(-time.Hour), nextUpdate: now.Add(time.Hour)}
	}

	cases := []struct {
		name string
		coll vmevidence.TDXCollateral
		want error
	}{
		{name: "no collateral", coll: nil, want: vmevidence.ErrCollateral},
		{name: "no platform CA CRL", coll: with("Intel SGX PCK Platform CA", nil), want: vmevidence.ErrCollateral},
		{name: "no root CRL", coll: with("Intel SGX Root CA", nil), want: vmevidence.ErrCollateral},
		{name: "cache error", coll: cacheDown, want: vmevidence.ErrCollateral},
		{name: "stale platform CA CRL", coll: with("Intel SGX PCK Platform CA", intelCRL(t, crlSpec{thisUpdate: now.Add(-48 * time.Hour), nextUpdate: now.Add(-time.Minute)}, f.platformCA, f.caKey)), want: vmevidence.ErrCollateral},
		{name: "platform CA CRL signed by the root", coll: with("Intel SGX PCK Platform CA", intelCRL(t, currentCRL(), f.root, f.rootKey)), want: vmevidence.ErrCollateral},
		{name: "platform CA CRL forged under its name", coll: with("Intel SGX PCK Platform CA", intelCRL(t, currentCRL(), f.platformCA, f.pckKey)), want: vmevidence.ErrCollateral},
		{name: "PCK certificate revoked", coll: with("Intel SGX PCK Platform CA", intelCRL(t, revoking(f.pck.SerialNumber), f.platformCA, f.caKey)), want: vmevidence.ErrRevoked},
		{name: "platform CA revoked", coll: with("Intel SGX Root CA", intelCRL(t, revoking(f.platformCA.SerialNumber), f.root, f.rootKey)), want: vmevidence.ErrRevoked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := v.AppraiseTDX(context.Background(), tc.coll, quote, tdxBinding(), tdxReference())
			if !errors.Is(err, tc.want) {
				t.Fatalf("AppraiseTDX error = %v, want %v", err, tc.want)
			}
			if got != nil {
				t.Errorf("AppraiseTDX returned %+v with a refusal", got)
			}
		})
	}

	// A CRL revoking only an unrelated serial affirms.
	coll := with("Intel SGX PCK Platform CA", intelCRL(t, crlSpec{revoked: []*big.Int{big.NewInt(99)}, thisUpdate: now.Add(-time.Hour), nextUpdate: now.Add(time.Hour)}, f.platformCA, f.caKey))
	if _, err := v.AppraiseTDX(context.Background(), coll, quote, tdxBinding(), tdxReference()); err != nil {
		t.Fatalf("AppraiseTDX with an unrelated revocation: %v", err)
	}
}

func TestAppraiseTDX_RefusesWhatVerifyRefuses(t *testing.T) {
	f := newTDXFixture(t)
	quote := f.quote(t, tdxBound(t), tdBody(nil))
	other := newTDXFixtureUnder(t, pkix.Name{CommonName: "Intel SGX Root CA", Organization: []string{"Intel Corporation"}})
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, other.root))
	if _, err := v.AppraiseTDX(context.Background(), tdxCollateralFor(t, f), quote, tdxBinding(), tdxReference()); !errors.Is(err, vmevidence.ErrChain) {
		t.Fatalf("AppraiseTDX under another root: %v, want ErrChain", err)
	}
	v = newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	forged := bytes.Clone(quote)
	forged[48+tdBodyOffRTMR0] ^= 0x01 // after signing
	if _, err := v.AppraiseTDX(context.Background(), tdxCollateralFor(t, f), forged, tdxBinding(), tdxReference()); !errors.Is(err, vmevidence.ErrEvidenceSignature) {
		t.Fatalf("AppraiseTDX of an edited quote: %v, want ErrEvidenceSignature", err)
	}
}
