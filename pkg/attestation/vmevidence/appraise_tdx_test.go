package vmevidence_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/veraison/corim/comid"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral/collateraltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
)

// TD report body and QE report fields the appraisal reads, written out
// independently of the code: offsets into the body, then into the QE report.
const (
	tdBodyOffTEETCBSVN    = 0
	tdBodyOffTDAttributes = 120
	tdBodyOffMRTD         = 136
	tdBodyOffMRConfigID   = 184
	tdBodyOffRTMR0        = 328
	tdRTMRLen             = 48
	tdQEOffISVSVN         = 258

	// testQESVN is the QE ISVSVN every appraisal fixture quote carries.
	testQESVN = 4

	// testMinSVN is testTEETCB's first eight components, component 0 in the
	// lowest byte: the minimum the reference values sign.
	testMinSVN = 0x0000000200070103
)

// testTEETCB is the TEE_TCB_SVN every appraisal fixture quote carries.
func testTEETCB() vmevidence.TDXTCB {
	return vmevidence.TDXTCB{3, 1, 7, 0, 2, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 1}
}

// testMRConfigID is the MRCONFIGID every appraisal fixture quote carries.
func testMRConfigID() []byte {
	return bytes.Repeat([]byte{0xC7}, 48)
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
			copy(body[tdBodyOffMRConfigID:], testMRConfigID())
			for n := range 4 {
				copy(body[tdBodyOffRTMR0+n*tdRTMRLen:], rtmr(n))
			}
			if edit != nil {
				edit(body)
			}
		}
		qeSVN(testQESVN)(p)
	}
}

// qeSVN sets the quote's QE ISVSVN.
func qeSVN(svn uint16) func(*quoteParts) {
	return func(p *quoteParts) {
		prev := p.qeReportEdit
		p.qeReportEdit = func(r []byte) {
			if prev != nil {
				prev(r)
			}
			binary.LittleEndian.PutUint16(r[tdQEOffISVSVN:], svn)
		}
	}
}

// tdxBound is the REPORTDATA testBinding names.
func tdxBound(t *testing.T) []byte {
	t.Helper()
	rd, err := testBinding().ReportData()
	if err != nil {
		t.Fatalf("ReportData: %v", err)
	}
	return rd[:]
}

// tdxReg names a register's accepted SHA-384 digests in a TDX triple.
type tdxReg struct {
	name    string
	digests [][]byte
}

// tdxTriple is one TDX reference value naming regs, whose MRTD signs the
// minimum testMinSVN; edit may change it.
func tdxTriple(t *testing.T, edit func(*comid.ReferenceValue), regs ...tdxReg) comid.ReferenceValue {
	t.Helper()
	class := comid.NewClassOID("1.2.840.113741")
	class.SetVendor(vmevidence.TDXReferenceVendor).SetModel(vmevidence.TDXReferenceModel)
	ms := comid.NewMeasurements()
	for _, reg := range regs {
		m, err := refvalue.NewRegisterMeasurement(reg.name)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range reg.digests {
			m.AddDigest(swid.Sha384, d)
		}
		if reg.name == refvalue.RegisterTDXMRTD {
			m.SetMinSVN(testMinSVN)
		}
		ms.AddMeasurement(m)
	}
	rv := comid.ReferenceValue{Environment: comid.Environment{Class: class}, Measurements: *ms}
	if edit != nil {
		edit(&rv)
	}
	return rv
}

// tdxLaunch is a TDX reference value naming only the fixture's MRTD, with
// no TCB minimum unless edit states one.
func tdxLaunch(t *testing.T, edit func(*comid.Measurement)) comid.ReferenceValue {
	t.Helper()
	m, err := refvalue.NewRegisterMeasurement(refvalue.RegisterTDXMRTD)
	if err != nil {
		t.Fatal(err)
	}
	m.AddDigest(swid.Sha384, tdxMRTD())
	if edit != nil {
		edit(m)
	}
	return tdxTriple(t, func(rv *comid.ReferenceValue) { rv.Measurements.AddMeasurement(m) })
}

func mrtdReg() tdxReg {
	return tdxReg{refvalue.RegisterTDXMRTD, [][]byte{bytes.Repeat([]byte{0x01}, 48), tdxMRTD()}}
}

// tdxStore holds reference values "td-guest", signed by refSignerKey. By
// default one triple names the fixture's MRTD, RTMR[0] and two values of
// RTMR[2]; RTMR[1] and RTMR[3] are not named.
func tdxStore(t *testing.T, rvs ...comid.ReferenceValue) fakeCollateral {
	t.Helper()
	if rvs == nil {
		rvs = []comid.ReferenceValue{tdxTriple(t, nil, mrtdReg(),
			tdxReg{refvalue.RegisterTDXRTMR0, [][]byte{rtmr(0)}},
			tdxReg{refvalue.RegisterTDXRTMR2, [][]byte{bytes.Repeat([]byte{0x02}, 48), rtmr(2)}})}
	}
	return fakeCollateral{
		corims:  map[string][]byte{"td-guest": signedSNPCoRIM(t, refSignerKey, rvs...)},
		signers: []crypto.PublicKey{&refSignerKey.PublicKey},
	}
}

// tdxReference accepts the fixture's quote.
func tdxReference() vmevidence.TDXReference {
	floor := testTEETCB()
	return vmevidence.TDXReference{ReferenceValues: "td-guest", TEETCBFloor: &floor, QESVNFloor: testQESVN}
}

func tdxAppraiser(t *testing.T, f *tdxFixture, edit func(*collateral.Bundle)) *vmevidence.Verifier {
	t.Helper()
	return collateralVerifier(t, f.root, viewOf(t, testTenant, tdxBundle(t, f, edit)))
}

func TestAppraiseTDX_AffirmsAQuoteMeetingItsReference(t *testing.T) {
	f := newTDXFixture(t)
	v := tdxAppraiser(t, f, nil)

	got, err := v.AppraiseTDX(context.Background(), tdxStore(t), f.quote(t, tdxBound(t), tdBody(nil)), testBinding(), tdxReference())
	if err != nil {
		t.Fatalf("AppraiseTDX: %v", err)
	}
	if !bytes.Equal(got.Result.Measurement, tdxMRTD()) || got.Result.TCBStatus != "SWHardeningNeeded" {
		t.Errorf("MRTD %x, TCB status %q; want %x and the TCB info's status", got.Result.Measurement, got.Result.TCBStatus, tdxMRTD())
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

	if !bytes.Equal(got.MRConfigID, testMRConfigID()) {
		t.Errorf("MRCONFIGID = %x, want %x", got.MRConfigID, testMRConfigID())
	}

	above := f.quote(t, tdxBound(t), tdBody(func(b []byte) {
		for i := range 16 {
			b[tdBodyOffTEETCBSVN+i]++
		}
	}), qeSVN(testQESVN+1))
	if _, err := v.AppraiseTDX(context.Background(), tdxStore(t), above, testBinding(), tdxReference()); err != nil {
		t.Fatalf("AppraiseTDX above the floor: %v", err)
	}
}

func TestAppraiseTDX_Refuses(t *testing.T) {
	f := newTDXFixture(t)
	v := tdxAppraiser(t, f, nil)
	good := f.quote(t, tdxBound(t), tdBody(nil))
	edited := func(edit func([]byte)) []byte { return f.quote(t, tdxBound(t), tdBody(edit)) }
	otherKey := testBinding()
	otherKey.RecipientKey = &otherRecipientKey.PublicKey
	otherNonce := testBinding()
	otherNonce.Challenge = otherBindingNonce
	unbound := testBinding()
	unbound.RecipientKey = nil
	otherSigner := mustP256()
	unsigned := tdxStore(t)
	unsigned.signers = []crypto.PublicKey{&otherSigner.PublicKey}
	ref := func(edit func(*vmevidence.TDXReference)) *vmevidence.TDXReference {
		r := tdxReference()
		edit(&r)
		return &r
	}
	withEdit := func(edit func(*comid.ReferenceValue)) vmevidence.ReferenceStore {
		return tdxStore(t, tdxTriple(t, edit, mrtdReg()))
	}

	cases := []struct {
		name    string
		quote   []byte
		binding *vmevidence.SNPBinding
		ref     *vmevidence.TDXReference
		store   vmevidence.ReferenceStore
		want    error
	}{
		{name: "debug TD", quote: edited(func(b []byte) { b[tdBodyOffTDAttributes] |= 0x01 }), want: vmevidence.ErrDebugPolicy},
		{name: "another TD-under-debug bit", quote: edited(func(b []byte) { b[tdBodyOffTDAttributes] |= 0x80 }), want: vmevidence.ErrDebugPolicy},
		// One component is below its floor while all others are above, at
		// either end: no packed comparison refuses both.
		{name: "TEE TCB below the floor in its last component", quote: edited(func(b []byte) {
			b[tdBodyOffTEETCBSVN], b[tdBodyOffTEETCBSVN+15] = 9, 0
		}), want: vmevidence.ErrTCBBelowFloor},
		{name: "TEE TCB below the floor in its first component", quote: edited(func(b []byte) {
			b[tdBodyOffTEETCBSVN], b[tdBodyOffTEETCBSVN+15] = 2, 9
		}), want: vmevidence.ErrTCBBelowFloor},
		{name: "QE SVN below the floor", quote: f.quote(t, tdxBound(t), tdBody(nil), qeSVN(testQESVN-1)), want: vmevidence.ErrTCBBelowFloor},
		{name: "MRTD not named", quote: edited(func(b []byte) { b[tdBodyOffMRTD] ^= 0xFF }), want: vmevidence.ErrMeasurement},
		{name: "RTMR[0] not named", quote: edited(func(b []byte) { b[tdBodyOffRTMR0] ^= 0xFF }), want: vmevidence.ErrMeasurement},
		{name: "RTMR[2] not named", quote: edited(func(b []byte) { b[tdBodyOffRTMR0+2*tdRTMRLen] ^= 0xFF }), want: vmevidence.ErrMeasurement},
		{name: "REPORTDATA of the bare nonce", quote: f.quote(t, bindingNonce, tdBody(nil)), want: vmevidence.ErrNonceMismatch},
		{name: "presented with another key", binding: &otherKey, want: vmevidence.ErrNonceMismatch},
		{name: "presented for another nonce", binding: &otherNonce, want: vmevidence.ErrNonceMismatch},
		{name: "no recipient key", binding: &unbound, want: vmevidence.ErrUnbound},
		{name: "no reference values named", ref: ref(func(r *vmevidence.TDXReference) { r.ReferenceValues = "" }), want: vmevidence.ErrReference},
		{name: "reference values not stored", ref: ref(func(r *vmevidence.TDXReference) { r.ReferenceValues = "other" }), want: vmevidence.ErrReference},
		{name: "a policy TEE TCB floor of zero", ref: ref(func(r *vmevidence.TDXReference) { r.TEETCBFloor = &vmevidence.TDXTCB{} }), want: vmevidence.ErrReference},
		{name: "no signed TCB minimum, with a policy floor", store: tdxStore(t, tdxLaunch(t, nil)), want: vmevidence.ErrReference},
		{name: "a signed TCB minimum of zero, with a policy floor", store: tdxStore(t, tdxLaunch(t, func(m *comid.Measurement) { m.SetMinSVN(0) })), want: vmevidence.ErrReference},
		{name: "an exact SVN in place of the signed minimum", store: tdxStore(t, tdxLaunch(t, func(m *comid.Measurement) { m.SetSVN(testMinSVN) })), want: vmevidence.ErrReference},
		{name: "one of a triple's two MRTDs signs no minimum", store: withEdit(func(rv *comid.ReferenceValue) {
			m, err := refvalue.NewRegisterMeasurement(refvalue.RegisterTDXMRTD)
			if err != nil {
				t.Fatal(err)
			}
			rv.Measurements.AddMeasurement(m.AddDigest(swid.Sha384, rtmr(3)))
		}), want: vmevidence.ErrReference},
		{name: "TEE TCB below the signed minimum", store: tdxStore(t, tdxLaunch(t, func(m *comid.Measurement) { m.SetMinSVN(testMinSVN + 1<<56) })), want: vmevidence.ErrTCBBelowFloor},
		{name: "no QE SVN floor", ref: ref(func(r *vmevidence.TDXReference) { r.QESVNFloor = 0 }), want: vmevidence.ErrReference},
		{name: "reference values by no current signer", store: unsigned, want: vmevidence.ErrReferenceSigner},
		{name: "reference values naming only an SEV-SNP measurement", store: tdxStore(t, snpLaunch("Milan", swid.Sha384, tdxMRTD())), want: vmevidence.ErrReference},
		{name: "a triple naming no MRTD", store: tdxStore(t, tdxTriple(t, nil, mrtdReg()), tdxTriple(t, nil, tdxReg{refvalue.RegisterTDXRTMR0, [][]byte{rtmr(0)}})), want: vmevidence.ErrReference},
		{name: "a triple naming an SEV-SNP register", store: tdxStore(t, tdxTriple(t, nil, mrtdReg(), tdxReg{refvalue.RegisterSNPMeasurement, [][]byte{tdxMRTD()}})), want: vmevidence.ErrReference},
		{name: "MRTD and RTMR accepted only by different triples", store: tdxStore(t,
			tdxTriple(t, nil, mrtdReg(), tdxReg{refvalue.RegisterTDXRTMR0, [][]byte{rtmr(1)}}),
			tdxTriple(t, nil, tdxReg{refvalue.RegisterTDXMRTD, [][]byte{rtmr(3)}}, tdxReg{refvalue.RegisterTDXRTMR0, [][]byte{rtmr(0)}}),
		), want: vmevidence.ErrMeasurement},
		{name: "a register with only a SHA-256 digest", store: withEdit(func(rv *comid.ReferenceValue) {
			m, err := refvalue.NewRegisterMeasurement(refvalue.RegisterTDXRTMR1)
			if err != nil {
				t.Fatal(err)
			}
			m.AddDigest(swid.Sha256, bytes.Repeat([]byte{0x03}, 32))
			rv.Measurements.AddMeasurement(m)
		}), want: vmevidence.ErrReference},
		{name: "a minimum the appraisal cannot evaluate", store: withEdit(func(rv *comid.ReferenceValue) {
			m, err := refvalue.NewRegisterMeasurement(refvalue.RegisterTDXRTMR0)
			if err != nil {
				t.Fatal(err)
			}
			rv.Measurements.AddMeasurement(m.AddDigest(swid.Sha384, rtmr(0)).SetMinSVN(9))
		}), want: vmevidence.ErrReference},
		{name: "a triple scoped to an instance", store: withEdit(func(rv *comid.ReferenceValue) {
			inst, err := comid.NewBytesInstance([]byte{1, 2, 3, 4})
			if err != nil {
				t.Fatal(err)
			}
			rv.Environment.Instance = inst
		}), want: vmevidence.ErrReference},
		{name: "a triple scoped to a group", store: withEdit(func(rv *comid.ReferenceValue) {
			group, err := comid.NewBytesGroup([]byte{1, 2, 3, 4})
			if err != nil {
				t.Fatal(err)
			}
			rv.Environment.Group = group
		}), want: vmevidence.ErrReference},
		{name: "a triple scoped to a layer", store: withEdit(func(rv *comid.ReferenceValue) {
			rv.Environment.Class.SetLayer(1)
		}), want: vmevidence.ErrReference},
		{name: "a triple scoped to a class index", store: withEdit(func(rv *comid.ReferenceValue) {
			rv.Environment.Class.SetIndex(1)
		}), want: vmevidence.ErrReference},
		{name: "another vendor's triple", store: tdxStore(t, tdxTriple(t, func(rv *comid.ReferenceValue) {
			rv.Environment.Class.SetVendor("AMD")
		}, mrtdReg())), want: vmevidence.ErrReference},
		{name: "a register with an exact SVN", store: withEdit(func(rv *comid.ReferenceValue) {
			m, err := refvalue.NewRegisterMeasurement(refvalue.RegisterTDXRTMR0)
			if err != nil {
				t.Fatal(err)
			}
			rv.Measurements.AddMeasurement(m.AddDigest(swid.Sha384, rtmr(0)).SetSVN(9))
		}), want: vmevidence.ErrReference},
		{name: "a register with a raw value", store: withEdit(func(rv *comid.ReferenceValue) {
			m, err := refvalue.NewRegisterMeasurement(refvalue.RegisterTDXRTMR0)
			if err != nil {
				t.Fatal(err)
			}
			rv.Measurements.AddMeasurement(m.AddDigest(swid.Sha384, rtmr(0)).SetRawValueBytes(rtmr(0), nil))
		}), want: vmevidence.ErrReference},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q, b, r, st := good, testBinding(), tdxReference(), vmevidence.ReferenceStore(tdxStore(t))
			if tc.quote != nil {
				q = tc.quote
			}
			if tc.binding != nil {
				b = *tc.binding
			}
			if tc.ref != nil {
				r = *tc.ref
			}
			if tc.store != nil {
				st = tc.store
			}
			got, err := v.AppraiseTDX(context.Background(), st, q, b, r)
			if !errors.Is(err, tc.want) {
				t.Fatalf("AppraiseTDX error = %v, want %v", err, tc.want)
			}
			if got != nil {
				t.Errorf("AppraiseTDX returned %+v with a refusal", got)
			}
		})
	}

	if got, err := v.AppraiseTDX(context.Background(), nil, good, testBinding(), tdxReference()); !errors.Is(err, vmevidence.ErrReference) || got != nil {
		t.Errorf("AppraiseTDX with no store = %v, %v; want ErrReference", got, err)
	}
}

// The signed minimum is the floor with no policy floor, each of its bytes
// for the component at the same place in the quote, and a policy floor only
// raises it.
func TestAppraiseTDX_TheSignedMinimumIsTheFloor(t *testing.T) {
	f := newTDXFixture(t)
	v := tdxAppraiser(t, f, nil)
	signedOnly := tdxReference()
	signedOnly.TEETCBFloor = nil
	lower := tdxReference()
	lower.TEETCBFloor = &vmevidence.TDXTCB{1}
	for _, tc := range []struct {
		name string
		ref  vmevidence.TDXReference
	}{{"no policy floor", signedOnly}, {"a policy floor below the signed one", lower}} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := v.AppraiseTDX(context.Background(), tdxStore(t), f.quote(t, tdxBound(t), tdBody(nil)), testBinding(), tc.ref); err != nil {
				t.Fatalf("AppraiseTDX at the signed minimum: %v", err)
			}
			for _, i := range []int{0, 1, 2, 4} { // the non-zero signed components
				quote := f.quote(t, tdxBound(t), tdBody(func(b []byte) { b[tdBodyOffTEETCBSVN+i]-- }))
				got, err := v.AppraiseTDX(context.Background(), tdxStore(t), quote, testBinding(), tc.ref)
				if !errors.Is(err, vmevidence.ErrTCBBelowFloor) || got != nil {
					t.Errorf("component %d below the signed minimum: %v, %v; want ErrTCBBelowFloor", i, got, err)
				}
			}
		})
	}
}

// Registers the accepting reference value does not name are reported with
// the values the quote holds, whatever these are, and not as appraised, even
// when another reference value names them. MRCONFIGID is reported the same
// way.
func TestAppraiseTDX_ReportsWhatItDidNotJudge(t *testing.T) {
	f := newTDXFixture(t)
	v := tdxAppraiser(t, f, nil)
	unknown, config := bytes.Repeat([]byte{0xEE}, tdRTMRLen), bytes.Repeat([]byte{0xC8}, 48)
	quote := f.quote(t, tdxBound(t), tdBody(func(b []byte) {
		copy(b[tdBodyOffRTMR0+tdRTMRLen:], unknown)
		copy(b[tdBodyOffMRConfigID:], config)
	}))
	store := tdxStore(t,
		tdxTriple(t, nil, tdxReg{refvalue.RegisterTDXMRTD, [][]byte{rtmr(3)}}, tdxReg{refvalue.RegisterTDXRTMR1, [][]byte{unknown}}),
		tdxTriple(t, nil, mrtdReg()))
	got, err := v.AppraiseTDX(context.Background(), store, quote, testBinding(), tdxReference())
	if err != nil {
		t.Fatalf("AppraiseTDX: %v", err)
	}
	if len(got.AppraisedRTMRs) != 0 {
		t.Errorf("appraised RTMRs = %v, want none: the accepting triple names only the MRTD", got.AppraisedRTMRs)
	}
	for n, want := range [][]byte{rtmr(0), unknown, rtmr(2), rtmr(3)} {
		if !bytes.Equal(got.RTMRs[n], want) {
			t.Errorf("RTMR[%d] = %x, want %x", n, got.RTMRs[n], want)
		}
	}
	if !bytes.Equal(got.MRConfigID, config) {
		t.Errorf("MRCONFIGID = %x, want %x", got.MRConfigID, config)
	}
}

// Of several triples that state the MRTD, one that accepts the quote is
// enough, and the refusal when none does is the same in either order.
func TestAppraiseTDX_TripleOrderDoesNotMatter(t *testing.T) {
	f := newTDXFixture(t)
	v := tdxAppraiser(t, f, nil)
	quote := f.quote(t, tdxBound(t), tdBody(nil))
	accepts := tdxTriple(t, nil, mrtdReg())
	unfloored := tdxLaunch(t, nil)
	belowFloor := tdxLaunch(t, func(m *comid.Measurement) { m.SetMinSVN(testMinSVN + 1) })
	otherRTMR := tdxTriple(t, nil, mrtdReg(), tdxReg{refvalue.RegisterTDXRTMR0, [][]byte{rtmr(1)}})
	for _, tc := range []struct {
		name string
		a, b comid.ReferenceValue
		want error
	}{
		{"one accepts, one signs no minimum", accepts, unfloored, nil},
		{"one accepts, one names another RTMR", accepts, otherRTMR, nil},
		{"below the floor, another RTMR", belowFloor, otherRTMR, vmevidence.ErrTCBBelowFloor},
		{"another RTMR, no minimum", otherRTMR, unfloored, vmevidence.ErrMeasurement},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, rvs := range [][]comid.ReferenceValue{{tc.a, tc.b}, {tc.b, tc.a}} {
				got, err := v.AppraiseTDX(context.Background(), tdxStore(t, rvs...), quote, testBinding(), tdxReference())
				if !errors.Is(err, tc.want) || (got == nil) != (tc.want != nil) {
					t.Errorf("AppraiseTDX = %v, %v; want %v", got, err, tc.want)
				}
			}
		})
	}
}

func TestAppraiseTDX_CollateralRefusals(t *testing.T) {
	f := newTDXFixture(t)
	quote := f.quote(t, tdxBound(t), tdBody(nil))
	from, to := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	for _, tc := range []struct {
		name string
		v    *vmevidence.Verifier
		want error
	}{
		{"no collateral view", newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root)), collateral.ErrCollateralUnavailable},
		{"another tenant's collateral", collateralVerifier(t, f.root, viewOf(t, "other-"+testTenant, collateral.Bundle{})), collateral.ErrCollateralUnavailable},
		{"no PCK list", tdxAppraiser(t, f, func(b *collateral.Bundle) { b.RevocationLists = b.RevocationLists[:1] }), collateral.ErrCollateralUnavailable},
		{"no TCB info", tdxAppraiser(t, f, func(b *collateral.Bundle) { b.TCBInfo = nil }), collateral.ErrCollateralUnavailable},
		{"PCK certificate revoked", tdxAppraiser(t, f, func(b *collateral.Bundle) {
			b.RevocationLists[1] = collateraltest.CRL(t, f.platformCA, f.caKey, from, to, f.pck.SerialNumber)
		}), collateral.ErrRevoked},
		{"platform CA revoked", tdxAppraiser(t, f, func(b *collateral.Bundle) {
			b.RevocationLists[0] = collateraltest.CRL(t, f.root, f.rootKey, from, to, f.platformCA.SerialNumber)
		}), collateral.ErrRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.v.AppraiseTDX(context.Background(), tdxStore(t), quote, testBinding(), tdxReference())
			if !errors.Is(err, tc.want) || got != nil {
				t.Fatalf("AppraiseTDX = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestAppraiseTDX_RefusesWhatVerifyRefuses(t *testing.T) {
	f := newTDXFixture(t)
	quote := f.quote(t, tdxBound(t), tdBody(nil))
	other := newTDXFixtureUnder(t, pkix.Name{CommonName: "Intel SGX Root CA", Organization: []string{"Intel Corporation"}})
	if _, err := tdxAppraiser(t, other, nil).AppraiseTDX(context.Background(), tdxStore(t), quote, testBinding(), tdxReference()); !errors.Is(err, vmevidence.ErrChain) {
		t.Fatalf("AppraiseTDX under another root: %v, want ErrChain", err)
	}
	forged := bytes.Clone(quote)
	forged[48+tdBodyOffRTMR0] ^= 0x01 // after signing
	if _, err := tdxAppraiser(t, f, nil).AppraiseTDX(context.Background(), tdxStore(t), forged, testBinding(), tdxReference()); !errors.Is(err, vmevidence.ErrEvidenceSignature) {
		t.Fatalf("AppraiseTDX of an edited quote: %v, want ErrEvidenceSignature", err)
	}
}
