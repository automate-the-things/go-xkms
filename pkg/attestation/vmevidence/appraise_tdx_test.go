package vmevidence_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
)

// TD report body offsets the appraisal reads (TDX 1.0 report body of a
// version 4 quote), relative to the body.
const (
	tdBodyOffTEETCBSVN   = 0
	tdBodyOffAttributes  = 120
	tdBodyOffMRConfigID  = 184
	tdBodyOffRTMR0       = 328
	tdRTMRLen            = 48
	tdAttributeDebug     = 1 << 0
	tdAttributeSeptVEOff = 1 << 28
	tdQEOffISVSVN        = tdxQEOffISVProdID + 2

	tdTEETCBSVN = 3
	tdQESVN     = 5
)

func rtmr(i int) []byte { return bytes.Repeat([]byte{0x10 + byte(i)}, tdRTMRLen) }

func mrConfigID() []byte { return bytes.Repeat([]byte{0xC1}, 48) }

// tdxAppraisalQuote is a quote over nonce from a non-debug TD with a known
// TEE_TCB_SVN, RTMRs, MRCONFIGID and QE ISVSVN; edit, when set, changes the
// body before it is signed.
func tdxAppraisalQuote(t *testing.T, f *tdxFixture, nonce []byte, edit func(body []byte)) []byte {
	t.Helper()
	return f.quote(t, nonce, func(p *quoteParts) {
		p.bodyEdit = func(body []byte) {
			for i := 0; i < 16; i++ {
				body[tdBodyOffTEETCBSVN+i] = tdTEETCBSVN
			}
			binary.LittleEndian.PutUint64(body[tdBodyOffAttributes:], tdAttributeSeptVEOff)
			copy(body[tdBodyOffMRConfigID:], mrConfigID())
			for i := 0; i < 4; i++ {
				copy(body[tdBodyOffRTMR0+i*tdRTMRLen:], rtmr(i))
			}
			if edit != nil {
				edit(body)
			}
		}
		p.qeReportEdit = func(report []byte) {
			binary.LittleEndian.PutUint16(report[tdQEOffISVSVN:], tdQESVN)
		}
	})
}

func tdxReference() vmevidence.TDXReference {
	ref := vmevidence.TDXReference{
		MRTDs:      [][]byte{tdxMRTD()},
		MRConfigID: mrConfigID(),
		QESVNFloor: tdQESVN,
	}
	for i := range ref.RTMRs {
		ref.RTMRs[i] = rtmr(i)
	}
	for i := range ref.TEETCBSVNFloor {
		ref.TEETCBSVNFloor[i] = tdTEETCBSVN
	}
	return ref
}

func TestAppraiseTDX_AffirmsAQuoteMeetingItsReference(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	q := tdxAppraisalQuote(t, f, testNonce, nil)

	got, err := v.AppraiseTDX(context.Background(), q, nil, testNonce, tdxReference())
	if err != nil {
		t.Fatalf("AppraiseTDX: %v", err)
	}
	if !bytes.Equal(got.Result.Measurement, tdxMRTD()) {
		t.Errorf("Measurement = %x, want the MRTD", got.Result.Measurement)
	}
	if got.QESVN != tdQESVN {
		t.Errorf("QESVN = %d, want %d", got.QESVN, tdQESVN)
	}
	if want := [16]byte(bytes.Repeat([]byte{tdTEETCBSVN}, 16)); got.TEETCBSVN != want {
		t.Errorf("TEETCBSVN = %x, want %x", got.TEETCBSVN, want)
	}
	for i, r := range got.RTMRs {
		if !bytes.Equal(r, rtmr(i)) {
			t.Errorf("RTMR%d = %x, want %x", i, r, rtmr(i))
		}
	}
}

func TestAppraiseTDX_AffirmsUnnamedRegistersAndConfigIDWithAnyValue(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	q := tdxAppraisalQuote(t, f, testNonce, func(body []byte) {
		copy(body[tdBodyOffMRConfigID:], bytes.Repeat([]byte{0x77}, 48))
		copy(body[tdBodyOffRTMR0+3*tdRTMRLen:], bytes.Repeat([]byte{0x77}, tdRTMRLen))
	})
	ref := tdxReference()
	ref.MRConfigID = nil
	ref.RTMRs[3] = nil
	// A TEE_TCB_SVN above the floor in every component is accepted too.
	for i := range ref.TEETCBSVNFloor {
		ref.TEETCBSVNFloor[i] = tdTEETCBSVN - 1
	}
	ref.QESVNFloor = tdQESVN - 1

	got, err := v.AppraiseTDX(context.Background(), q, nil, testNonce, ref)
	if err != nil {
		t.Fatalf("AppraiseTDX: %v", err)
	}
	if !bytes.Equal(got.RTMRs[3], bytes.Repeat([]byte{0x77}, tdRTMRLen)) {
		t.Errorf("RTMR3 = %x, want the quote's", got.RTMRs[3])
	}
}

func TestAppraiseTDX_Refuses(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	otherNonce := bytes.Repeat([]byte{0xEE}, 32)

	cases := []struct {
		name  string
		nonce []byte // the quote's REPORTDATA; testNonce when nil
		edit  func(body []byte)
		ref   func(ref *vmevidence.TDXReference)
		want  error
	}{
		{name: "debug on", edit: func(b []byte) {
			binary.LittleEndian.PutUint64(b[tdBodyOffAttributes:], tdAttributeSeptVEOff|tdAttributeDebug)
		}, want: vmevidence.ErrDebugPolicy},
		{name: "TEE_TCB_SVN last component below floor", ref: func(ref *vmevidence.TDXReference) {
			ref.TEETCBSVNFloor[15] = tdTEETCBSVN + 1
		}, want: vmevidence.ErrTCBBelowFloor},
		{name: "TEE_TCB_SVN first component below floor", ref: func(ref *vmevidence.TDXReference) {
			ref.TEETCBSVNFloor[0] = tdTEETCBSVN + 1
		}, want: vmevidence.ErrTCBBelowFloor},
		{name: "QE ISVSVN below floor", ref: func(ref *vmevidence.TDXReference) {
			ref.QESVNFloor = tdQESVN + 1
		}, want: vmevidence.ErrTCBBelowFloor},
		{name: "REPORTDATA mismatch", nonce: otherNonce, want: vmevidence.ErrNonceMismatch},
		{name: "unknown MRTD", ref: func(ref *vmevidence.TDXReference) {
			ref.MRTDs = [][]byte{bytes.Repeat([]byte{0x02}, 48)}
		}, want: vmevidence.ErrMeasurement},
		{name: "other RTMR0", edit: func(b []byte) {
			b[tdBodyOffRTMR0] ^= 0x01
		}, want: vmevidence.ErrRuntimeRegister},
		{name: "other RTMR2", ref: func(ref *vmevidence.TDXReference) {
			ref.RTMRs[2] = rtmr(3)
		}, want: vmevidence.ErrRuntimeRegister},
		{name: "other MRCONFIGID", ref: func(ref *vmevidence.TDXReference) {
			ref.MRConfigID = bytes.Repeat([]byte{0x5A}, 48)
		}, want: vmevidence.ErrConfigID},
		{name: "no MRTD", ref: func(ref *vmevidence.TDXReference) {
			ref.MRTDs = nil
		}, want: vmevidence.ErrReference},
		{name: "short MRTD", ref: func(ref *vmevidence.TDXReference) {
			ref.MRTDs = [][]byte{tdxMRTD()[:32]}
		}, want: vmevidence.ErrReference},
		{name: "short RTMR", ref: func(ref *vmevidence.TDXReference) {
			ref.RTMRs[1] = rtmr(1)[:32]
		}, want: vmevidence.ErrReference},
		{name: "short MRCONFIGID", ref: func(ref *vmevidence.TDXReference) {
			ref.MRConfigID = mrConfigID()[:16]
		}, want: vmevidence.ErrReference},
		{name: "no TEE_TCB_SVN floor", ref: func(ref *vmevidence.TDXReference) {
			ref.TEETCBSVNFloor = [16]byte{}
		}, want: vmevidence.ErrReference},
		{name: "no QE ISVSVN floor", ref: func(ref *vmevidence.TDXReference) {
			ref.QESVNFloor = 0
		}, want: vmevidence.ErrReference},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nonce := testNonce
			if tc.nonce != nil {
				nonce = tc.nonce
			}
			q := tdxAppraisalQuote(t, f, nonce, tc.edit)
			ref := tdxReference()
			if tc.ref != nil {
				tc.ref(&ref)
			}
			got, err := v.AppraiseTDX(context.Background(), q, nil, testNonce, ref)
			if !errors.Is(err, tc.want) {
				t.Fatalf("AppraiseTDX error = %v, want %v", err, tc.want)
			}
			if got != nil {
				t.Errorf("AppraiseTDX returned %+v with a refusal", got)
			}
		})
	}
}

func TestAppraiseTDX_RefusesWhatVerifyRefuses(t *testing.T) {
	f := newTDXFixture(t)
	q := tdxAppraisalQuote(t, f, testNonce, nil)

	// No vm-vendor root: the PCK chain reaches nothing the store holds.
	v := newVerifier(t, newRoots(truststore.PurposeGeneral, f.root))
	if _, err := v.AppraiseTDX(context.Background(), q, nil, testNonce, tdxReference()); !errors.Is(err, vmevidence.ErrChain) {
		t.Fatalf("AppraiseTDX without a vm-vendor root: error = %v, want ErrChain", err)
	}

	// A truncated quote does not parse.
	v = newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	if _, err := v.AppraiseTDX(context.Background(), q[:len(q)-1], nil, testNonce, tdxReference()); !errors.Is(err, vmevidence.ErrMalformedEvidence) {
		t.Fatalf("AppraiseTDX of a truncated quote: error = %v, want ErrMalformedEvidence", err)
	}
}
