package vmevidence

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

// TD report body fields AppraiseTDX reads, as offsets into the 584-byte
// TDX 1.0 report body of a version 4 quote (Intel TDX DCAP Quote Generation
// Library and Quote Verification Library, Appendix A.3.2).
const (
	tdxBodyOffTEETCBSVN    = 0
	tdxTEETCBSVNLen        = 16
	tdxBodyOffTDAttributes = 120
	tdxBodyOffMRConfigID   = 184
	tdxMRConfigIDLen       = 48
	tdxBodyOffRTMR0        = 328
	tdxRTMRLen             = 48
	tdxRTMRCount           = 4

	// tdxAttributeDebug is TDATTRIBUTES bit 0 (TUD.DEBUG): the TD is
	// debuggable and its memory is readable by the host.
	tdxAttributeDebug = 1 << 0

	// qeReportOffISVSVN is the QE report's ISVSVN, after its ISVPRODID.
	qeReportOffISVSVN = qeReportOffISVProdID + 2
)

// TDXReference is what AppraiseTDX holds a TD quote to.
type TDXReference struct {
	// MRTDs are the accepted build-time measurements of the TD, 48 bytes
	// each. The quote's MRTD must equal one of them; an empty list refuses
	// every quote.
	MRTDs [][]byte
	// RTMRs names, by index, the value each runtime measurement register
	// must hold: 48 bytes, or nil when the reference does not name that
	// register.
	RTMRs [tdxRTMRCount][]byte
	// MRConfigID, when not nil, is the 48-byte MRCONFIGID the quote must
	// carry.
	MRConfigID []byte
	// TEETCBSVNFloor is the lowest TEE_TCB_SVN accepted, component by
	// component, so a TDX module rolled back to an older version is
	// refused. A floor with every component zero names no floor and
	// refuses every quote.
	TEETCBSVNFloor [tdxTEETCBSVNLen]byte
	// QESVNFloor is the lowest ISVSVN of Intel's TD Quoting Enclave
	// accepted. Zero names no floor and refuses every quote.
	QESVNFloor uint16
}

// TDXAppraisal is a TD quote that met its reference values.
type TDXAppraisal struct {
	// Result is the verified evidence; its Measurement is the MRTD.
	Result *Result
	// TEETCBSVN is the quote's TEE_TCB_SVN, at or above the reference
	// floor in every component.
	TEETCBSVN [tdxTEETCBSVNLen]byte
	// QESVN is the Quoting Enclave's ISVSVN, at or above the reference
	// floor.
	QESVN uint16
	// RTMRs are the quote's four runtime measurement registers.
	RTMRs [tdxRTMRCount][]byte
}

// AppraiseTDX verifies a version 4 TD quote as Verify does, then appraises
// it against ref: the TD must not be debuggable, its TEE_TCB_SVN must be at
// or above the floor in every component and its Quoting Enclave's ISVSVN at
// or above the QE floor, its MRTD must be a reference one, every RTMR the
// reference names must hold the named value, and its MRCONFIGID must be the
// reference's when that is named. Reference values that would accept every
// quote are refused with ErrReference before the quote is read.
func (v *Verifier) AppraiseTDX(ctx context.Context, quote []byte, chain [][]byte, nonce []byte, ref TDXReference) (*TDXAppraisal, error) {
	if err := checkTDXReference(ref); err != nil {
		return nil, err
	}
	res, err := v.Verify(ctx, enclave.Evidence{Format: confidentialvm.FormatTDXQuote, Data: quote}, chain, nonce)
	if err != nil {
		return nil, err
	}
	// Verify parsed this quote; parsing it again cannot fail.
	q, err := parseTDXQuote(quote)
	if err != nil {
		return nil, err
	}
	attrs := binary.LittleEndian.Uint64(q.body[tdxBodyOffTDAttributes:])
	if attrs&tdxAttributeDebug != 0 {
		return nil, fmt.Errorf("%w: TDATTRIBUTES %#x allow debugging", ErrDebugPolicy, attrs)
	}
	var svn [tdxTEETCBSVNLen]byte
	copy(svn[:], q.body[tdxBodyOffTEETCBSVN:])
	for i := range svn {
		if svn[i] < ref.TEETCBSVNFloor[i] {
			return nil, fmt.Errorf("%w: TEE_TCB_SVN component %d is %d, floor %d", ErrTCBBelowFloor, i, svn[i], ref.TEETCBSVNFloor[i])
		}
	}
	qeSVN := binary.LittleEndian.Uint16(q.qeReport[qeReportOffISVSVN:])
	if qeSVN < ref.QESVNFloor {
		return nil, fmt.Errorf("%w: QE ISVSVN %d, floor %d", ErrTCBBelowFloor, qeSVN, ref.QESVNFloor)
	}
	if !oneOf(res.Measurement, ref.MRTDs) {
		return nil, fmt.Errorf("%w: MRTD %x", ErrMeasurement, res.Measurement)
	}
	var rtmrs [tdxRTMRCount][]byte
	for i := range rtmrs {
		off := tdxBodyOffRTMR0 + i*tdxRTMRLen
		rtmrs[i] = bytes.Clone(q.body[off : off+tdxRTMRLen])
		if ref.RTMRs[i] != nil && !bytes.Equal(rtmrs[i], ref.RTMRs[i]) {
			return nil, fmt.Errorf("%w: RTMR%d %x", ErrRuntimeRegister, i, rtmrs[i])
		}
	}
	if ref.MRConfigID != nil {
		got := q.body[tdxBodyOffMRConfigID : tdxBodyOffMRConfigID+tdxMRConfigIDLen]
		if !bytes.Equal(got, ref.MRConfigID) {
			return nil, fmt.Errorf("%w: MRCONFIGID %x", ErrConfigID, got)
		}
	}
	return &TDXAppraisal{Result: res, TEETCBSVN: svn, QESVN: qeSVN, RTMRs: rtmrs}, nil
}

// checkTDXReference refuses reference values that would accept every quote
// or that carry a value of the wrong size.
func checkTDXReference(ref TDXReference) error {
	if len(ref.MRTDs) == 0 {
		return fmt.Errorf("%w: no MRTD", ErrReference)
	}
	for i, m := range ref.MRTDs {
		if len(m) != tdxMRTDLen {
			return fmt.Errorf("%w: MRTD %d of %d bytes, want %d", ErrReference, i, len(m), tdxMRTDLen)
		}
	}
	for i, r := range ref.RTMRs {
		if r != nil && len(r) != tdxRTMRLen {
			return fmt.Errorf("%w: RTMR%d of %d bytes, want %d", ErrReference, i, len(r), tdxRTMRLen)
		}
	}
	if ref.MRConfigID != nil && len(ref.MRConfigID) != tdxMRConfigIDLen {
		return fmt.Errorf("%w: MRCONFIGID of %d bytes, want %d", ErrReference, len(ref.MRConfigID), tdxMRConfigIDLen)
	}
	if ref.TEETCBSVNFloor == ([tdxTEETCBSVNLen]byte{}) {
		return fmt.Errorf("%w: no TEE_TCB_SVN floor", ErrReference)
	}
	if ref.QESVNFloor == 0 {
		return fmt.Errorf("%w: no QE ISVSVN floor", ErrReference)
	}
	return nil
}
