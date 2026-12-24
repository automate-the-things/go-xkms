package vmevidence

import (
	"bytes"
	"context"
	"crypto"
	"encoding/binary"
	"fmt"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

// TD report body fields only the appraisal reads (Intel TDX DCAP Quoting
// Library API, "TD Quote Body"), as offsets into the body.
const (
	tdxBodyOffTDAttributes = 120 // u64
	tdxBodyOffRTMR0        = 328
	tdxRTMRCount           = 4
	tdxRTMRLen             = 48

	// tdxAttributesTUD is the TUD ("TD under debug") group of TDATTRIBUTES,
	// bits 0 to 7, DEBUG being bit 0: with any of them set the host can
	// read the TD's memory and state, so the TD is untrusted.
	tdxAttributesTUD = 0xFF
)

// The environment under which a signed CoRIM names TDX measurements, in the
// named registers refvalue.RegisterTDXMRTD and refvalue.RegisterTDXRTMR0 to
// RegisterTDXRTMR3.
const (
	TDXReferenceVendor = "Intel"
	TDXReferenceModel  = "TDX"
)

// tdxRTMRNames are the named registers of RTMR[0..3].
var tdxRTMRNames = [tdxRTMRCount]string{
	refvalue.RegisterTDXRTMR0, refvalue.RegisterTDXRTMR1, refvalue.RegisterTDXRTMR2, refvalue.RegisterTDXRTMR3,
}

// TDXTCB is a TD's TEE_TCB_SVN: sixteen security version numbers, one per
// component of the TDX module and its loader, compared component by
// component.
type TDXTCB [tdxTEETCBSVNLen]byte

// belowFloor names the first component of t below floor's, or "" when every
// component is at or above it.
func (t TDXTCB) belowFloor(floor TDXTCB) string {
	for i := range t {
		if t[i] < floor[i] {
			return fmt.Sprintf("TEE_TCB_SVN component %d at %d, below %d", i, t[i], floor[i])
		}
	}
	return ""
}

// TDXReference is what a TDX quote is appraised against.
type TDXReference struct {
	// ReferenceValues names the tenant's stored, signed CoRIM that holds
	// the accepted measurements, read and verified as SNPReference's. Of
	// it, only reference values whose environment is vendor
	// TDXReferenceVendor, model TDXReferenceModel count, and one of them
	// must accept the quote whole: its SHA-384 refvalue.RegisterTDXMRTD
	// digests name the accepted MRTDs, and its RTMR registers the accepted
	// values of the RTMRs. An RTMR it does not name is not appraised and is
	// absent from TDXAppraisal.AppraisedRTMRs.
	ReferenceValues string
	// TEETCBFloor is the lowest TEE_TCB_SVN accepted, component by
	// component, so a TD on a rolled-back TDX module is refused. An
	// all-zero floor names no floor and refuses every quote.
	TEETCBFloor TDXTCB
	// QESVNFloor is the lowest ISVSVN of Intel's TD Quoting Enclave
	// accepted. Zero names no floor and refuses every quote.
	QESVNFloor uint16
}

// TDXAppraisal is the outcome of a TDX quote that AppraiseTDX affirmed.
type TDXAppraisal struct {
	// Result is the verified evidence: Result.Measurement is the MRTD, and
	// Result.TCBStatus the status Intel's TCB info gives the platform.
	Result *Result
	// TCB is the TD's TEE_TCB_SVN, at or above the reference floor.
	TCB TDXTCB
	// QESVN is the Quoting Enclave's ISVSVN, at or above the floor.
	QESVN uint16
	// RTMRs are the TD's runtime measurement registers RTMR[0..3].
	RTMRs [tdxRTMRCount][]byte
	// AppraisedRTMRs are the indexes n of the RTMRs that the accepting
	// reference value names, each of which matched; the others were not
	// appraised.
	AppraisedRTMRs []int
}

// AppraiseTDX verifies a TDX quote as Verify does, then appraises it against
// ref: the TD must not be under debug, its TEE_TCB_SVN must be at or above
// ref.TEETCBFloor in every component and the Quoting Enclave's ISVSVN at or
// above ref.QESVNFloor, and one reference value of ref.ReferenceValues must
// accept its MRTD together with every RTMR that reference value names.
//
// The REPORTDATA must equal binding.ReportData(), the key-release contract's
// binding digest, which is the same for an SEV-SNP report and a TDX quote:
// a quote never passes for another key, nonce or algorithm parameters.
//
// store holds the tenant's reference values; the appraisal makes no network
// call. The Verifier must hold the tenant's collateral view
// (WithCollateral), against which Verify checks the PCK chain's revocation,
// the platform's TCB level and the Quoting Enclave's identity: without it,
// or with collateral missing or expired, the refusal wraps
// collateral.ErrCollateralUnavailable, and a revoked chain member wraps
// collateral.ErrRevoked. Every other refusal wraps one of this package's or
// package collateral's sentinels.
func (v *Verifier) AppraiseTDX(ctx context.Context, store ReferenceStore, quote []byte, binding SNPBinding, ref TDXReference) (*TDXAppraisal, error) {
	if err := checkTDXReference(ref); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, fmt.Errorf("%w: no reference store", ErrReference)
	}
	reportData, err := binding.ReportData()
	if err != nil {
		return nil, err
	}
	res, err := v.Verify(ctx, enclave.Evidence{Format: confidentialvm.FormatTDXQuote, Data: quote}, nil, reportData[:])
	if err != nil {
		return nil, err
	}
	if !res.CollateralChecked {
		// No verdict before the collateral is checked, as for SEV-SNP.
		return nil, fmt.Errorf("%w: the verifier has no collateral cache", collateral.ErrCollateralUnavailable)
	}
	q, err := parseTDXQuote(quote)
	if err != nil {
		return nil, err
	}
	attrs := binary.LittleEndian.Uint64(q.body[tdxBodyOffTDAttributes:])
	if attrs&tdxAttributesTUD != 0 {
		return nil, fmt.Errorf("%w: TDATTRIBUTES %#x puts the TD under debug", ErrDebugPolicy, attrs)
	}
	out := &TDXAppraisal{Result: res, QESVN: binary.LittleEndian.Uint16(q.qeReport[qeReportOffISVSVN:])}
	copy(out.TCB[:], q.body[tdxBodyOffTEETCBSVN:])
	if below := out.TCB.belowFloor(ref.TEETCBFloor); below != "" {
		return nil, fmt.Errorf("%w: %s", ErrTCBBelowFloor, below)
	}
	if out.QESVN < ref.QESVNFloor {
		return nil, fmt.Errorf("%w: QE ISVSVN %d below %d", ErrTCBBelowFloor, out.QESVN, ref.QESVNFloor)
	}
	for n := range out.RTMRs {
		off := tdxBodyOffRTMR0 + n*tdxRTMRLen
		out.RTMRs[n] = bytes.Clone(q.body[off : off+tdxRTMRLen])
	}
	manifest, err := v.verifiedReferenceValues(ctx, store, ref.ReferenceValues)
	if err != nil {
		return nil, err
	}
	if out.AppraisedRTMRs, err = matchTDXTriples(ref.ReferenceValues, manifest, res.Measurement, out.RTMRs); err != nil {
		return nil, err
	}
	return out, nil
}

// checkTDXReference refuses a reference that would accept every quote: no
// reference values named, no TEE TCB floor or no QE SVN floor.
func checkTDXReference(ref TDXReference) error {
	if ref.ReferenceValues == "" {
		return fmt.Errorf("%w: no reference values named", ErrReference)
	}
	if ref.TEETCBFloor == (TDXTCB{}) {
		return fmt.Errorf("%w: no TEE_TCB_SVN floor", ErrReference)
	}
	if ref.QESVNFloor == 0 {
		return fmt.Errorf("%w: no QE ISVSVN floor", ErrReference)
	}
	return nil
}

// matchTDXTriples returns the RTMR indexes appraised by the first TDX triple
// of the signed reference values that accepts the quote whole: its MRTD,
// then, in that same triple, every RTMR it names. Values are never combined
// from several triples. A TDX triple that states what the appraisal cannot
// evaluate refuses the document (tdxTripleDigests), so no constraint a
// signer wrote is silently dropped.
func matchTDXTriples(name string, manifest *refvalue.Manifest, mrtd []byte, rtmrs [tdxRTMRCount][]byte) ([]int, error) {
	var accepted []int
	var rtmrErr error
	triples, matched := 0, false
	for _, rv := range manifest.ReferenceValues {
		if rv.Environment.Vendor != TDXReferenceVendor || rv.Environment.Model != TDXReferenceModel {
			continue
		}
		triples++
		digests, err := tdxTripleDigests(rv)
		if err != nil {
			return nil, fmt.Errorf("%w: reference values %q: %w", ErrReference, name, err)
		}
		if matched || !oneOf(mrtd, digests[refvalue.RegisterTDXMRTD]) {
			continue
		}
		appraised, err := matchRTMRs(digests, rtmrs)
		if err != nil {
			if rtmrErr == nil {
				rtmrErr = err
			}
			continue
		}
		accepted, matched = appraised, true
	}
	switch {
	case matched:
		return accepted, nil
	case rtmrErr != nil:
		return nil, rtmrErr
	case triples == 0:
		return nil, fmt.Errorf("%w: reference values %q name no TDX measurement", ErrReference, name)
	}
	return nil, fmt.Errorf("%w: MRTD %x", ErrMeasurement, mrtd)
}

// matchRTMRs holds each RTMR that digests names to one of its values and
// returns the indexes it held.
func matchRTMRs(digests map[string][][]byte, rtmrs [tdxRTMRCount][]byte) ([]int, error) {
	var appraised []int
	for n, reg := range tdxRTMRNames {
		want, named := digests[reg]
		if !named {
			continue
		}
		if !oneOf(rtmrs[n], want) {
			return nil, fmt.Errorf("%w: RTMR[%d] %x", ErrMeasurement, n, rtmrs[n])
		}
		appraised = append(appraised, n)
	}
	return appraised, nil
}

// tdxTripleDigests returns the SHA-384 digests of each register a TDX triple
// names. It refuses a triple the appraisal would otherwise hold a quote to
// only in part: one scoped by a selector, one with no MRTD, one naming
// another platform's register, and a register with no SHA-384 digest or with
// a value that is not a digest (a 64-bit minimum cannot state TEE_TCB_SVN's
// sixteen components, so the floor is TDXReference's).
func tdxTripleDigests(rv refvalue.ReferenceValue) (map[string][][]byte, error) {
	env := rv.Environment
	if env.Instance != "" || env.Layer != nil || env.Index != nil || env.Group != "" {
		return nil, fmt.Errorf("a TDX triple scoped by a selector the appraisal cannot evaluate")
	}
	one := &refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{rv}}
	regs, err := one.Registers()
	if err != nil {
		return nil, err
	}
	if len(regs[refvalue.RegisterTDXMRTD]) == 0 {
		return nil, fmt.Errorf("a TDX triple that names no %s", refvalue.RegisterTDXMRTD)
	}
	out := make(map[string][][]byte, len(regs))
	for reg, measurements := range regs {
		if reg == refvalue.RegisterSNPMeasurement || reg == refvalue.RegisterSNPHostData {
			return nil, fmt.Errorf("a TDX triple that names %s", reg)
		}
		for _, m := range measurements {
			if m.SVN != nil || m.MinSVN != nil || m.RawValue != nil {
				return nil, fmt.Errorf("%s states a value that is not a digest", reg)
			}
		}
		digests, err := one.RegisterDigests(reg, crypto.SHA384)
		if err != nil {
			return nil, err
		}
		if len(digests) == 0 {
			return nil, fmt.Errorf("%s has no SHA-384 digest", reg)
		}
		out[reg] = digests
	}
	return out, nil
}
