package vmevidence

import (
	"bytes"
	"context"
	"crypto"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

// TD report body fields only the appraisal reads (Intel TDX DCAP Quoting
// Library API, "TD Quote Body"), as offsets into the body.
const (
	tdxBodyOffTDAttributes = 120 // u64
	tdxBodyOffMRConfigID   = 184
	tdxMRConfigIDLen       = 48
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

// raise returns the component-wise maximum of t and o.
func (t TDXTCB) raise(o TDXTCB) TDXTCB {
	for i := range t {
		t[i] = max(t[i], o[i])
	}
	return t
}

// tdxTCBFromMinSVN reads a signed minimum as the TEE_TCB_SVN it stands for:
// the first eight components in the order the quote holds them, so component
// 0 is the lowest byte. The last eight, which 64 bits cannot state, are zero.
func tdxTCBFromMinSVN(minSVN uint64) TDXTCB {
	var t TDXTCB
	binary.LittleEndian.PutUint64(t[:], minSVN)
	return t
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
	// absent from TDXAppraisal.AppraisedRTMRs. That reference value must
	// also sign the TCB floor: every one of its MRTD measurements states a
	// non-zero minimum (MinSVN), the first eight TEE_TCB_SVN components as
	// the quote holds them, component 0 in the lowest byte. One that
	// states none accepts no quote.
	ReferenceValues string
	// TEETCBFloor, when not nil, raises the signed minimum component by
	// component. It never stands in for one. Only it can set a floor for
	// the last eight components, which a 64-bit minimum cannot state. An
	// all-zero floor names no floor and refuses every quote.
	TEETCBFloor *TDXTCB
	// QESVNFloor is the lowest ISVSVN of Intel's TD Quoting Enclave
	// accepted. No register of the signed CoRIM names it. Zero names no
	// floor and refuses every quote.
	QESVNFloor uint16
}

// TDXAppraisal is the outcome of a TDX quote that AppraiseTDX affirmed.
type TDXAppraisal struct {
	// Result is the verified evidence: Result.Measurement is the MRTD, and
	// Result.TCBStatus the status Intel's TCB info gives the platform.
	Result *Result
	// TCB is the TD's TEE_TCB_SVN, at or above the signed floor.
	TCB TDXTCB
	// QESVN is the Quoting Enclave's ISVSVN, at or above the floor.
	QESVN uint16
	// RTMRs are the TD's runtime measurement registers RTMR[0..3].
	RTMRs [tdxRTMRCount][]byte
	// AppraisedRTMRs are the indexes n of the RTMRs that the accepting
	// reference value names, each of which matched; the others were not
	// appraised, so their values are reported and not proven.
	AppraisedRTMRs []int
	// MRConfigID is the TD's MRCONFIGID, the 48 bytes the host gave the TD
	// as its configuration when it was built. It was NOT judged: AppraiseTDX
	// compares it with nothing, so a quote is affirmed whatever it holds,
	// and a caller must not take it as approved.
	MRConfigID []byte
}

// AppraiseTDX verifies a TDX quote as Verify does, then appraises it against
// ref: the TD must not be under debug, the Quoting Enclave's ISVSVN must be
// at or above ref.QESVNFloor, and one reference value of ref.ReferenceValues
// must accept the quote whole: its MRTD, then in that same reference value
// every RTMR it names and its TCB floor (the signed minimum, which it must
// state, raised by ref.TEETCBFloor), which TEE_TCB_SVN must reach in every
// component. MRCONFIGID is not judged: TDXAppraisal.MRConfigID reports it.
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
	out.MRConfigID = bytes.Clone(q.body[tdxBodyOffMRConfigID : tdxBodyOffMRConfigID+tdxMRConfigIDLen])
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
	ev := tdxTripleEvidence{mrtd: res.Measurement, rtmrs: out.RTMRs, tcb: out.TCB}
	if out.AppraisedRTMRs, err = matchTDXTriples(ref.ReferenceValues, manifest, ev, ref.TEETCBFloor); err != nil {
		return nil, err
	}
	return out, nil
}

// checkTDXReference refuses a reference that would accept every quote: no
// reference values named, a TEE TCB floor of zero or no QE SVN floor.
func checkTDXReference(ref TDXReference) error {
	if ref.ReferenceValues == "" {
		return fmt.Errorf("%w: no reference values named", ErrReference)
	}
	if ref.TEETCBFloor != nil && *ref.TEETCBFloor == (TDXTCB{}) {
		return fmt.Errorf("%w: a TEE_TCB_SVN floor of zero", ErrReference)
	}
	if ref.QESVNFloor == 0 {
		return fmt.Errorf("%w: no QE ISVSVN floor", ErrReference)
	}
	return nil
}

// tdxTripleEvidence is what a TDX reference-value triple is matched against.
type tdxTripleEvidence struct {
	mrtd  []byte
	rtmrs [tdxRTMRCount][]byte
	tcb   TDXTCB
}

// tdxTripleRefusals are the reasons checkTDXTriple refuses a triple for, in
// the order matchTDXTriples prefers them: a TCB below the floor, for that
// triple accepts everything else of the quote; another RTMR; and a triple
// the appraisal cannot evaluate or that signs no usable TCB minimum.
var tdxTripleRefusals = [...]error{ErrTCBBelowFloor, ErrMeasurement, ErrReference}

// matchTDXTriples affirms ev when one TDX triple of the signed reference
// values accepts it whole, never by values taken from several triples, and
// returns the indexes of the RTMRs that triple names. The digests of every
// TDX triple are read before any is matched, so a malformed one refuses the
// reference values wherever it stands in them (tdxTripleDigests).
//
// When several triples state the MRTD and none accepts ev, the refusal is
// the one that stands first in tdxTripleRefusals, whatever the order of the
// triples.
func matchTDXTriples(name string, manifest *refvalue.Manifest, ev tdxTripleEvidence, policyFloor *TDXTCB) ([]int, error) {
	type candidate struct {
		env     refvalue.Environment
		regs    map[string][]refvalue.Measurement
		digests map[string][][]byte
	}
	var candidates []candidate
	for _, rv := range manifest.ReferenceValues {
		if rv.Environment.Vendor != TDXReferenceVendor || rv.Environment.Model != TDXReferenceModel {
			continue
		}
		regs, digests, err := tdxTripleDigests(rv)
		if err != nil {
			return nil, fmt.Errorf("%w: reference values %q: %w", ErrReference, name, err)
		}
		candidates = append(candidates, candidate{env: rv.Environment, regs: regs, digests: digests})
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w: reference values %q name no TDX measurement", ErrReference, name)
	}
	var refusal error
	for _, c := range candidates {
		if !oneOf(ev.mrtd, c.digests[refvalue.RegisterTDXMRTD]) {
			continue
		}
		appraised, err := checkTDXTriple(name, c.env, c.regs[refvalue.RegisterTDXMRTD], c.digests, ev, policyFloor)
		if err == nil {
			return appraised, nil
		}
		if refusal == nil || refusalRank(tdxTripleRefusals[:], err) < refusalRank(tdxTripleRefusals[:], refusal) {
			refusal = err
		}
	}
	if refusal != nil {
		return nil, refusal
	}
	return nil, fmt.Errorf("%w: MRTD %x", ErrMeasurement, ev.mrtd)
}

// checkTDXTriple checks the rest of a triple whose MRTD ev matched, launches
// being its MRTD measurements: its selectors, every RTMR it names and its TCB
// floor. It returns the indexes of those RTMRs. A selector is present when
// its type is set, whatever its value, so an empty one is refused too.
func checkTDXTriple(name string, env refvalue.Environment, launches []refvalue.Measurement, digests map[string][][]byte, ev tdxTripleEvidence, policyFloor *TDXTCB) ([]int, error) {
	if env.Layer != nil || env.InstanceType != "" || env.GroupType != "" {
		return nil, fmt.Errorf("%w: reference values %q: a triple scoped by a selector the appraisal cannot evaluate", ErrReference, name)
	}
	var appraised []int
	for n, reg := range tdxRTMRNames {
		want, named := digests[reg]
		if !named {
			continue
		}
		if !oneOf(ev.rtmrs[n], want) {
			return nil, fmt.Errorf("%w: RTMR[%d] %x", ErrMeasurement, n, ev.rtmrs[n])
		}
		appraised = append(appraised, n)
	}
	floor, err := tdxTripleFloor(name, launches, policyFloor)
	if err != nil {
		return nil, err
	}
	if below := ev.tcb.belowFloor(floor); below != "" {
		return nil, fmt.Errorf("%w: %s", ErrTCBBelowFloor, below)
	}
	return appraised, nil
}

// tdxTripleFloor is a triple's TCB floor: the highest signed minimum its
// MRTD measurements state (tdxTCBFromMinSVN), raised component by component
// to the policy floor, which can only tighten it. Every MRTD measurement
// must state one; a triple whose minimums are all zero accepts nothing,
// whatever the policy floor. An exact SVN is no minimum and is refused.
func tdxTripleFloor(name string, launches []refvalue.Measurement, policyFloor *TDXTCB) (TDXTCB, error) {
	var floor TDXTCB
	for _, m := range launches {
		if m.SVN != nil {
			return floor, fmt.Errorf("%w: reference values %q: an MRTD states an exact SVN, want a minimum", ErrReference, name)
		}
		if m.MinSVN == nil {
			return floor, fmt.Errorf("%w: reference values %q: an MRTD signs no TCB minimum", ErrReference, name)
		}
		floor = floor.raise(tdxTCBFromMinSVN(*m.MinSVN))
	}
	if floor == (TDXTCB{}) {
		return floor, fmt.Errorf("%w: reference values %q: the triple signs a TCB minimum of zero", ErrReference, name)
	}
	if policyFloor != nil {
		floor = floor.raise(*policyFloor)
	}
	return floor, nil
}

// tdxTripleDigests returns the measurements of each register a TDX triple
// names and their SHA-384 digests. It refuses a triple that names no MRTD or
// another platform's register, and a register with no SHA-384 digest or with
// a value the appraisal would not compare: a raw value, or an SVN on any
// register but the MRTD, whose minimum is the TCB floor.
func tdxTripleDigests(rv refvalue.ReferenceValue) (map[string][]refvalue.Measurement, map[string][][]byte, error) {
	one := &refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{rv}}
	regs, err := one.Registers()
	if err != nil {
		return nil, nil, err
	}
	if len(regs[refvalue.RegisterTDXMRTD]) == 0 {
		return nil, nil, fmt.Errorf("a TDX triple that names no %s", refvalue.RegisterTDXMRTD)
	}
	out := make(map[string][][]byte, len(regs))
	for reg, measurements := range regs {
		if reg != refvalue.RegisterTDXMRTD && !slices.Contains(tdxRTMRNames[:], reg) {
			return nil, nil, fmt.Errorf("a TDX triple that names %s", reg)
		}
		for _, m := range measurements {
			if m.RawValue != nil || (reg != refvalue.RegisterTDXMRTD && (m.SVN != nil || m.MinSVN != nil)) {
				return nil, nil, fmt.Errorf("%s states a value that is not a digest", reg)
			}
		}
		digests, err := one.RegisterDigests(reg, crypto.SHA384)
		if err != nil {
			return nil, nil, err
		}
		if len(digests) == 0 {
			return nil, nil, fmt.Errorf("%s has no SHA-384 digest", reg)
		}
		out[reg] = digests
	}
	return regs, out, nil
}
