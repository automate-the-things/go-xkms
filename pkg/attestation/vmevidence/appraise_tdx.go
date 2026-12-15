package vmevidence

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

// TD report body fields the appraisal reads (Intel TDX DCAP Quoting Library
// API, "TD Quote Body"), as offsets into the body, and the QE report's
// ISVSVN (an SGX REPORT body).
const (
	tdxBodyOffTEETCBSVN    = 0
	tdxTEETCBSVNLen        = 16
	tdxBodyOffTDAttributes = 120
	tdxBodyOffRTMR0        = 328
	tdxRTMRCount           = 4
	tdxRTMRLen             = 48

	qeReportOffISVSVN = 258 // u16

	// tdxAttributeDebug is TDATTRIBUTES bit 0: the TD runs in debug mode,
	// so the host can read its memory and state.
	tdxAttributeDebug = 1 << 0
)

// The environment and registers under which a signed CoRIM names TDX
// measurements. Registers follow the confidential-computing measurement
// register index: MRTD is 0 and RTMR[n] is n+1.
const (
	TDXReferenceVendor = "Intel"
	TDXReferenceModel  = "TDX"
	TDXMRTDRegister    = 0
	TDXRTMR0Register   = 1
)

// TDXTCB is a TD's TEE_TCB_SVN: sixteen security version numbers, one per
// TCB component of the TDX module and its SEAM loader, compared component
// by component.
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
	// it, only SHA-384 digests in a reference value whose environment is
	// vendor TDXReferenceVendor, model TDXReferenceModel count: register
	// TDXMRTDRegister names the accepted MRTDs (a CoRIM naming none refuses
	// every quote), and register TDXRTMR0Register+n the accepted values of
	// RTMR[n]. An RTMR the CoRIM names must match one of its values; one it
	// does not name is not appraised and is absent from
	// TDXAppraisal.AppraisedRTMRs.
	ReferenceValues string
	// TEETCBFloor is the lowest TEE_TCB_SVN accepted, component by
	// component, so a TD on a rolled-back TDX module is refused. An
	// all-zero floor names no floor and refuses every quote.
	TEETCBFloor TDXTCB
	// QESVNFloor is the lowest ISVSVN of Intel's TD Quoting Enclave
	// accepted, so a quote from a QE with a known flaw is refused. Zero
	// names no floor and refuses every quote.
	QESVNFloor uint16
}

// tdxBindingDomain separates a TD quote's REPORTDATA digest from an SEV-SNP
// report's and from every other use of SHA-512 over the same inputs.
const tdxBindingDomain = "go-xkms vmevidence TDX REPORTDATA v1"

// TDXBinding is what a TD quote's REPORTDATA binds: the verifier's
// challenge, the protocol and the recipient public key, as SNPBinding for
// an SEV-SNP report, under its own domain label.
type TDXBinding SNPBinding

// ReportData returns the 64-byte REPORTDATA b binds, computed as
// SNPBinding.ReportData under the TDX domain label. A binding with no
// challenge (or one under 16 bytes), no protocol or no recipient key is
// refused with ErrUnbound.
func (b TDXBinding) ReportData() ([reportDataSize]byte, error) {
	return bindReportData(tdxBindingDomain, b.Challenge, b.Protocol, b.RecipientKey)
}

// TDXCollateral is a tenant's cache of TDX appraisal collateral, filled
// ahead of appraisal: AppraiseTDX reads it and makes no network call.
type TDXCollateral interface {
	// IntelCRL returns the DER certificate revocation list Intel's PCS
	// publishes for the CA whose subject CN is issuer ("Intel SGX Root CA"
	// lists the PCK CAs; "Intel SGX PCK Platform CA" and "Intel SGX PCK
	// Processor CA" list PCK certificates), as the tenant's cache holds it:
	// nil when none is cached.
	IntelCRL(ctx context.Context, issuer string) ([]byte, error)
	ReferenceStore
}

// TDXAppraisal is the outcome of a TDX quote that AppraiseTDX affirmed.
type TDXAppraisal struct {
	// Result is the verified evidence; Result.Measurement is the MRTD.
	Result *Result
	// TCB is the TD's TEE_TCB_SVN, at or above the reference floor.
	TCB TDXTCB
	// QESVN is the Quoting Enclave's ISVSVN, at or above the floor.
	QESVN uint16
	// RTMRs are the TD's runtime measurement registers RTMR[0..3].
	RTMRs [tdxRTMRCount][]byte
	// AppraisedRTMRs are the indexes n of the RTMRs the reference values
	// name, each of which matched; the others were not appraised.
	AppraisedRTMRs []int
}

// AppraiseTDX verifies a TDX quote as Verify does (the PCK chain to the
// store's Intel root, the QE report's signature and identity, the quote
// signature and the QE's binding of the attestation key), then appraises
// it against ref: the TD must not be in debug mode, its TEE_TCB_SVN must be
// at or above ref.TEETCBFloor in every component, the QE's ISVSVN at or
// above ref.QESVNFloor, its MRTD one the reference values name, and each
// RTMR the reference values name one of its values. The REPORTDATA must
// equal binding.ReportData(), so the same quote never passes for another
// key, challenge or protocol. Every refusal wraps one of the package's
// sentinels.
//
// coll is the tenant's cached collateral; the appraisal makes no network
// call. For each certificate of the verified chain below the root, coll
// must hold its issuer's CRL, signed by that issuer, current at the time of
// the appraisal, and not listing it: missing, stale or unauthenticated
// collateral is refused with ErrCollateral, a revoked chain member with
// ErrRevoked.
func (v *Verifier) AppraiseTDX(ctx context.Context, coll TDXCollateral, quote []byte, binding TDXBinding, ref TDXReference) (*TDXAppraisal, error) {
	if err := checkTDXReference(ref); err != nil {
		return nil, err
	}
	if coll == nil {
		return nil, fmt.Errorf("%w: no collateral", ErrCollateral)
	}
	reportData, err := binding.ReportData()
	if err != nil {
		return nil, err
	}
	res, err := v.Verify(ctx, enclave.Evidence{Format: confidentialvm.FormatTDXQuote, Data: quote}, nil, reportData[:])
	if err != nil {
		return nil, err
	}
	// Verify parsed the quote, so its body and QE report are whole.
	q, err := parseTDXQuote(quote)
	if err != nil {
		return nil, err
	}
	attrs := binary.LittleEndian.Uint64(q.body[tdxBodyOffTDAttributes:])
	if attrs&tdxAttributeDebug != 0 {
		return nil, fmt.Errorf("%w: TDATTRIBUTES %#x has DEBUG set", ErrDebugPolicy, attrs)
	}
	if err := checkTDXRevocation(ctx, coll, res.Chain, v.now()); err != nil {
		return nil, err
	}
	var tcb TDXTCB
	copy(tcb[:], q.body[tdxBodyOffTEETCBSVN:])
	if below := tcb.belowFloor(ref.TEETCBFloor); below != "" {
		return nil, fmt.Errorf("%w: %s", ErrTCBBelowFloor, below)
	}
	qeSVN := binary.LittleEndian.Uint16(q.qeReport[qeReportOffISVSVN:])
	if qeSVN < ref.QESVNFloor {
		return nil, fmt.Errorf("%w: QE ISVSVN %d below %d", ErrTCBBelowFloor, qeSVN, ref.QESVNFloor)
	}

	manifest, err := v.verifiedReferenceValues(ctx, coll, ref.ReferenceValues)
	if err != nil {
		return nil, err
	}
	mrtds := registerDigests(manifest, TDXReferenceVendor, TDXReferenceModel, TDXMRTDRegister, crypto.SHA384, tdxMRTDLen)
	if len(mrtds) == 0 {
		return nil, fmt.Errorf("%w: reference values %q name no SHA-384 TDX MRTD", ErrReference, ref.ReferenceValues)
	}
	if !oneOf(res.Measurement, mrtds) {
		return nil, fmt.Errorf("%w: MRTD %x", ErrMeasurement, res.Measurement)
	}
	out := &TDXAppraisal{Result: res, TCB: tcb, QESVN: qeSVN}
	for n := range tdxRTMRCount {
		off := tdxBodyOffRTMR0 + n*tdxRTMRLen
		out.RTMRs[n] = bytes.Clone(q.body[off : off+tdxRTMRLen])
		want := registerDigests(manifest, TDXReferenceVendor, TDXReferenceModel, uint64(TDXRTMR0Register+n), crypto.SHA384, tdxRTMRLen)
		if len(want) == 0 {
			continue
		}
		if !oneOf(out.RTMRs[n], want) {
			return nil, fmt.Errorf("%w: RTMR[%d] %x", ErrMeasurement, n, out.RTMRs[n])
		}
		out.AppraisedRTMRs = append(out.AppraisedRTMRs, n)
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

// checkTDXRevocation refuses a verified PCK chain (leaf first, ending at
// Intel's root) unless coll holds, for each certificate below the root, a
// current CRL its issuer signed that does not list it.
func checkTDXRevocation(ctx context.Context, coll TDXCollateral, chain []*x509.Certificate, now time.Time) error {
	if len(chain) < 2 {
		return fmt.Errorf("%w: a verified chain of %d certificates", ErrChain, len(chain))
	}
	for i, cert := range chain[:len(chain)-1] {
		issuer := chain[i+1]
		name := issuer.Subject.CommonName
		der, err := coll.IntelCRL(ctx, name)
		if err != nil {
			return fmt.Errorf("%w: read the %q CRL: %w", ErrCollateral, name, err)
		}
		if err := checkCRL(der, fmt.Sprintf("%q", name), issuer, []*x509.Certificate{cert}, now); err != nil {
			return err
		}
	}
	return nil
}
