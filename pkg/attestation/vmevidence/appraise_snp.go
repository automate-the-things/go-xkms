package vmevidence

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

// SEV-SNP ATTESTATION_REPORT fields the appraisal reads (AMD SEV-SNP
// firmware ABI, table "ATTESTATION_REPORT Structure").
const (
	snpOffPolicy   = 0x08
	snpOffVMPL     = 0x30
	snpOffHostData = 0xC0
	snpHostDataLen = 32

	// snpPolicyDebug is GUEST_POLICY bit 19: the hypervisor may debug the
	// guest, so its memory is not confidential.
	snpPolicyDebug = 1 << 19
)

// SNPTCB is an SEV-SNP TCB version read as its security patch levels
// (Milan and Genoa layout: bootloader, TEE, SNP and microcode).
type SNPTCB struct {
	Bootloader uint8
	TEE        uint8
	SNP        uint8
	Microcode  uint8
}

// snpTCBFromReported splits a little-endian TCB_VERSION into its SPLs: bytes
// 0, 1, 6 and 7, the layout checkSNPBinding requires of the report.
func snpTCBFromReported(tcb uint64) SNPTCB {
	return SNPTCB{
		Bootloader: uint8(tcb),
		TEE:        uint8(tcb >> 8),
		SNP:        uint8(tcb >> 48),
		Microcode:  uint8(tcb >> 56),
	}
}

// belowFloor names the first SPL of t below floor's, or "" when every SPL is
// at or above it.
func (t SNPTCB) belowFloor(floor SNPTCB) string {
	switch {
	case t.Bootloader < floor.Bootloader:
		return fmt.Sprintf("bootloader SPL %d below %d", t.Bootloader, floor.Bootloader)
	case t.TEE < floor.TEE:
		return fmt.Sprintf("TEE SPL %d below %d", t.TEE, floor.TEE)
	case t.SNP < floor.SNP:
		return fmt.Sprintf("SNP SPL %d below %d", t.SNP, floor.SNP)
	case t.Microcode < floor.Microcode:
		return fmt.Sprintf("microcode SPL %d below %d", t.Microcode, floor.Microcode)
	}
	return ""
}

// SNPReference is what an SEV-SNP report is appraised against.
type SNPReference struct {
	// Measurements are the accepted launch MEASUREMENTs, 48 bytes each.
	// The report's must equal one of them; an empty list refuses every
	// report.
	Measurements [][]byte
	// VMPL is the Virtual Machine Privilege Level the report must have
	// been requested from: 0 for an SVSM, which runs below the guest OS.
	VMPL uint32
	// TCBFloors are the lowest REPORTED_TCB accepted, SPL by SPL, so a
	// platform rolled back to older firmware is refused, keyed by the AMD
	// product whose ARK anchors the report's verified chain ("Milan" for
	// ARK-Milan, "Genoa" for ARK-Genoa): patch levels are product-specific,
	// so a report is held only to its own product's floor, and a product
	// with no floor here is refused. A floor with every SPL zero names no
	// floor and refuses every report.
	TCBFloors map[string]SNPTCB
	// HostData, when not nil, is the 32-byte HOST_DATA the report must
	// carry.
	HostData []byte
}

// SNPAppraisal is the outcome of an SEV-SNP report that AppraiseSNP
// affirmed.
// snpBindingDomain separates the REPORT_DATA digest from every other use
// of SHA-512 over the same inputs.
const snpBindingDomain = "go-xkms vmevidence SEV-SNP REPORT_DATA v1"

// minChallengeLen is the shortest verifier challenge a binding accepts.
const minChallengeLen = 16

// SNPBinding is what an SEV-SNP report's REPORT_DATA binds: the verifier's
// challenge, the protocol the report is requested for, and the public key
// of the recipient the guest presents alongside the report. A guest
// requests its report over ReportData(); the appraisal recomputes it from
// the challenge the verifier issued and the key presented, so a report
// passes only for the key it was requested for.
type SNPBinding struct {
	// Challenge is the verifier's fresh nonce, at least 16 bytes.
	Challenge []byte
	// Protocol names the protocol and its parameters, for example
	// "ek-issuance/v1"; it must not be empty.
	Protocol string
	// RecipientKey is the public key the report vouches for.
	RecipientKey crypto.PublicKey
}

// ReportData returns the 64-byte REPORT_DATA b binds: SHA-512 over the
// domain label, then the challenge, the protocol and the recipient key's
// PKIX DER, each preceded by its length as a big-endian uint32. A binding
// with no challenge (or one under 16 bytes), no protocol or no recipient
// key is refused with ErrUnbound.
func (b SNPBinding) ReportData() ([reportDataSize]byte, error) {
	var out [reportDataSize]byte
	if len(b.Challenge) < minChallengeLen {
		return out, fmt.Errorf("%w: challenge of %d bytes, want at least %d", ErrUnbound, len(b.Challenge), minChallengeLen)
	}
	if b.Protocol == "" {
		return out, fmt.Errorf("%w: no protocol", ErrUnbound)
	}
	if b.RecipientKey == nil {
		return out, fmt.Errorf("%w: no recipient key", ErrUnbound)
	}
	spki, err := x509.MarshalPKIXPublicKey(b.RecipientKey)
	if err != nil {
		return out, fmt.Errorf("%w: recipient key: %w", ErrUnbound, err)
	}
	h := sha512.New()
	for _, field := range [][]byte{[]byte(snpBindingDomain), b.Challenge, []byte(b.Protocol), spki} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(field)))
		h.Write(n[:])
		h.Write(field)
	}
	copy(out[:], h.Sum(nil))
	return out, nil
}

type SNPAppraisal struct {
	// Result is the verified evidence.
	Result *Result
	// TCB is the report's REPORTED_TCB, at or above the reference floor.
	TCB SNPTCB
	// VMPL is the privilege level the report was requested from.
	VMPL uint32
	// Product is the AMD product whose ARK anchors the report's chain, and
	// whose floor the TCB was held to.
	Product string
}

// AppraiseSNP verifies an SEV-SNP report as Verify does, then appraises it
// against ref: the guest policy must not allow debugging, the report must
// come from ref.VMPL, its REPORTED_TCB must be at or above, in every SPL,
// the floor ref.TCBFloors names for the AMD product whose ARK anchors its
// chain, its launch measurement must be one of ref.Measurements, and its
// HOST_DATA must equal ref.HostData when that is set. The REPORT_DATA must
// equal binding.ReportData(): the verifier's challenge, the protocol and
// the recipient key presented with the report, so the same report never
// passes for another key. Every refusal wraps one of the package's
// sentinels.
func (v *Verifier) AppraiseSNP(ctx context.Context, report []byte, chain [][]byte, binding SNPBinding, ref SNPReference) (*SNPAppraisal, error) {
	if err := checkSNPReference(ref); err != nil {
		return nil, err
	}
	reportData, err := binding.ReportData()
	if err != nil {
		return nil, err
	}
	res, err := v.Verify(ctx, enclave.Evidence{Format: confidentialvm.FormatSEVSNPReport, Data: report}, chain, reportData[:])
	if err != nil {
		return nil, err
	}
	// Verify refused any report not of snpReportSize bytes.
	policy := binary.LittleEndian.Uint64(report[snpOffPolicy:])
	if policy&snpPolicyDebug != 0 {
		return nil, fmt.Errorf("%w: guest policy %#x allows debugging", ErrDebugPolicy, policy)
	}
	vmpl := binary.LittleEndian.Uint32(report[snpOffVMPL:])
	if vmpl != ref.VMPL {
		return nil, fmt.Errorf("%w: report from VMPL %d, want %d", ErrVMPL, vmpl, ref.VMPL)
	}
	product, err := snpProduct(res.Chain)
	if err != nil {
		return nil, err
	}
	floor, ok := ref.TCBFloors[product]
	if !ok {
		return nil, fmt.Errorf("%w: no TCB floor for AMD product %q", ErrReference, product)
	}
	tcb := snpTCBFromReported(res.ReportedTCB)
	if below := tcb.belowFloor(floor); below != "" {
		return nil, fmt.Errorf("%w: %s %s", ErrTCBBelowFloor, product, below)
	}
	if !oneOf(res.Measurement, ref.Measurements) {
		return nil, fmt.Errorf("%w: launch measurement %x", ErrMeasurement, res.Measurement)
	}
	if ref.HostData != nil {
		got := report[snpOffHostData : snpOffHostData+snpHostDataLen]
		if subtle.ConstantTimeCompare(got, ref.HostData) != 1 {
			return nil, fmt.Errorf("%w: HOST_DATA %x", ErrHostData, got)
		}
	}
	return &SNPAppraisal{Result: res, TCB: tcb, VMPL: vmpl, Product: product}, nil
}

// checkSNPReference refuses a reference that would accept every report: no
// measurement, a measurement of the wrong size, no TCB floor, or HOST_DATA
// of the wrong size.
func checkSNPReference(ref SNPReference) error {
	if len(ref.Measurements) == 0 {
		return fmt.Errorf("%w: no launch measurement", ErrReference)
	}
	for i, m := range ref.Measurements {
		if len(m) != snpMeasurementLen {
			return fmt.Errorf("%w: measurement %d of %d bytes, want %d", ErrReference, i, len(m), snpMeasurementLen)
		}
	}
	if len(ref.TCBFloors) == 0 {
		return fmt.Errorf("%w: no TCB floor", ErrReference)
	}
	for product, floor := range ref.TCBFloors {
		if floor == (SNPTCB{}) {
			return fmt.Errorf("%w: no TCB floor for AMD product %q", ErrReference, product)
		}
	}
	if ref.HostData != nil && len(ref.HostData) != snpHostDataLen {
		return fmt.Errorf("%w: HOST_DATA of %d bytes, want %d", ErrReference, len(ref.HostData), snpHostDataLen)
	}
	return nil
}

// snpProduct names the AMD product of a verified SEV-SNP chain from the CN
// of the ARK it anchors on, "ARK-<product>" (rootFitsFormat admitted only
// such a root).
func snpProduct(chain []*x509.Certificate) (string, error) {
	if len(chain) == 0 {
		return "", fmt.Errorf("%w: no verified chain", ErrChain)
	}
	cn := chain[len(chain)-1].Subject.CommonName
	product, ok := strings.CutPrefix(cn, "ARK-")
	if !ok || product == "" {
		return "", fmt.Errorf("%w: root %q names no AMD product", ErrChain, cn)
	}
	return product, nil
}

func oneOf(got []byte, want [][]byte) bool {
	for _, w := range want {
		if bytes.Equal(got, w) {
			return true
		}
	}
	return false
}
