package vmevidence

import (
	"bytes"
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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
	// ReferenceValues names the tenant's stored, signed CoRIM that holds
	// the accepted launch MEASUREMENTs. AppraiseSNP reads it from the
	// tenant's collateral and verifies its signature against the tenant's
	// current reference signers at appraisal time, so an image the tenant
	// never approved, or whose signer it has withdrawn, is refused. Of the
	// CoRIM, only SHA-384 digests (the algorithm the report states) of the
	// named register refvalue.RegisterSNPMeasurement in a reference value
	// whose environment is vendor SNPReferenceVendor, model
	// SNPReferenceModel are launch measurements; a CoRIM naming none, or
	// naming a register that is not one of refvalue.Registers there,
	// refuses every report.
	ReferenceValues string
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

// The binding domains of the key-release contract
// (docs/attested-key-release/engineering.md §3): the REPORT_DATA of a
// report that vouches for a recipient key, and of one that binds a vTPM's
// attestation key. ASCII, with no terminator.
const (
	BindingDomainKeyRelease = "xkms-key-release-v1"
	BindingDomainVTPM       = "xkms-vtpm-binding-v1"
)

// bindingNonceSize is the size of the nonce the verifier issues
// (ReleaseChallenge).
const bindingNonceSize = 32

// bindingHashes are the binding hashes, by their canonical names (pkg/types).
var bindingHashes = map[types.HashName]crypto.Hash{
	types.HashSHA256: crypto.SHA256,
	types.HashSHA384: crypto.SHA384,
	types.HashSHA512: crypto.SHA512,
}

// SNPBinding is what an SEV-SNP report's REPORT_DATA binds, per the
// key-release contract: the domain, the call's algorithm parameters, the
// verifier's nonce and the public key the guest presents alongside the
// report. A guest requests its report over ReportData(); the appraisal
// recomputes it from the nonce the verifier issued, the parameters it
// negotiated and the key presented, so a report passes only for the key it
// was requested for, under the parameters it was requested with.
type SNPBinding struct {
	// Domain is BindingDomainKeyRelease, or BindingDomainVTPM when Key is
	// a vTPM's attestation key.
	Domain string
	// Hash is the negotiated binding hash by its canonical name
	// (types.HashSHA256, types.HashSHA384 or types.HashSHA512); empty is
	// the default, SHA-512.
	Hash types.HashName
	// Suites is the caller's key-encapsulation suite offer, in its order;
	// empty when the caller offered none.
	Suites []string
	// Challenge is the verifier's 32-byte nonce.
	Challenge []byte
	// RecipientKey is the public key the report vouches for: the
	// recipient key, or the vTPM attestation key.
	RecipientKey crypto.PublicKey
}

// ReportData returns the 64-byte REPORT_DATA b binds, the contract's
// binding digest H(Domain || P || nonce || SPKI) right-padded with zeros,
// where H is the binding hash, SPKI the key's DER SubjectPublicKeyInfo and
// P the canonical encoding of the algorithm parameters: the hash's
// canonical name, then the number of offered suites, then each suite in
// offer order, every name preceded by its length and every length and the
// count a big-endian uint16. A binding with an unknown domain or hash, a
// nonce of other than 32 bytes, an empty or over-long name, or no key is
// refused with ErrUnbound.
func (b SNPBinding) ReportData() ([reportDataSize]byte, error) {
	var out [reportDataSize]byte
	if b.Domain != BindingDomainKeyRelease && b.Domain != BindingDomainVTPM {
		return out, fmt.Errorf("%w: domain %q", ErrUnbound, b.Domain)
	}
	name := b.Hash
	if name == "" {
		name = types.HashSHA512
	}
	hash, ok := bindingHashes[name]
	if !ok {
		return out, fmt.Errorf("%w: binding hash %q", ErrUnbound, b.Hash)
	}
	if len(b.Challenge) != bindingNonceSize {
		return out, fmt.Errorf("%w: nonce of %d bytes, want %d", ErrUnbound, len(b.Challenge), bindingNonceSize)
	}
	if b.RecipientKey == nil {
		return out, fmt.Errorf("%w: no recipient key", ErrUnbound)
	}
	spki, err := x509.MarshalPKIXPublicKey(b.RecipientKey)
	if err != nil {
		return out, fmt.Errorf("%w: recipient key: %w", ErrUnbound, err)
	}
	params, err := bindingParams(string(name), b.Suites)
	if err != nil {
		return out, err
	}
	h := hash.New()
	h.Write([]byte(b.Domain))
	h.Write(params)
	h.Write(b.Challenge)
	h.Write(spki)
	copy(out[:], h.Sum(nil))
	return out, nil
}

// bindingParams is the canonical encoding P of the binding hash name and
// the suite offer: each name length-prefixed, the suites counted, every
// length and the count a big-endian uint16.
func bindingParams(hash string, suites []string) ([]byte, error) {
	if len(suites) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: %d suites offered", ErrUnbound, len(suites))
	}
	p := binary.BigEndian.AppendUint16(nil, uint16(len(hash)))
	p = append(p, hash...)
	p = binary.BigEndian.AppendUint16(p, uint16(len(suites)))
	for _, s := range suites {
		if s == "" || len(s) > math.MaxUint16 {
			return nil, fmt.Errorf("%w: suite name of %d bytes", ErrUnbound, len(s))
		}
		p = binary.BigEndian.AppendUint16(p, uint16(len(s)))
		p = append(p, s...)
	}
	return p, nil
}

// SNPCollateral is a tenant's cache of SEV-SNP appraisal collateral, filled
// ahead of appraisal: AppraiseSNP reads it and makes no network call.
type SNPCollateral interface {
	// AMDCRLs returns every DER certificate revocation list the tenant's
	// cache holds for product ("Milan", "Genoa"): the one the product's ARK
	// signs, which covers the ASK and ASVK, and the ones an ASK or ASVK
	// signs, which cover the VCEKs and VLEKs it issued. Nil when none is
	// cached.
	AMDCRLs(ctx context.Context, product string) ([][]byte, error)
	// ReferenceValues returns the signed CoRIM (COSE_Sign1) the tenant
	// stores under name: nil when none is stored.
	ReferenceValues(ctx context.Context, name string) ([]byte, error)
	// ReferenceSigners returns the tenant's current reference-signer
	// endorsements: CA certificates that anchor a signer's x5chain, and
	// pinned public keys. A withdrawn signer is in neither.
	ReferenceSigners(ctx context.Context) (roots []*x509.Certificate, keys []crypto.PublicKey, err error)
}

// The environment under which a signed CoRIM names SEV-SNP launch
// measurements, in the named register refvalue.RegisterSNPMeasurement.
const (
	SNPReferenceVendor = "AMD"
	SNPReferenceModel  = "SEV-SNP"
)

// SNPAppraisal is the outcome of an SEV-SNP report that AppraiseSNP
// affirmed.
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
// chain, its launch measurement must be one of those the tenant's
// reference values ref.ReferenceValues state, and its HOST_DATA must equal
// ref.HostData when that is set. The REPORT_DATA must
// equal binding.ReportData(): the key-release contract's binding digest
// of the verifier's nonce, the negotiated algorithm parameters and the key
// presented with the report, so the same report never passes for another
// key or under other parameters. Every refusal wraps one of the package's
// sentinels.
//
// coll is the tenant's cached collateral; the appraisal makes no network
// call. Every certificate of the chain below the ARK, the report-signing
// VCEK or VLEK included, must be covered by a CRL coll holds for the
// report's product, issued and signed by that certificate's issuer in the
// chain and current at the time of the appraisal, that does not list it:
// missing, stale or unauthenticated collateral is refused with
// ErrCollateral, a revoked chain member with ErrRevoked.
func (v *Verifier) AppraiseSNP(ctx context.Context, coll SNPCollateral, report []byte, chain [][]byte, binding SNPBinding, ref SNPReference) (*SNPAppraisal, error) {
	if err := checkSNPReference(ref); err != nil {
		return nil, err
	}
	if coll == nil {
		return nil, fmt.Errorf("%w: no collateral", ErrCollateral)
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
	product, err := snpProduct(res.chain)
	if err != nil {
		return nil, err
	}
	if err := checkSNPRevocation(ctx, coll, product, res.chain, v.now()); err != nil {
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
	measurements, err := v.snpMeasurements(ctx, coll, ref.ReferenceValues)
	if err != nil {
		return nil, err
	}
	if !oneOf(res.Measurement, measurements) {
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
// reference values named, no TCB floor, or HOST_DATA of the wrong size.
func checkSNPReference(ref SNPReference) error {
	if ref.ReferenceValues == "" {
		return fmt.Errorf("%w: no reference values named", ErrReference)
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

// checkSNPRevocation refuses a verified SEV-SNP chain unless every member
// below its root (the report-signing VCEK or VLEK, and the ASK or ASVK that
// issued it) is covered by a CRL coll holds for product: one issued and
// signed by the member's issuer in the chain, current at now, that does not
// list the member. A cached CRL naming a chain member's issuer that does
// not authenticate, or is not current, is refused rather than skipped.
func checkSNPRevocation(ctx context.Context, coll SNPCollateral, product string, chain []*x509.Certificate, now time.Time) error {
	ders, err := coll.AMDCRLs(ctx, product)
	if err != nil {
		return fmt.Errorf("%w: read the %s CRLs: %w", ErrCollateral, product, err)
	}
	if len(ders) == 0 {
		return fmt.Errorf("%w: no %s CRL is cached", ErrCollateral, product)
	}
	crls := make([]*x509.RevocationList, 0, len(ders))
	for _, der := range ders {
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			return fmt.Errorf("%w: %s CRL: %w", ErrCollateral, product, err)
		}
		crls = append(crls, crl)
	}
	for i, cert := range chain[:len(chain)-1] {
		issuer := chain[i+1]
		covered := false
		for _, crl := range crls {
			if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
				continue
			}
			if err := crl.CheckSignatureFrom(issuer); err != nil {
				return fmt.Errorf("%w: %s CRL of %q: signature: %w", ErrCollateral, product, issuer.Subject.CommonName, err)
			}
			if now.Before(crl.ThisUpdate) {
				return fmt.Errorf("%w: %s CRL of %q not valid before %s", ErrCollateral, product, issuer.Subject.CommonName, crl.ThisUpdate.UTC().Format(time.RFC3339))
			}
			if crl.NextUpdate.IsZero() || !now.Before(crl.NextUpdate) {
				return fmt.Errorf("%w: %s CRL of %q stale since %s", ErrCollateral, product, issuer.Subject.CommonName, crl.NextUpdate.UTC().Format(time.RFC3339))
			}
			for _, entry := range crl.RevokedCertificateEntries {
				if entry.SerialNumber != nil && entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
					return fmt.Errorf("%w: %q serial %s is on the %s CRL of %q", ErrRevoked, cert.Subject.CommonName, cert.SerialNumber, product, issuer.Subject.CommonName)
				}
			}
			covered = true
		}
		if !covered {
			return fmt.Errorf("%w: no current %s CRL of %q covers %q", ErrCollateral, product, issuer.Subject.CommonName, cert.Subject.CommonName)
		}
	}
	return nil
}

// snpMeasurements reads the signed CoRIM coll stores under name, verifies it
// now against the tenant's current reference signers (the CA certificates
// as x5chain anchors, then each pinned key), and returns its SHA-384 SEV-SNP
// launch measurements.
func (v *Verifier) snpMeasurements(ctx context.Context, coll SNPCollateral, name string) ([][]byte, error) {
	signed, err := coll.ReferenceValues(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("%w: read reference values %q: %w", ErrReference, name, err)
	}
	if len(signed) == 0 {
		return nil, fmt.Errorf("%w: no reference values %q are stored", ErrReference, name)
	}
	roots, keys, err := coll.ReferenceSigners(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: read reference signers: %w", ErrReferenceSigner, err)
	}
	if len(roots) == 0 && len(keys) == 0 {
		return nil, fmt.Errorf("%w: the tenant has no reference signer", ErrReferenceSigner)
	}
	now := v.now()
	var manifest *refvalue.Manifest
	var failures []error
	if len(roots) > 0 {
		pool := x509.NewCertPool()
		for _, r := range roots {
			pool.AddCert(r)
		}
		manifest, err = refvalue.VerifySigned(signed, refvalue.VerifyOptions{Roots: pool, Now: now})
		if err != nil {
			failures = append(failures, err)
		}
	}
	for _, key := range keys {
		if manifest != nil {
			break
		}
		manifest, err = refvalue.VerifySigned(signed, refvalue.VerifyOptions{PublicKey: key, Now: now})
		if err != nil {
			failures = append(failures, err)
		}
	}
	if manifest == nil {
		joined := errors.Join(failures...)
		if errors.Is(joined, refvalue.ErrRegisterName) {
			// A signed document naming an unknown register is refused at
			// admission: the reference, not its signer, is wrong.
			return nil, fmt.Errorf("%w: reference values %q: %w", ErrReference, name, joined)
		}
		return nil, fmt.Errorf("%w: reference values %q: %w", ErrReferenceSigner, name, joined)
	}
	snp := &refvalue.Manifest{}
	for _, rv := range manifest.ReferenceValues {
		if rv.Environment.Vendor == SNPReferenceVendor && rv.Environment.Model == SNPReferenceModel {
			snp.ReferenceValues = append(snp.ReferenceValues, rv)
		}
	}
	out, err := snp.RegisterDigests(refvalue.RegisterSNPMeasurement, crypto.SHA384)
	if err != nil {
		return nil, fmt.Errorf("%w: reference values %q: %w", ErrReference, name, err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: reference values %q name no SHA-384 SEV-SNP launch measurement", ErrReference, name)
	}
	return out, nil
}

func oneOf(got []byte, want [][]byte) bool {
	for _, w := range want {
		if bytes.Equal(got, w) {
			return true
		}
	}
	return false
}
