package vmevidence

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/internal/snpchain"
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

	// snpTCBReserved masks bytes 2 to 5 of a TCB_VERSION, which hold no SPL.
	snpTCBReserved uint64 = 0x0000_FFFF_FFFF_0000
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
	// SNPReferenceModel or SNPProductModel of the report's product, are
	// launch measurements; a CoRIM naming none, or naming a register that
	// is not one of refvalue.Registers, refuses every report. The triple
	// whose launch measurement matches must accept the rest of the report
	// on its own: its instance (CHIP_ID), its HOST_DATA
	// (refvalue.RegisterSNPHostData) and its TCB floor, never values taken
	// from several triples. That floor is the signed minimum its launch
	// measurement states (MinSVN), honoured only in a triple whose model is
	// SNPProductModel: a triple that states none, or states zero, accepts
	// no report.
	ReferenceValues string
	// VMPL is the Virtual Machine Privilege Level the report must have
	// been requested from: 0 for an SVSM, which runs below the guest OS.
	VMPL uint32
	// TCBFloors are the lowest REPORTED_TCB accepted, SPL by SPL, so a
	// platform rolled back to older firmware is refused, keyed by the AMD
	// product whose ARK anchors the report's verified chain ("Milan" for
	// ARK-Milan, "Genoa" for ARK-Genoa): patch levels are product-specific,
	// so a report is held only to its own product's floor. A floor here
	// only raises, SPL by SPL, the signed minimum of the matching triple; it
	// never stands in for one. A floor with every SPL zero names no floor
	// and refuses every report.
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

// bindingHashes are the binding hashes the key-release contract computes, by
// their canonical names (pkg/types).
var bindingHashes = map[types.HashName]func() hash.Hash{
	types.HashSHA384: sha512.New384,
	types.HashSHA512: sha512.New,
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
	// (types.HashSHA384 or types.HashSHA512); empty is the default,
	// SHA-512.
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
	newHash, ok := bindingHashes[name]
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
	h := newHash()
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
func bindingParams(hashName string, suites []string) ([]byte, error) {
	if len(suites) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: %d suites offered", ErrUnbound, len(suites))
	}
	p := binary.BigEndian.AppendUint16(nil, uint16(len(hashName)))
	p = append(p, hashName...)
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
	// Snapshot returns the whole of the tenant's collateral as the cache
	// holds it at one time: the lists of every product, the reference values
	// and the reference signers. No later change of the cache reaches what
	// it returns. AppraiseSNP takes one and reads everything from it, so no
	// report passes on parts of two states that each refuse it.
	Snapshot(ctx context.Context) (SNPCollateral, error)
	// AMDCRLs returns every DER certificate revocation list the tenant's
	// cache holds for product ("Milan", "Genoa"), nil when none is cached.
	// The one the product's ARK signs, which covers the ASK and ASVK, is
	// required, and so is one of the issuer of any further intermediate, or
	// of a signing certificate that the ASK or ASVK did not issue. AMD
	// publishes no list signed by an ASK or ASVK, so none
	// covers a VCEK or VLEK. When the cache does hold one from the ASK or
	// ASVK that issued the report's signing certificate, that issuer must
	// carry the CRL Sign key usage. The published ones do not, so such a
	// list refuses the report with ErrCollateral, whatever it lists.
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
// come from ref.VMPL, its HOST_DATA must equal ref.HostData when that is
// set, and one triple of the tenant's reference values ref.ReferenceValues
// must accept it whole: its launch measurement, then in that same triple
// its instance, its HOST_DATA and its TCB floor (the triple's signed
// minimum, which it must state, raised by any floor ref.TCBFloors names for
// the AMD product whose ARK anchors its chain). The REPORT_DATA must equal
// binding.ReportData(): the key-release contract's binding digest of the
// verifier's nonce, the negotiated algorithm parameters and the key
// presented with the report, so the same report never passes for another
// key or under other parameters.
//
// coll is the tenant's cached collateral; the appraisal makes no network
// call, and reads the lists, the reference values and the reference signers
// from one snapshot of it. The chain, the lists and the signed reference
// values are all judged at the time AppraiseSNP began. The ASK or ASVK must be
// covered by a CRL coll holds for the report's product, signed by the ARK and
// current at that time, that does not list it, and so must any further intermediate of
// the verified chain, and any report-signing certificate that is not a VCEK
// issued by the product's ASK or a VLEK issued by its ASVK, by a CRL its
// issuer signed: missing, stale, partial or unauthenticated collateral is
// refused with ErrCollateral, a revoked chain member with ErrRevoked. Such a
// VCEK or VLEK is held in the same way to a CRL of the ASK or ASVK that
// issued it when coll holds one. AMD publishes no such CRL; without one the appraisal goes on, and a
// revoked report-signing certificate is not detected by a list. Of several
// verified chains, that holds of the one Verify accepted (unrevokedPath). A
// revocation that a valid CRL of coll states for a certificate of another one
// refuses the report too when the accepted chain has that certificate's key,
// as the leaf's issuer or below its root.
//
// The Verifier must also hold the tenant's collateral view
// (WithCollateral), so Verify has checked the chain against it: without
// it, or with collateral missing or expired, the refusal wraps
// collateral.ErrCollateralUnavailable, and a revoked ASK or ASVK wraps
// collateral.ErrRevoked. Every other refusal wraps one of the package's
// sentinels.
func (v *Verifier) AppraiseSNP(ctx context.Context, coll SNPCollateral, report []byte, chain [][]byte, binding SNPBinding, ref SNPReference) (*SNPAppraisal, error) {
	// One time for the chain, the lists and the signed reference values.
	v = v.atOneMoment()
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
	if !res.CollateralChecked {
		// No verdict before the collateral is checked: a Verifier without
		// a tenant's collateral cannot know the ASK is not revoked.
		return nil, fmt.Errorf("%w: the verifier has no collateral cache", collateral.ErrCollateralUnavailable)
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
	if coll, err = snpSnapshot(ctx, coll); err != nil {
		return nil, err
	}
	if err := checkSNPRevocation(ctx, coll, product, res.chain, res.paths, v.now()); err != nil {
		return nil, err
	}
	tcb := snpTCBFromReported(res.ReportedTCB)
	hostData := report[snpOffHostData : snpOffHostData+snpHostDataLen]
	if ref.HostData != nil && subtle.ConstantTimeCompare(hostData, ref.HostData) != 1 {
		return nil, fmt.Errorf("%w: HOST_DATA %x", ErrHostData, hostData)
	}
	triples, err := v.snpMeasurements(ctx, coll, ref.ReferenceValues)
	if err != nil {
		return nil, err
	}
	var policyFloor *SNPTCB
	if floor, ok := ref.TCBFloors[product]; ok {
		policyFloor = &floor
	}
	ev := snpTripleEvidence{product: product, measurement: res.Measurement, chipID: res.ChipID, hostData: hostData, tcb: tcb}
	if err := matchSNPTriples(ref.ReferenceValues, triples, ev, policyFloor); err != nil {
		return nil, err
	}
	return &SNPAppraisal{Result: res, TCB: tcb, VMPL: vmpl, Product: product}, nil
}

// snpSnapshot returns the one state of coll that an appraisal reads.
func snpSnapshot(ctx context.Context, coll SNPCollateral) (SNPCollateral, error) {
	state, err := coll.Snapshot(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: take a snapshot: %w", ErrCollateral, err)
	}
	if state == nil {
		return nil, fmt.Errorf("%w: no snapshot", ErrCollateral)
	}
	return state, nil
}

// checkSNPReference refuses a reference that would accept every report: no
// reference values named, a TCB floor of zero, or HOST_DATA of the wrong
// size.
func checkSNPReference(ref SNPReference) error {
	if ref.ReferenceValues == "" {
		return fmt.Errorf("%w: no reference values named", ErrReference)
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
// below its root that snpchain.NeedsIssuerList names is covered by a CRL coll
// holds for product: one signed by the member's issuer and current at now,
// that does not list the member. In the chains AMD publishes that member is
// the ASK or ASVK, which the ARK's CRL covers. verifyChain admits a path of
// any length and any names below the root, so each further intermediate, and
// a leaf that is not a VCEK issued by the product's ASK or a VLEK issued by
// its ASVK, needs a CRL of its own issuer too. Such a VCEK or VLEK is checked
// against a CRL of the ASK or ASVK only when coll holds one: AMD publishes
// none, so a revoked report-signing certificate is then not detected by a
// list.
//
// A cached CRL naming a chain member's issuer that does not authenticate, is
// not current, or may leave a revoked certificate out (checkCompleteCRL) is
// refused rather than skipped. A CRL authenticates only when its issuer
// carries the CRL Sign key usage: one with no Key Usage extension is refused
// too, which CheckSignatureFrom alone would accept. The ASK and ASVK that AMD
// publishes lack that usage, so a CRL signed by one of them is refused.
//
// None of these refusals hides a revocation. A valid CRL that revokes a
// certificate of any of paths, the leaf's verified paths, refuses chain first
// under the rule of revokedKeys. For a path that ends at another product's
// ARK it is that product's CRLs that count; coll need not hold any.
func checkSNPRevocation(ctx context.Context, coll SNPCollateral, product string, chain []*x509.Certificate, paths [][]*x509.Certificate, now time.Time) error {
	crls, fault := snpCRLs(ctx, coll, product)
	if fault == nil && len(crls) == 0 {
		fault = fmt.Errorf("%w: no %s CRL is cached", ErrCollateral, product)
	}
	all := slices.Clone(crls)
	read := map[string]bool{product: true}
	for _, path := range paths {
		other, err := snpProduct(path)
		if err != nil {
			return err
		}
		if read[other] {
			continue
		}
		read[other] = true
		more, err := snpCRLs(ctx, coll, other)
		if fault == nil {
			fault = err
		}
		all = append(all, more...)
	}
	keys := collectRevokedKeys(paths, func(cert, issuer *x509.Certificate) error {
		for _, crl := range all {
			if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
				continue
			}
			if err := crl.check(cert, issuer, now); errors.Is(err, ErrRevoked) {
				return err
			}
		}
		return nil
	})
	if err := keys.refuses(chain); err != nil {
		return err
	}
	if fault != nil {
		return fault
	}
	rootIdx := len(chain) - 1
	for i, cert := range chain[:rootIdx] {
		issuer := chain[i+1]
		covered := false
		for _, crl := range crls {
			if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
				continue
			}
			if err := crl.check(cert, issuer, now); err != nil {
				return err
			}
			covered = true
		}
		if !covered && snpchain.NeedsIssuerList(chain, i) {
			return fmt.Errorf("%w: no current %s CRL of %q covers %q", ErrCollateral, product, issuer.Subject.CommonName, cert.Subject.CommonName)
		}
	}
	return nil
}

// snpCRL is a CRL the appraisal's collateral holds for product.
type snpCRL struct {
	*x509.RevocationList
	product string
}

// snpCRLs reads and parses the CRLs coll holds for product. It returns those
// that parse also when another does not, with the error of the first.
func snpCRLs(ctx context.Context, coll SNPCollateral, product string) ([]snpCRL, error) {
	ders, err := coll.AMDCRLs(ctx, product)
	if err != nil {
		return nil, fmt.Errorf("%w: read the %s CRLs: %w", ErrCollateral, product, err)
	}
	var fault error
	crls := make([]snpCRL, 0, len(ders))
	for _, der := range ders {
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			if fault == nil {
				fault = fmt.Errorf("%w: %s CRL: %w", ErrCollateral, product, err)
			}
			continue
		}
		crls = append(crls, snpCRL{RevocationList: crl, product: product})
	}
	return crls, fault
}

// check authenticates c, a CRL that names issuer, and returns ErrRevoked when
// it lists cert, a certificate issuer signed, and ErrCollateral when it is not
// one the appraisal can rely on at now.
func (c snpCRL) check(cert, issuer *x509.Certificate, now time.Time) error {
	if issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return fmt.Errorf("%w: %s CRL of %q: its issuer lacks the CRL Sign key usage", ErrCollateral, c.product, issuer.Subject.CommonName)
	}
	if err := c.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("%w: %s CRL of %q: signature: %w", ErrCollateral, c.product, issuer.Subject.CommonName, err)
	}
	if err := checkCompleteCRL(c.RevocationList); err != nil {
		return fmt.Errorf("%w: %s CRL of %q: %w", ErrCollateral, c.product, issuer.Subject.CommonName, err)
	}
	if now.Before(c.ThisUpdate) {
		return fmt.Errorf("%w: %s CRL of %q not valid before %s", ErrCollateral, c.product, issuer.Subject.CommonName, c.ThisUpdate.UTC().Format(time.RFC3339))
	}
	if c.NextUpdate.IsZero() || !now.Before(c.NextUpdate) {
		return fmt.Errorf("%w: %s CRL of %q stale since %s", ErrCollateral, c.product, issuer.Subject.CommonName, c.NextUpdate.UTC().Format(time.RFC3339))
	}
	for _, entry := range c.RevokedCertificateEntries {
		if entry.SerialNumber != nil && entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return fmt.Errorf("%w: %q serial %s is on the %s CRL of %q", ErrRevoked, cert.Subject.CommonName, cert.SerialNumber, c.product, issuer.Subject.CommonName)
		}
	}
	return nil
}

// The extensions that mark a CRL as partial: a delta CRL lists only the
// changes since a base CRL, and an issuing distribution point states a scope
// (RFC 5280 sections 5.2.4 and 5.2.5).
var (
	oidDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
)

// checkCompleteCRL refuses a CRL that may leave out a certificate its issuer
// revoked: a delta CRL or one with an issuing distribution point, marked
// critical or not, and one with any other critical extension, because the
// appraisal evaluates no CRL extension. A critical extension on an entry
// refuses the whole CRL, whichever certificate the entry names (RFC 5280
// section 5.3). checkComplete in pkg/attestation/collateral holds the same
// rule for the collateral cache, so a change to one belongs in both.
func checkCompleteCRL(crl *x509.RevocationList) error {
	for _, ext := range crl.Extensions {
		switch {
		case ext.Id.Equal(oidDeltaCRLIndicator):
			return errors.New("a delta CRL is not a complete list")
		case ext.Id.Equal(oidIssuingDistributionPoint):
			return errors.New("a CRL with an issuing distribution point is not a complete list")
		case ext.Critical:
			return fmt.Errorf("critical extension %s is not evaluated", ext.Id)
		}
	}
	for _, entry := range crl.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			if ext.Critical {
				return fmt.Errorf("critical extension %s of the entry for serial %s is not evaluated", ext.Id, entry.SerialNumber)
			}
		}
	}
	return nil
}

// snpMeasurements reads the signed CoRIM coll stores under name, verifies it
// at v's time against the tenant's current reference signers (the CA certificates
// as x5chain anchors, then each pinned key), and returns its SEV-SNP
// reference-value triples: vendor SNPReferenceVendor, model
// SNPReferenceModel or an SNPProductModel.
func (v *Verifier) snpMeasurements(ctx context.Context, coll SNPCollateral, name string) ([]refvalue.ReferenceValue, error) {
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
	var out []refvalue.ReferenceValue
	for _, rv := range manifest.ReferenceValues {
		if rv.Environment.Vendor == SNPReferenceVendor && (rv.Environment.Model == SNPReferenceModel || strings.HasPrefix(rv.Environment.Model, SNPReferenceModel+"/")) {
			out = append(out, rv)
		}
	}
	return out, nil
}

// SNPProductModel is the environment model of a reference-value triple
// scoped to one AMD product ("Milan", "Genoa"): only such a triple may state
// a signed TCB minimum, because TCB layouts are product-specific.
func SNPProductModel(product string) string {
	return SNPReferenceModel + "/" + product
}

// snpTripleEvidence is what a reference-value triple is matched against.
type snpTripleEvidence struct {
	product     string
	measurement []byte
	chipID      []byte
	hostData    []byte
	tcb         SNPTCB
}

// matchSNPTriples affirms ev when one SEV-SNP triple of the signed
// reference values accepts it whole: its SHA-384 launch measurement, then,
// in that same triple, its instance selector, its HOST_DATA and its TCB
// floor. The floor is the triple's signed minimum, raised SPL by SPL by the
// caller's policy floor for the product; without a signed minimum the triple
// accepts nothing. A triple scoped by a selector the appraisal cannot
// evaluate accepts nothing. The launch digests of every triple of the
// product are read before any is matched, so a malformed one refuses the
// reference values wherever it stands in them.
//
// When several triples state the measurement and none accepts ev, the refusal
// is the one that stands first in snpTripleRefusals, whatever the order of
// the triples.
func matchSNPTriples(name string, triples []refvalue.ReferenceValue, ev snpTripleEvidence, policyFloor *SNPTCB) error {
	type candidate struct {
		rv      refvalue.ReferenceValue
		one     *refvalue.Manifest
		digests [][]byte
	}
	var candidates []candidate
	launches := 0
	for _, rv := range triples {
		if rv.Environment.Model != SNPReferenceModel && rv.Environment.Model != SNPProductModel(ev.product) {
			continue // another product's triple
		}
		one := &refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{rv}}
		digests, err := one.RegisterDigests(refvalue.RegisterSNPMeasurement, crypto.SHA384)
		if err != nil {
			return fmt.Errorf("%w: reference values %q: %w", ErrReference, name, err)
		}
		launches += len(digests)
		candidates = append(candidates, candidate{rv: rv, one: one, digests: digests})
	}
	var refusal error
	for _, c := range candidates {
		if !oneOf(ev.measurement, c.digests) {
			continue
		}
		err := checkSNPTriple(name, c.rv, c.one, ev, policyFloor)
		if err == nil {
			return nil
		}
		if refusal == nil || snpRefusalRank(err) < snpRefusalRank(refusal) {
			refusal = err
		}
	}
	if refusal != nil {
		return refusal
	}
	if launches == 0 {
		return fmt.Errorf("%w: reference values %q name no SHA-384 SEV-SNP launch measurement for %s", ErrReference, name, ev.product)
	}
	return fmt.Errorf("%w: launch measurement %x", ErrMeasurement, ev.measurement)
}

// snpTripleRefusals are the reasons checkSNPTriple refuses a triple for, in
// the order matchSNPTriples prefers them: a TCB below the floor, for that
// triple accepts everything else of the report; other HOST_DATA; a triple the
// appraisal cannot evaluate or that signs no usable TCB minimum; and last
// another instance, so ErrInstance means no triple stating the measurement
// is refused for anything else.
var snpTripleRefusals = [...]error{ErrTCBBelowFloor, ErrHostData, ErrReference, ErrInstance}

// snpRefusalRank is the place of err's reason in snpTripleRefusals.
func snpRefusalRank(err error) int {
	for i, reason := range snpTripleRefusals {
		if errors.Is(err, reason) {
			return i
		}
	}
	return len(snpTripleRefusals)
}

// checkSNPTriple checks the rest of a triple whose launch measurement ev
// matched: its selectors, its HOST_DATA and its TCB floor. A masked CHIP_ID
// (all zero, as a VLEK-signed report may carry) identifies no chip, so no
// instance selector accepts it, not even one of zeros. A selector is present
// when its type is set, whatever its value, so an empty one is evaluated too.
func checkSNPTriple(name string, rv refvalue.ReferenceValue, one *refvalue.Manifest, ev snpTripleEvidence, policyFloor *SNPTCB) error {
	env := rv.Environment
	if env.Layer != nil || env.Index != nil || env.GroupType != "" {
		return fmt.Errorf("%w: reference values %q: a triple scoped by a selector the appraisal cannot evaluate", ErrReference, name)
	}
	if env.InstanceType != "" {
		if env.InstanceType != "bytes" {
			return fmt.Errorf("%w: reference values %q: instance of type %q cannot be evaluated", ErrReference, name, env.InstanceType)
		}
		if bytes.Equal(ev.chipID, make([]byte, snpChipIDLen)) {
			return fmt.Errorf("%w: reference values %q are for instance %x, the report's CHIP_ID is masked", ErrInstance, name, env.InstanceBytes)
		}
		if subtle.ConstantTimeCompare(env.InstanceBytes, ev.chipID) != 1 {
			return fmt.Errorf("%w: reference values %q are for instance %x", ErrInstance, name, env.InstanceBytes)
		}
	}
	regs, err := one.Registers()
	if err != nil {
		return fmt.Errorf("%w: reference values %q: %w", ErrReference, name, err)
	}
	if hd := regs[refvalue.RegisterSNPHostData]; len(hd) > 0 {
		matched := false
		for _, m := range hd {
			if len(m.RawValue) != snpHostDataLen {
				return fmt.Errorf("%w: reference values %q: host data of %d bytes, want %d", ErrReference, name, len(m.RawValue), snpHostDataLen)
			}
			if subtle.ConstantTimeCompare(m.RawValue, ev.hostData) == 1 {
				matched = true
			}
		}
		if !matched {
			return fmt.Errorf("%w: HOST_DATA %x", ErrHostData, ev.hostData)
		}
	}
	floor, err := snpTripleFloor(name, env, regs[refvalue.RegisterSNPMeasurement], ev.product, policyFloor)
	if err != nil {
		return err
	}
	if below := ev.tcb.belowFloor(floor); below != "" {
		return fmt.Errorf("%w: %s %s", ErrTCBBelowFloor, ev.product, below)
	}
	return nil
}

// snpTripleFloor is a triple's TCB floor: the highest signed minimum its
// launch measurements state (MinSVN, a TCB_VERSION as the report packs it),
// raised SPL by SPL to the policy floor, which can only tighten it. A
// signed minimum is honoured only in a triple scoped to the product
// (SNPProductModel). Every launch measurement of the triple must state one,
// with its reserved bytes zero; a triple whose minimums have every SPL zero
// accepts nothing, whatever the policy floor. An exact SVN is no minimum and
// the appraisal does not evaluate one, so a launch measurement that states
// it is refused rather than read without it.
func snpTripleFloor(name string, env refvalue.Environment, launches []refvalue.Measurement, product string, policyFloor *SNPTCB) (SNPTCB, error) {
	var floor SNPTCB
	for _, m := range launches {
		if m.SVN != nil {
			return floor, fmt.Errorf("%w: reference values %q: a launch measurement states an exact SVN, want a minimum", ErrReference, name)
		}
		if m.MinSVN == nil {
			return floor, fmt.Errorf("%w: reference values %q: a launch measurement signs no TCB minimum for AMD product %q, want one in a triple of model %q", ErrReference, name, product, SNPProductModel(product))
		}
		if env.Model != SNPProductModel(product) {
			return floor, fmt.Errorf("%w: reference values %q: a TCB minimum in a triple that names no AMD product, want model %q", ErrReference, name, SNPProductModel(product))
		}
		if *m.MinSVN&snpTCBReserved != 0 {
			return floor, fmt.Errorf("%w: reference values %q: TCB minimum %#016x sets reserved bytes", ErrReference, name, *m.MinSVN)
		}
		floor = floor.raise(snpTCBFromReported(*m.MinSVN))
	}
	if floor == (SNPTCB{}) {
		return floor, fmt.Errorf("%w: reference values %q: the triple signs a TCB minimum of zero for AMD product %q, want a non-zero one in a triple of model %q", ErrReference, name, product, SNPProductModel(product))
	}
	if policyFloor != nil {
		floor = floor.raise(*policyFloor)
	}
	return floor, nil
}

// raise returns the SPL-wise maximum of t and o.
func (t SNPTCB) raise(o SNPTCB) SNPTCB {
	return SNPTCB{Bootloader: max(t.Bootloader, o.Bootloader), TEE: max(t.TEE, o.TEE), SNP: max(t.SNP, o.SNP), Microcode: max(t.Microcode, o.Microcode)}
}

func oneOf(got []byte, want [][]byte) bool {
	for _, w := range want {
		if bytes.Equal(got, w) {
			return true
		}
	}
	return false
}
