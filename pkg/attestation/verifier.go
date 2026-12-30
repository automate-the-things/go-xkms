// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package attestation

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/android"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// ecdsaHashAlgorithms maps ECDSA signature algorithms to their corresponding hash functions.
var ecdsaHashAlgorithms = map[x509.SignatureAlgorithm]crypto.Hash{
	x509.ECDSAWithSHA256: crypto.SHA256,
	x509.ECDSAWithSHA384: crypto.SHA384,
	x509.ECDSAWithSHA512: crypto.SHA512,
}

// rsaHashAlgorithms maps RSA signature algorithms to their corresponding hash functions.
var rsaHashAlgorithms = map[x509.SignatureAlgorithm]crypto.Hash{
	x509.SHA256WithRSA: crypto.SHA256,
	x509.SHA384WithRSA: crypto.SHA384,
	x509.SHA512WithRSA: crypto.SHA512,
}

// Verifier implements the Attestation interface and provides
// cryptographic verification of attestation statements. Built
// WithTrustStore, it also verifies certificate chains against trust anchors
// pooled from the trust store by certificate purpose (see purpose.go).
type Verifier struct {
	// trustedRoots are root certificates trusted for chain validation
	trustedRoots []*x509.Certificate

	// store supplies purpose-scoped trust anchors; nil refuses the
	// purpose-pooled checks.
	store truststore.PurposeLister

	// embeddedLoader supplies compiled-in manufacturer roots per purpose.
	embeddedLoader EmbeddedRootsLoader

	// revocation is the Android attestation status list; nil refuses
	// VerifyAndroidAttestation.
	revocation android.StatusListSource

	// chainPurpose, when set with a store, adds the store's roots of that
	// purpose to the chain anchors, read on every verification.
	chainPurpose truststore.CertPurpose
}

// NewVerifier creates a new attestation verifier.
//
// Parameters:
//   - trustedRoots: Root certificates to trust (can be empty for self-signed)
//   - opts: optional configuration, such as WithTrustStore
//
// Returns:
//   - A new Verifier instance
func NewVerifier(trustedRoots []*x509.Certificate, opts ...VerifierOption) *Verifier {
	roots := make([]*x509.Certificate, len(trustedRoots))
	copy(roots, trustedRoots)
	v := &Verifier{
		trustedRoots: roots,
	}
	for _, opt := range opts {
		opt(v)
	}
	return v
}

// Verify validates the entire attestation statement.
//
// Performs three main checks:
//  1. Certificate chain validation, and for the DICE format the root type
//     its DiceTcbInfo declares
//  2. Signature verification
//  3. Optional freshness and PCR validation
//
// The Result records every check that ran, so a caller can tell which one
// failed; it is nil only when stmt or opts is invalid.
func (v *Verifier) Verify(stmt *AttestationStatement, opts *VerifyOptions) (*Result, error) {
	if err := stmt.Validate(); err != nil {
		return nil, &errs.Wrapped{Msg: "attestation: invalid statement", Err: err}
	}

	if err := opts.Validate(); err != nil {
		return nil, &errs.Wrapped{Msg: "attestation: invalid options", Err: err}
	}

	result := &Result{
		AttestationFormat: stmt.Format,
	}

	// Verify certificate chain
	paths, err := v.verifyChain(stmt, opts)
	if err != nil {
		result.ChainValid = false
		result.ChainErrors = append(result.ChainErrors, err)
		result.Error = err
		return result, err
	}
	result.ChainValid = true

	// A DICE chain declares its root of trust in DiceTcbInfo (TCG DICE
	// Attestation Architecture r0.23 section 6.1.1). CA m452: it is read only
	// from the certificates on the paths that verified to a trust anchor, so
	// an unanchored chain reports unreported, and a software root -- notSecure
	// or a software vendorInfo -- on any layer makes the result software.
	//
	// Layer references are a policy the caller set from its own record of
	// the device: a statement whose format is not DICE never reaches the
	// appraisal, so it cannot meet the policy and is refused.
	if opts.DICELayerReferences != nil && Normalize(stmt.Format) != FormatDICE {
		err := &errs.Detail{Err: dice.ErrLayerReferenceNotFound, Detail: "layer references are given and the statement is not dice evidence"}
		result.Error = err
		return result, &errs.Wrapped{Msg: "attestation: dice claims set", Err: err}
	}
	if Normalize(stmt.Format) == FormatDICE {
		rootType, err := dice.RootTypeFromPaths(paths)
		if err != nil {
			result.Error = err
			return result, &errs.Wrapped{Msg: "attestation: dice root type", Err: err}
		}
		result.RootType = rootType

		// Layer references are a policy the caller set, a trusted-firmware
		// set is always appraised, and a version-2 set is read only from an
		// anchored chain: a chain that verified to no trust anchor can do
		// none of these, so it is refused.
		namesV2 := false
		if paths == nil {
			namesV2, err = leafCarriesClaimsSetV2(stmt)
			if err != nil {
				result.Error = err
				return result, &errs.Wrapped{Msg: "attestation: dice claims set", Err: err}
			}
		}
		if paths == nil && (opts.DICELayerReferences != nil || namesV2) {
			err := &errs.Detail{Err: dice.ErrClaimsSetV2Unanchored, Detail: "a version-2 claims set or layer references, and the chain verified to no trust anchor"}
			result.Error = err
			return result, &errs.Wrapped{Msg: "attestation: dice claims set", Err: err}
		}

		// A version-2 alias claims set (eat_profile 265, submods 266) is
		// read, like the root type, only from an anchored chain.
		if paths != nil {
			claimsV2, claimsTFW, err := verifyDICEClaims(stmt, paths, opts)
			if err != nil {
				result.Error = err
				return result, &errs.Wrapped{Msg: "attestation: dice claims set", Err: err}
			}
			result.DICEClaimsV2 = claimsV2
			result.DICEClaimsTrustedFirmware = claimsTFW
		}
	}

	// Verify signature
	if err := v.VerifySignature(stmt, opts); err != nil {
		result.SignatureValid = false
		result.Error = err
		return result, &errs.Detail{Err: ErrSignatureVerificationFailed, Detail: fmt.Sprintf("%v", err)}
	}
	result.SignatureValid = true

	// Verify freshness if requested. A trusted-firmware set's freshness is
	// its signed challenge, which dice.Verify always held to
	// opts.ExpectedNonce, whatever CheckFreshness says: the result reports
	// it, and the statement's unsigned nonce and creation time add nothing.
	if result.DICEClaimsTrustedFirmware != nil {
		result.FreshnessValid = true
	} else if opts.CheckFreshness {
		if err := v.verifyFreshness(stmt, opts); err != nil {
			result.FreshnessValid = false
			result.Error = err
			return result, &errs.Wrapped{Msg: "attestation: freshness check failed", Err: err}
		}
		result.FreshnessValid = true
	}

	// Verify PCRs if requested (TPM2 only)
	if opts.VerifyPCRs && stmt.PCRValues != nil {
		if err := v.verifyPCRs(stmt, opts); err != nil {
			result.PCRsValid = false
			result.Error = err
			return result, &errs.Wrapped{Msg: "attestation: PCR verification failed", Err: err}
		}
		result.PCRsValid = true
	}

	result.Valid = true
	return result, nil
}

// TrustAnchorCount returns the number of trust anchors configured on the
// verifier. A verifier with zero anchors cannot establish hardware provenance
// and is rejected by VerifyChainAnchored. A store-backed verifier counts the
// store's roots of its chain purpose as read now (quarantined roots excluded);
// a store read error counts as zero, so registration fails closed.
func (v *Verifier) TrustAnchorCount() int {
	stored, err := v.storeChainRoots()
	if err != nil {
		return 0
	}
	return len(v.trustedRoots) + len(stored)
}

// StoreBacked reports whether the verifier reads chain anchors from a trust
// store on each verification, so an empty pool can be filled without a restart.
func (v *Verifier) StoreBacked() bool {
	return v.store != nil && v.chainPurpose != ""
}

// anchors returns the effective trust anchor set: the anchors the verifier was
// constructed with, plus any supplied per-call through the options.
func (v *Verifier) anchors(opts *VerifyOptions) ([]*x509.Certificate, error) {
	stored, err := v.storeChainRoots()
	if err != nil {
		return nil, err
	}
	combined := make([]*x509.Certificate, 0, len(v.trustedRoots)+len(stored))
	combined = append(combined, v.trustedRoots...)
	combined = append(combined, stored...)
	if opts != nil {
		combined = append(combined, opts.TrustedRoots...)
	}
	return combined, nil
}

// storeChainRoots reads the store's roots of the chain purpose. It runs once
// per verification, so a root quarantined, removed or imported takes effect
// at the next one. A store that cannot answer refuses the verification with
// its error (fails closed).
func (v *Verifier) storeChainRoots() ([]*x509.Certificate, error) {
	if v.store == nil || v.chainPurpose == "" {
		return nil, nil
	}
	// CertificatesByPurpose only classifies; the quarantine is enforced here,
	// as BuildTrustPool and DAOStore.Anchors do (docs/SPEC.md trust-roots).
	if !truststore.IsAnchorPurpose(v.chainPurpose) {
		return nil, &errs.Wrapped{Msg: "attestation: chain purpose " + string(v.chainPurpose), Err: truststore.ErrNotAnchorPurpose}
	}
	roots, err := v.store.CertificatesByPurpose(v.chainPurpose)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "attestation: trust store anchors", Err: err}
	}
	return roots, nil
}

// VerifyChain validates the certificate chain in the attestation statement.
//
// The chain is ordered leaf-first: index 0 is the attesting certificate and
// each subsequent entry is its issuer (YubiKey PIV: slot cert, f9 attestation
// cert, Yubico PIV Root CA; TPM 2.0: AK/IAK cert, EK cert, manufacturer CA).
//
// Verification is structural (each certificate is signed by the next, and no
// certificate in the chain is expired or not yet valid) and, when trust
// anchors are configured on the verifier or in the options, path validation
// against those anchors. Configured anchors are always enforced — they are
// never accepted and then ignored.
//
// VerifyChain does not by itself require an anchor: with no anchors configured
// it performs structural validation only, which proves nothing about hardware
// provenance because the whole chain is caller-supplied. Callers that gate a
// security decision on hardware provenance must use VerifyChainAnchored, which
// fails closed when no anchors are configured.
func (v *Verifier) VerifyChain(stmt *AttestationStatement, opts *VerifyOptions) error {
	_, err := v.verifyChain(stmt, opts)
	return err
}

// verifyChain is VerifyChain returning the paths anchoring verified, or nil
// when no anchors are configured and the chain was checked structurally only.
func (v *Verifier) verifyChain(stmt *AttestationStatement, opts *VerifyOptions) ([][]*x509.Certificate, error) {
	if stmt == nil {
		return nil, ErrNilStatement
	}
	if len(stmt.CertificateChain) == 0 {
		return nil, ErrEmptyCertificateChain
	}

	now := time.Now()
	if opts != nil && opts.CurrentTime != nil {
		now = time.Unix(*opts.CurrentTime, 0)
	}

	anchors, err := v.anchors(opts)
	if err != nil {
		return nil, err
	}
	if err := verifyChainStructureOver(stmt, anchors, now); err != nil {
		return nil, err
	}
	// A store-backed chain purpose whose last root was quarantined or
	// removed must not fall back to the structural-only check: that would
	// let a withdrawn or caller-minted chain verify. Only a verifier built
	// without any anchor source stays structural-only.
	if len(anchors) == 0 && v.store != nil && v.chainPurpose != "" {
		return nil, ErrNoTrustAnchors
	}
	return verifyChainOver(stmt, anchors, now)
}

// verifyChainOver anchors the structurally valid chain at the one anchor
// snapshot given; with no anchors it is structural-only.
func verifyChainOver(stmt *AttestationStatement, anchors []*x509.Certificate, now time.Time) ([][]*x509.Certificate, error) {
	if len(anchors) > 0 {
		return verifyChainAnchoring(stmt.CertificateChain, anchors, stmt.Format, now)
	}
	return nil, nil
}

// VerifyChainAnchored validates the certificate chain and requires that it
// terminate at a configured trust anchor.
//
// It fails closed. When no trust anchors are configured it returns
// ErrNoTrustAnchors instead of falling back to structural-only validation: a
// self-consistent chain minted by the caller must never satisfy an
// attestation gate. A leaf carrying a trusted-firmware claims set is refused
// with dice.ErrLayerReferenceNotFound: its layers are appraised only by
// Verify, against references.
//
// A DICE statement is verified by dice.Verify over the anchors its chain
// verified to: the device keys are ECDSA P-256, the leaf's claims set answers
// opts.ExpectedNonce, and a version-2 set passes its rules. The nonce is
// required, so a DICE statement without one is dice.ErrNonceRequired. The
// operational state the chain declares is not judged here. Other formats do
// not read ExpectedNonce.
func (v *Verifier) VerifyChainAnchored(stmt *AttestationStatement, opts *VerifyOptions) error {
	if stmt == nil {
		return ErrNilStatement
	}
	// One anchor snapshot serves both the emptiness check and the chain
	// check: a store that changes between two reads must not turn an
	// anchored verification into a structural-only one.
	anchors, err := v.anchors(opts)
	if err != nil {
		return err
	}
	if len(anchors) == 0 {
		return ErrNoTrustAnchors
	}
	if len(stmt.CertificateChain) == 0 {
		return ErrEmptyCertificateChain
	}
	now := time.Now()
	if opts != nil && opts.CurrentTime != nil {
		now = time.Unix(*opts.CurrentTime, 0)
	}
	if err := verifyChainStructureOver(stmt, anchors, now); err != nil {
		return err
	}
	paths, err := verifyChainOver(stmt, anchors, now)
	if err != nil {
		return err
	}
	// Anchoring appraises no layers: a trusted-firmware set is always
	// appraised against references (Verify), so it is refused here rather
	// than passed on the chain alone.
	tfw, err := leafCarriesTrustedFirmwareSet(stmt)
	if err != nil {
		return err
	}
	if tfw {
		return &errs.Detail{Err: dice.ErrLayerReferenceNotFound, Detail: "the dice leaf carries a trusted-firmware claims set, which chain anchoring does not appraise"}
	}
	if Normalize(stmt.Format) != FormatDICE {
		return nil
	}
	// This gate does not judge operational state: every flag is permitted.
	diceOpts := &dice.VerifyOptions{
		TrustedRoots: pathAnchors(paths),
		CurrentTime:  now,
		PermittedFlags: dice.OperationalFlags{
			NotConfigured: true,
			NotSecure:     true,
			Recovery:      true,
			Debug:         true,
		},
	}
	if opts != nil {
		diceOpts.ExpectedNonce = opts.ExpectedNonce
	}
	_, err = dice.Verify(withPathCertificates(stmt.CertificateChain, paths), diceOpts)
	return err
}

// pathAnchors is a pool of the anchors the verified paths end in.
func pathAnchors(paths [][]*x509.Certificate) *x509.CertPool {
	roots := x509.NewCertPool()
	for _, path := range paths {
		if len(path) > 0 {
			roots.AddCert(path[len(path)-1])
		}
	}
	return roots
}

// verifyChainStructureOver is verifyChainStructure, except that a DICE alias
// supplied alone, with anchors configured, need not be self-signed: its
// issuer may be a configured anchor, and the path validation verifyChainOver
// runs next is what authenticates it.
func verifyChainStructureOver(stmt *AttestationStatement, anchors []*x509.Certificate, now time.Time) error {
	err := verifyChainStructure(stmt.CertificateChain, now)
	if errors.Is(err, ErrInvalidSelfSignedCert) && len(stmt.CertificateChain) == 1 && len(anchors) > 0 && Normalize(stmt.Format) == FormatDICE {
		return nil
	}
	return err
}

// verifyChainStructure checks that the leaf-first chain is internally
// consistent: every certificate is temporally valid and signed by its
// successor. A single-certificate chain must be self-signed.
func verifyChainStructure(chain []*x509.Certificate, now time.Time) error {
	attestingCert := chain[0]

	if now.Before(attestingCert.NotBefore) {
		return &errs.Affix{Err: ErrCertificateNotYetValid, Suffix: fmt.Sprintf(" (valid from %s)", attestingCert.NotBefore)}
	}

	if now.After(attestingCert.NotAfter) {
		return &errs.Affix{Err: ErrCertificateExpired, Suffix: fmt.Sprintf(" (expired at %s)", attestingCert.NotAfter)}
	}

	// If only one cert, check for self-signed
	if len(chain) == 1 {
		cert := attestingCert
		// Try CheckSignatureFrom first (handles RSA, ECDSA, Ed25519)
		if err := cert.CheckSignatureFrom(cert); err == nil {
			return nil
		}
		// Fallback: try CheckSignature directly for non-CA self-signed certs
		if err := cert.CheckSignature(cert.SignatureAlgorithm,
			cert.RawTBSCertificate, cert.Signature); err != nil {
			return &errs.Detail{Err: ErrInvalidSelfSignedCert, Detail: fmt.Sprintf("%v", err)}
		}
		return nil
	}

	// Verify chain of signatures
	for i := 0; i < len(chain)-1; i++ {
		currentCert := chain[i]
		nextCert := chain[i+1]

		// Verify current cert is signed by next cert
		if err := nextCert.CheckSignature(currentCert.SignatureAlgorithm,
			currentCert.RawTBSCertificate,
			currentCert.Signature); err != nil {
			return &errs.Affix{Err: ErrInvalidChainSignature, Suffix: fmt.Sprintf(" at position %d: %v", i, err)}
		}

		// Verify next cert is not expired
		if now.Before(nextCert.NotBefore) {
			return &errs.Detail{Err: ErrCertificateNotYetValid, Detail: fmt.Sprintf("intermediate certificate %d", i+1)}
		}

		if now.After(nextCert.NotAfter) {
			return &errs.Detail{Err: ErrCertificateExpired, Detail: fmt.Sprintf("intermediate certificate %d", i+1)}
		}
	}

	return nil
}

// verifyChainAnchoring performs X.509 path validation of the leaf-first chain
// against the supplied trust anchors. Every certificate the caller supplied
// beyond the leaf is offered as an intermediate only — none of them can act as
// an anchor, so a chain that terminates in a caller-minted root is rejected
// with ErrChainNotAnchored.
//
// ExtKeyUsageAny is used deliberately: hardware attestation certificates carry
// vendor extended key usages (for example the TCG tcg-kp-EKCertificate OID
// 2.23.133.8.1 on TPM EK certificates) rather than the TLS usages Go checks by
// default.
//
// A DICE chain is anchored through dice.VerifyChain, which decodes the
// critical DiceTcbInfo every DICE certificate carries (TCG DICE Attestation
// Architecture r0.23 section 6.1.1: it SHOULD be critical) before marking it
// handled; crypto/x509 alone refuses that extension, and without a verified
// path CA m452 leaves the root type unreported. Its refusal is
// ErrChainNotAnchored wrapping the dice error.
//
// It returns the verified paths, so that a caller reading claims out of the
// chain can confine itself to the certificates they authenticate.
func verifyChainAnchoring(chain []*x509.Certificate, anchors []*x509.Certificate, format string, now time.Time) ([][]*x509.Certificate, error) {
	roots := x509.NewCertPool()
	for _, anchor := range anchors {
		roots.AddCert(anchor)
	}

	var paths [][]*x509.Certificate
	var err error
	if Normalize(format) == FormatDICE {
		paths, err = dice.VerifyChain(chain, roots, now)
		if err != nil {
			return nil, &errs.Joined{Lead: ErrChainNotAnchored, Cause: err}
		}
		return paths, nil
	}
	paths, err = verifyX509Chain(chain, roots, now)
	if err != nil {
		return nil, &errs.Detail{Err: ErrChainNotAnchored, Detail: fmt.Sprintf("%v", err)}
	}

	return paths, nil
}

// verifyX509Chain validates the leaf-first chain to roots with crypto/x509
// alone, offering every certificate beyond the leaf as an intermediate.
func verifyX509Chain(chain []*x509.Certificate, roots *x509.CertPool, now time.Time) ([][]*x509.Certificate, error) {
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}

	return chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
}

// VerifySignature verifies the cryptographic signature over the attestation data.
func (v *Verifier) VerifySignature(stmt *AttestationStatement, opts *VerifyOptions) error {
	if len(stmt.Signature) == 0 {
		return ErrEmptySignature
	}

	if stmt.AttestingKeyPublic == nil {
		return ErrNilAttestingKey
	}

	// The data being signed is the attestation data
	dataToVerify := stmt.AttestationData
	if len(dataToVerify) == 0 {
		// Fallback: use public key bytes for verification
		pubBytes, err := x509.MarshalPKIXPublicKey(stmt.AttestedKeyPublic)
		if err != nil {
			return &errs.Detail{Err: ErrMarshalAttestedKey, Detail: fmt.Sprintf("%v", err)}
		}
		dataToVerify = pubBytes
	}

	// Determine signature algorithm and verify using map-based dispatch
	switch pubKey := stmt.AttestingKeyPublic.(type) {
	case *rsa.PublicKey:
		return v.verifyRSASignature(pubKey, stmt.Signature, dataToVerify, stmt.SignatureAlgorithm)
	case *ecdsa.PublicKey:
		return v.verifyECDSASignature(pubKey, stmt.Signature, dataToVerify, stmt.SignatureAlgorithm)
	case ed25519.PublicKey:
		return v.verifyEd25519Signature(pubKey, stmt.Signature, dataToVerify)
	default:
		return &errs.Detail{Err: ErrUnsupportedKeyType, Detail: fmt.Sprintf("%T", stmt.AttestingKeyPublic)}
	}
}

// verifyRSASignature verifies an RSA PKCS#1 v1.5 signature.
func (v *Verifier) verifyRSASignature(pubKey *rsa.PublicKey, sig, data []byte, sigAlg x509.SignatureAlgorithm) error {
	hash, ok := rsaHashAlgorithms[sigAlg]
	if !ok {
		return &errs.Detail{Err: ErrUnsupportedSignatureAlgorithm, Detail: sigAlg.String()}
	}

	h := hash.New()
	h.Write(data)
	digest := h.Sum(nil)

	if err := rsa.VerifyPKCS1v15(pubKey, hash, digest, sig); err != nil {
		return &errs.Detail{Err: ErrSignatureVerificationFailed, Detail: fmt.Sprintf("%v", err)}
	}

	return nil
}

// verifyECDSASignature verifies an ECDSA ASN.1 signature.
func (v *Verifier) verifyECDSASignature(pubKey *ecdsa.PublicKey, sig, data []byte, sigAlg x509.SignatureAlgorithm) error {
	hash, ok := ecdsaHashAlgorithms[sigAlg]
	if !ok {
		return &errs.Detail{Err: ErrUnsupportedSignatureAlgorithm, Detail: sigAlg.String()}
	}

	h := hash.New()
	h.Write(data)
	digest := h.Sum(nil)

	if !ecdsa.VerifyASN1(pubKey, digest, sig) {
		return ErrSignatureVerificationFailed
	}

	return nil
}

// verifyEd25519Signature verifies an Ed25519 signature.
// Ed25519 operates on raw data without pre-hashing.
func (v *Verifier) verifyEd25519Signature(pubKey ed25519.PublicKey, sig, data []byte) error {
	if !ed25519.Verify(pubKey, data, sig) {
		return ErrSignatureVerificationFailed
	}
	return nil
}

// verifyFreshness checks that the attestation is not too old.
func (v *Verifier) verifyFreshness(stmt *AttestationStatement, opts *VerifyOptions) error {
	if opts.ExpectedNonce != nil {
		if !bytesEqual(stmt.Nonce, opts.ExpectedNonce) {
			return ErrNonceMismatch
		}
	}

	if stmt.CreatedAt == "" {
		return ErrMissingTimestamp
	}

	createdTime, err := time.Parse(time.RFC3339, stmt.CreatedAt)
	if err != nil {
		return &errs.Detail{Err: ErrInvalidTimestamp, Detail: fmt.Sprintf("%v", err)}
	}

	now := time.Now()
	if opts.CurrentTime != nil {
		now = time.Unix(*opts.CurrentTime, 0)
	}

	age := now.Sub(createdTime)
	if age < 0 {
		return ErrFutureTimestamp
	}

	window := time.Duration(opts.FreshnessWindow) * time.Second
	if age > window {
		return &errs.Affix{Err: ErrAttestationExpired, Suffix: fmt.Sprintf(" (age: %v, allowed: %v)", age, window)}
	}

	return nil
}

// verifyPCRs checks that TPM PCR values match expected values.
func (v *Verifier) verifyPCRs(stmt *AttestationStatement, opts *VerifyOptions) error {
	if len(stmt.PCRValues) == 0 {
		if len(opts.ExpectedPCRs) > 0 {
			return ErrMissingPCRs
		}
		return nil
	}

	// If no expected PCRs provided, just verify PCRs exist
	if len(opts.ExpectedPCRs) == 0 {
		return nil
	}

	// Verify each expected PCR
	for pcrIdx, expectedDigest := range opts.ExpectedPCRs {
		actualDigest, ok := stmt.PCRValues[pcrIdx]
		if !ok {
			return &errs.Detail{Err: ErrPCRMissing, Detail: fmt.Sprintf("PCR %d", pcrIdx)}
		}

		if !bytesEqual(actualDigest, expectedDigest) {
			return &errs.Detail{Err: ErrPCRMismatch, Detail: fmt.Sprintf("PCR %d (expected %x, got %x)", pcrIdx, expectedDigest, actualDigest)}
		}
	}

	return nil
}

// bytesEqual compares byte slices in constant time to prevent timing attacks.
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	result := byte(0)
	for i := 0; i < len(a); i++ {
		result |= a[i] ^ b[i]
	}
	return result == 0
}

// verifyDICEClaims reads the leaf's tcg-dice-UCCS-evidence claims set and,
// when it carries eat_profile 265 or submods 266, holds the statement's
// attesting key to the leaf's key and checks the set by the rules its profile
// chooses: a version-2 set with dice.VerifyClaimsSetV2, a trusted-firmware
// set with dice.Verify over the anchors paths end in, with opts.ExpectedNonce
// and opts.DICELayerReferences. A leaf with no claims set, or with a
// version-1 set, yields nil. With opts.DICELayerReferences set (non-nil, even
// empty), a leaf carrying no trusted-firmware set (of either revision) is
// refused with
// dice.ErrLayerReferenceNotFound. The caller has verified the chain to a trust
// anchor.
func verifyDICEClaims(stmt *AttestationStatement, paths [][]*x509.Certificate, opts *VerifyOptions) (*dice.ClaimsSetV2, *dice.ClaimsSetTrustedFirmware, error) {
	chain := stmt.CertificateChain
	// Layer references are a policy the caller set: a leaf that carries no
	// trusted-firmware set cannot meet it, so it is refused, never passed
	// unappraised.
	noLayers := func() error {
		if opts.DICELayerReferences == nil {
			return nil
		}
		return &errs.Detail{Err: dice.ErrLayerReferenceNotFound, Detail: "layer references are given and the dice leaf carries no trusted-firmware claims set"}
	}
	if len(chain) == 0 || chain[0] == nil {
		return nil, nil, noLayers()
	}
	leaf := chain[0]
	claims, err := dice.UccsFromCertificate(leaf)
	if errors.Is(err, dice.ErrUccsEvidenceNotFound) {
		return nil, nil, noLayers()
	}
	if err != nil {
		return nil, nil, err
	}
	if !dice.IsClaimsSetV2(claims) {
		return nil, nil, noLayers()
	}
	// The result reports what the leaf states, so the statement must be
	// signed by the leaf's own key.
	if err := verifyDICESigner(stmt, paths); err != nil {
		return nil, nil, err
	}
	profile, err := dice.ClaimsSetProfile(claims)
	if err != nil {
		return nil, nil, err
	}
	if !isTrustedFirmwareProfile(profile) {
		if err := noLayers(); err != nil {
			return nil, nil, err
		}
		claimsV2, err := dice.VerifyClaimsSetV2(claims, nil)
		return claimsV2, nil, err
	}
	// The set vouches for the alias key whose certificate carries it, so
	// that is the only key the statement may name as attested.
	if err := verifyDICELeafKey(stmt.AttestedKeyPublic, leaf, "the statement's attested key is not the dice leaf's key"); err != nil {
		return nil, nil, err
	}

	// A trusted-firmware set is read by dice.Verify over the anchors the
	// chain verified to: the challenge in the signed set, the P-256 alias
	// key and its ecdsa-with-SHA256 signature, the root type and flags (a
	// software root is not permitted), one UEID, and the layers appraised
	// against the references of the model the caller registered the device
	// as; with none the set is refused, never left unappraised.
	diceOpts := &dice.VerifyOptions{
		TrustedRoots:            pathAnchors(paths),
		ExpectedNonce:           opts.ExpectedNonce,
		RequireDeviceSignedLeaf: true,
		LayerReferences:         opts.DICELayerReferences,
	}
	if opts.CurrentTime != nil {
		diceOpts.CurrentTime = time.Unix(*opts.CurrentTime, 0)
	}
	evidence, err := dice.Verify(withPathCertificates(chain, paths), diceOpts)
	if err != nil {
		return nil, nil, err
	}
	return nil, evidence.ClaimsTrustedFirmware, nil
}

// verifyDICELeafKey refuses a statement key that is not the DICE leaf's
// public key; detail names which key.
// verifyDICESigner holds the statement's signer to the DICE leaf: the
// leaf's own key, or, when the signed data is the leaf certificate itself
// (its TBSCertificate and signature), the key of the issuer that signed the
// leaf on a verified path, which is the key that signed the claims.
func verifyDICESigner(stmt *AttestationStatement, paths [][]*x509.Certificate) error {
	leaf := stmt.CertificateChain[0]
	if bytes.Equal(stmt.AttestationData, leaf.RawTBSCertificate) && bytes.Equal(stmt.Signature, leaf.Signature) {
		for _, path := range paths {
			if len(path) > 1 && verifyDICELeafKey(stmt.AttestingKeyPublic, path[1], "") == nil {
				return nil
			}
		}
	}
	return verifyDICELeafKey(stmt.AttestingKeyPublic, leaf, "the statement is not signed by the dice leaf's key")
}

// withPathCertificates is chain with every certificate of the verified paths
// it lacks appended, the anchor of an alias supplied alone among them, so
// the device-key checks dice.Verify runs over its chain read the whole
// authenticated path, whether or not the caller sent the issuer.
func withPathCertificates(chain []*x509.Certificate, paths [][]*x509.Certificate) []*x509.Certificate {
	out := append([]*x509.Certificate(nil), chain...)
	for _, path := range paths {
		for _, cert := range path {
			present := false
			for _, have := range out {
				if have.Equal(cert) {
					present = true
					break
				}
			}
			if !present {
				out = append(out, cert)
			}
		}
	}
	return out
}

func verifyDICELeafKey(statementKey crypto.PublicKey, leaf *x509.Certificate, detail string) error {
	// A typed-nil key passes an interface nil check; it is refused, never
	// compared, and the comparison is the parsed leaf key's.
	if statementKey == nil || reflect.ValueOf(statementKey).Kind() == reflect.Pointer && reflect.ValueOf(statementKey).IsNil() {
		return &errs.Detail{Err: ErrKeyNotBound, Detail: detail}
	}
	key, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !key.Equal(statementKey) {
		return &errs.Detail{Err: ErrKeyNotBound, Detail: detail}
	}
	return nil
}

// leafCarriesClaimsSetV2 reports whether the statement's leaf carries a
// version-2 claims set (eat_profile 265 or submods 266), the trusted-firmware
// profile's or another: each is read only from an anchored chain. A leaf with
// no claims set, or a version-1 set, names nothing. A claims set that does not
// parse, or whose profile does not read, is returned as its error: what it
// names is unknown, so it is never passed as naming nothing.
func leafCarriesClaimsSetV2(stmt *AttestationStatement) (bool, error) {
	if len(stmt.CertificateChain) == 0 || stmt.CertificateChain[0] == nil {
		return false, nil
	}
	claims, err := dice.UccsFromCertificate(stmt.CertificateChain[0])
	if errors.Is(err, dice.ErrUccsEvidenceNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !dice.IsClaimsSetV2(claims) {
		return false, nil
	}
	if _, err := dice.ClaimsSetProfile(claims); err != nil {
		return false, err
	}
	return true, nil
}

// leafCarriesTrustedFirmwareSet reports whether the statement's leaf carries
// a trusted-firmware claims set (of either revision). A claims set that does
// not parse, or whose profile does not read, is returned as its error.
func leafCarriesTrustedFirmwareSet(stmt *AttestationStatement) (bool, error) {
	v2, err := leafCarriesClaimsSetV2(stmt)
	if err != nil || !v2 {
		return false, err
	}
	claims, err := dice.UccsFromCertificate(stmt.CertificateChain[0])
	if err != nil {
		return false, err
	}
	profile, err := dice.ClaimsSetProfile(claims)
	if err != nil {
		return false, err
	}
	return isTrustedFirmwareProfile(profile), nil
}

// isTrustedFirmwareProfile reports whether profile is a revision of the
// trusted-firmware EAT profile; every revision is read by its rules.
func isTrustedFirmwareProfile(profile dice.ProfileVersion) bool {
	return profile == dice.ProfileTrustedFirmware || profile == dice.ProfileTrustedFirmware2
}

// Hash returns a SHA-256 hash of the attested public key.
func (stmt *AttestationStatement) Hash() ([]byte, error) {
	pubBytes, err := x509.MarshalPKIXPublicKey(stmt.AttestedKeyPublic)
	if err != nil {
		return nil, &errs.Detail{Err: ErrMarshalAttestedKey, Detail: fmt.Sprintf("%v", err)}
	}

	h := sha256.Sum256(pubBytes)
	return h[:], nil
}
