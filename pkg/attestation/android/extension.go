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

// Package android provides parsing and verification for Android Key Attestation
// extensions embedded in X.509 certificates produced by Android Keystore.
//
// The Android Key Attestation extension (OID 1.3.6.1.4.1.11129.2.1.17) provides
// cryptographic proof that a key was generated inside Android hardware security
// modules (TEE or StrongBox). This package extracts and validates these
// attestation claims.
//
// See: https://source.android.com/docs/security/features/keystore/attestation
package android

import (
	"bytes"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// AndroidKeyAttestationOID is the OID for the Android Key Attestation extension.
var AndroidKeyAttestationOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

// SecurityLevel represents the security level of a key or the attestation itself.
type SecurityLevel int

const (
	// SecurityLevelSoftware indicates the key is protected by software only.
	SecurityLevelSoftware SecurityLevel = 0

	// SecurityLevelTrustedEnvironment indicates the key is protected by the TEE.
	SecurityLevelTrustedEnvironment SecurityLevel = 1

	// SecurityLevelStrongBox indicates the key is protected by a dedicated
	// hardware security module (StrongBox).
	SecurityLevelStrongBox SecurityLevel = 2
)

// securityLevelNames provides O(1) lookup for security level display names.
var securityLevelNames = map[SecurityLevel]string{
	SecurityLevelSoftware:           "software",
	SecurityLevelTrustedEnvironment: "tee",
	SecurityLevelStrongBox:          "strongbox",
}

// String returns the human-readable name of the security level.
func (sl SecurityLevel) String() string {
	if name, ok := securityLevelNames[sl]; ok {
		return name
	}
	return fmt.Sprintf("unknown(%d)", int(sl))
}

// Typed errors for the android attestation package.
var (
	// ErrExtensionNotFound indicates the Android Key Attestation extension was
	// not present in the certificate.
	ErrExtensionNotFound = errors.New("android: key attestation extension not found")

	// ErrExtensionParseFailed indicates ASN.1 parsing of the extension failed.
	ErrExtensionParseFailed = errors.New("android: failed to parse attestation extension")

	// ErrInvalidSecurityLevel indicates an unrecognized security level value.
	ErrInvalidSecurityLevel = errors.New("android: invalid security level")

	// ErrNilCertificate indicates a nil certificate was provided.
	ErrNilCertificate = errors.New("android: nil certificate")

	// ErrChainTooShort indicates the certificate chain does not contain enough
	// certificates for verification.
	ErrChainTooShort = errors.New("android: certificate chain too short")

	// ErrNonceMismatch indicates the attestation challenge does not match
	// the expected nonce.
	ErrNonceMismatch = errors.New("android: attestation nonce mismatch")

	// ErrInsufficientSecurityLevel indicates the attestation security level
	// is below the required minimum.
	ErrInsufficientSecurityLevel = errors.New("android: security level below minimum")

	// ErrUnverifiedBoot indicates the device boot state is not verified.
	ErrUnverifiedBoot = errors.New("android: device boot state is not verified")

	// ErrNilVerifyOptions indicates nil verification options were provided.
	ErrNilVerifyOptions = errors.New("android: verify options cannot be nil")

	// ErrChainVerificationFailed indicates the certificate chain could not
	// be verified against the trusted roots.
	ErrChainVerificationFailed = errors.New("android: certificate chain verification failed")
)

// KeyDescription represents the parsed Android Key Attestation extension.
//
// See: https://source.android.com/docs/security/features/keystore/attestation#key-attestation-ext-schema
type KeyDescription struct {
	// AttestationVersion is the version of the attestation schema.
	AttestationVersion int

	// AttestationSecurityLevel indicates where the attestation was generated.
	AttestationSecurityLevel SecurityLevel

	// KeymasterVersion is the version of the Keymaster/KeyMint HAL.
	KeymasterVersion int

	// KeymasterSecurityLevel indicates the security level of the Keymaster implementation.
	KeymasterSecurityLevel SecurityLevel

	// AttestationChallenge is the challenge nonce provided during key generation.
	AttestationChallenge []byte

	// UniqueID is an optional device-unique identifier.
	UniqueID []byte

	// SoftwareEnforced contains key properties enforced by software.
	SoftwareEnforced AuthorizationList

	// TeeEnforced contains key properties enforced by the TEE or StrongBox.
	TeeEnforced AuthorizationList
}

// AuthorizationList contains key authorization properties.
type AuthorizationList struct {
	// Purpose contains the allowed key usages (tag 1), one of the
	// Purpose* constants per entry. Nil means the list carried no purpose
	// claim, which is not the same as an explicit empty set -- ASN.1 has no
	// way to tell those apart here, so both parse to nil.
	Purpose []int

	// Algorithm is the cryptographic algorithm of the key.
	Algorithm int

	// KeySize is the size of the key in bits.
	KeySize int

	// EcCurve is the elliptic curve identifier for EC keys.
	EcCurve int

	// NoAuthRequired is true when the list carries noAuthRequired (tag
	// 503): the key may be used without any user authentication.
	NoAuthRequired bool

	// UserAuthType is the userAuthType bit mask (tag 504): the
	// HardwareAuthenticatorType values OR-ed together (UserAuthBiometric
	// is the biometric bit); zero when the list carries no claim.
	// HasUserAuthType tells an absent tag from a zero mask (go-xkms#132).
	UserAuthType    int
	HasUserAuthType bool

	// AuthTimeout is the authTimeout (tag 505) in seconds, meaningful only
	// when HasAuthTimeout is true. An absent authTimeout on a key that
	// requires authentication means every use needs a fresh authentication;
	// a present one, of any value, means an authentication unlocks the key
	// for that long. HasAuthTimeout is set by the tag's presence alone, so a
	// value that fails to parse still reads as a timeout claim rather than as
	// per-use authentication.
	AuthTimeout    int
	HasAuthTimeout bool

	// AllowWhileOnBody is true when the list carries allowWhileOnBody (tag
	// 506): the key stays usable after its timeout while the device is on
	// the user's body.
	AllowWhileOnBody bool

	// Origin indicates how the key was created (tag 702), one of the
	// Origin* constants. It is OriginUnknown when the list carried no
	// origin claim at all, never the bare zero value -- OriginGenerated is
	// also zero, and an absent claim must not read as a claim of GENERATED
	// (go-xkms#132).
	Origin int

	// RootOfTrust contains device boot state information, if present.
	RootOfTrust *RootOfTrust

	// AttestationApplicationID identifies the application that requested the
	// attestation, if present. Populated by the Keystore daemon rather than
	// by the calling application, so an app cannot name itself something else.
	//
	// It appears in the softwareEnforced list, which means a compromised
	// system image could forge it -- it identifies the caller, it does not by
	// itself prove the platform is sound. Pair it with the RootOfTrust checks,
	// which are TEE-enforced.
	AttestationApplicationID *AttestationApplicationID
}

// AttestationApplicationID names the application a key was attested for.
//
//	AttestationApplicationId ::= SEQUENCE {
//	    packageInfos     SET OF AttestationPackageInfo,
//	    signatureDigests SET OF OCTET_STRING,
//	}
type AttestationApplicationID struct {
	// Packages lists the packages sharing the calling UID.
	Packages []AttestationPackageInfo

	// SignatureDigests holds the SHA-256 digests of the signing certificates
	// of those packages. This is what pins a build: a rebuild signed with a
	// different key produces a different digest, so an attacker's repackaged
	// copy of the app cannot pass as the real one.
	SignatureDigests [][]byte
}

// AttestationPackageInfo is one package entry inside an
// AttestationApplicationID.
type AttestationPackageInfo struct {
	// Name is the Android package name.
	Name string

	// Version is the package's version code.
	Version int64
}

// RootOfTrust contains device boot state information from Android Verified Boot.
type RootOfTrust struct {
	// VerifiedBootKey is the public key used to verify the boot image.
	VerifiedBootKey []byte

	// DeviceLocked indicates whether the device bootloader is locked.
	DeviceLocked bool

	// VerifiedBootState is the Android Verified Boot state.
	VerifiedBootState VerifiedBootState

	// VerifiedBootHash is the hash of all verified boot partitions.
	VerifiedBootHash []byte
}

// VerifiedBootState represents the Android Verified Boot state.
type VerifiedBootState int

const (
	// VerifiedBootVerified means the boot chain is fully verified.
	VerifiedBootVerified VerifiedBootState = 0

	// VerifiedBootSelfSigned means the boot image is signed with a non-OEM key.
	VerifiedBootSelfSigned VerifiedBootState = 1

	// VerifiedBootUnverified means the bootloader is unlocked and no verification occurs.
	VerifiedBootUnverified VerifiedBootState = 2

	// VerifiedBootFailed means the boot image verification failed.
	VerifiedBootFailed VerifiedBootState = 3
)

// verifiedBootStateNames provides O(1) lookup for boot state display names.
var verifiedBootStateNames = map[VerifiedBootState]string{
	VerifiedBootVerified:   "verified",
	VerifiedBootSelfSigned: "self-signed",
	VerifiedBootUnverified: "unverified",
	VerifiedBootFailed:     "failed",
}

// String returns the human-readable name of the verified boot state.
func (vbs VerifiedBootState) String() string {
	if name, ok := verifiedBootStateNames[vbs]; ok {
		return name
	}
	return fmt.Sprintf("unknown(%d)", int(vbs))
}

// VerifyOptions configures Android Key Attestation verification.
type VerifyOptions struct {
	// TrustedRoots is the cert pool for verifying the certificate chain.
	TrustedRoots *x509.CertPool

	// ExpectedNonce is the challenge nonce that should appear in the attestation.
	ExpectedNonce []byte

	// MinSecurityLevel is the minimum acceptable security level.
	MinSecurityLevel SecurityLevel

	// VerifyBootState checks that the device boot state is verified.
	VerifyBootState bool

	// CurrentTime is the instant the certificate chain is validated against.
	// The zero value defers to crypto/x509, which uses the current time, so
	// leaving it unset keeps expiry enforcement on the real clock. Set it only
	// to reason about a chain at a fixed instant — auditing evidence captured
	// earlier, or testing against a chain whose validity window has passed.
	CurrentTime time.Time

	// Revocation, when set, checks every certificate of the presented and
	// the verified chain against the attestation certificate revocation
	// status list (docs/references/android-key-attestation.md §Certificate
	// revocation status list). A listed certificate fails with a
	// *RevokedCertificateError; a list the source cannot supply fails with
	// ErrStatusListUnavailable. Nil skips the check, which only callers
	// that do not decide trust (parsing, tests) should do.
	Revocation StatusListSource
}

// keyDescriptionASN1 is the raw ASN.1 structure for parsing the top-level
// KeyDescription SEQUENCE.
//
//	KeyDescription ::= SEQUENCE {
//	    attestationVersion         INTEGER,
//	    attestationSecurityLevel   SecurityLevel,
//	    keymasterVersion           INTEGER,
//	    keymasterSecurityLevel     SecurityLevel,
//	    attestationChallenge       OCTET STRING,
//	    uniqueId                   OCTET STRING,
//	    softwareEnforced           AuthorizationList,
//	    teeEnforced                AuthorizationList,
//	}
type keyDescriptionASN1 struct {
	AttestationVersion       int
	AttestationSecurityLevel asn1.Enumerated
	KeymasterVersion         int
	KeymasterSecurityLevel   asn1.Enumerated
	AttestationChallenge     []byte
	UniqueID                 []byte
	SoftwareEnforced         asn1.RawValue
	TeeEnforced              asn1.RawValue
}

// rootOfTrustASN1 is the ASN.1 structure for the RootOfTrust field.
//
//	RootOfTrust ::= SEQUENCE {
//	    verifiedBootKey    OCTET STRING,
//	    deviceLocked       BOOLEAN,
//	    verifiedBootState  VerifiedBootState,
//	    verifiedBootHash   OCTET STRING,
//	}
type rootOfTrustASN1 struct {
	VerifiedBootKey   []byte
	DeviceLocked      bool
	VerifiedBootState asn1.Enumerated
	VerifiedBootHash  []byte
}

// ParseKeyAttestation extracts and parses the Android Key Attestation extension
// from an X.509 certificate.
//
// The extension is identified by OID 1.3.6.1.4.1.11129.2.1.17 and contains
// ASN.1-encoded key attestation claims including the security level,
// attestation challenge, and authorization lists.
//
// Parameters:
//   - cert: The X.509 certificate containing the attestation extension
//
// Returns:
//   - The parsed KeyDescription or an error
func ParseKeyAttestation(cert *x509.Certificate) (*KeyDescription, error) {
	if cert == nil {
		return nil, ErrNilCertificate
	}

	// Find the attestation extension by OID
	var extValue []byte
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(AndroidKeyAttestationOID) {
			extValue = ext.Value
			break
		}
	}

	if extValue == nil {
		return nil, ErrExtensionNotFound
	}

	// Parse the top-level ASN.1 SEQUENCE
	var raw keyDescriptionASN1
	rest, err := asn1.Unmarshal(extValue, &raw)
	if err != nil {
		return nil, &errs.Detail{Err: ErrExtensionParseFailed, Detail: fmt.Sprintf("%v", err)}
	}
	if len(rest) > 0 {
		return nil, &errs.Detail{Err: ErrExtensionParseFailed, Detail: "trailing data after KeyDescription"}
	}

	desc := &KeyDescription{
		AttestationVersion:       raw.AttestationVersion,
		AttestationSecurityLevel: SecurityLevel(raw.AttestationSecurityLevel),
		KeymasterVersion:         raw.KeymasterVersion,
		KeymasterSecurityLevel:   SecurityLevel(raw.KeymasterSecurityLevel),
		AttestationChallenge:     raw.AttestationChallenge,
		UniqueID:                 raw.UniqueID,
	}

	// Parse authorization lists minimally. The AuthorizationList is an
	// IMPLICIT tagged SEQUENCE with context-specific tags that varies across
	// attestation versions. We extract RootOfTrust from teeEnforced if present.
	// Each list is first decoded to its end, so no field reads as absent
	// merely because the walk stopped short of it.
	if err := validateAuthorizationList("teeEnforced", raw.TeeEnforced); err != nil {
		return nil, err
	}
	if err := validateAuthorizationList("softwareEnforced", raw.SoftwareEnforced); err != nil {
		return nil, err
	}
	desc.TeeEnforced = parseAuthorizationList(raw.TeeEnforced)
	desc.SoftwareEnforced = parseAuthorizationList(raw.SoftwareEnforced)

	return desc, nil
}

// parseAuthorizationList performs minimal parsing of an AuthorizationList
// ASN.1 structure. The AuthorizationList contains IMPLICIT tagged fields
// that are difficult to parse generically, so we extract only the fields
// we need.
// Context-specific tag numbers inside an AuthorizationList, from the Android
// KeyMint attestation schema (Android Key Attestation, "Attestation
// extension": the KeyDescription / AuthorizationList ASN.1 schema).
const (
	tagPurpose = 1

	// The user-authentication fields: noAuthRequired [503] EXPLICIT NULL,
	// userAuthType [504] EXPLICIT INTEGER, authTimeout [505] EXPLICIT
	// INTEGER, allowWhileOnBody [506] EXPLICIT NULL.
	tagNoAuthRequired   = 503
	tagUserAuthType     = 504
	tagAuthTimeout      = 505
	tagAllowWhileOnBody = 506

	tagOrigin                   = 702
	tagRootOfTrust              = 704
	tagAttestationApplicationID = 709
)

// UserAuthBiometric is the FINGERPRINT bit of userAuthType (tag 504,
// HardwareAuthenticatorType): the key needs a Class 3 biometric
// (AUTH_BIOMETRIC_STRONG) authentication.
const UserAuthBiometric = userAuthTypeFingerprint

// Well-known key-origin values (KeyMint tag ORIGIN / keymaster_key_origin_t).
// Origin records how the key came to exist inside the enforcement domain
// that authorized it -- generated in place, derived in place, or imported
// from outside it.
const (
	// OriginGenerated means the key was generated inside the enforcement
	// domain and never existed anywhere else.
	OriginGenerated = 0

	// OriginDerived means the key was derived inside the enforcement domain
	// from other key material, and never existed outside it in this form.
	OriginDerived = 1

	// OriginImported means the key material entered the enforcement domain
	// from outside it, and may therefore exist elsewhere too.
	OriginImported = 2

	// OriginUnknown is what some Keymaster implementations report for keys
	// that predate the origin tag. It is also parseAuthorizationList's
	// default when an AuthorizationList carries no origin claim at all: zero
	// is OriginGenerated's value, and a claim that was never made must not
	// read as a claim of GENERATED.
	OriginUnknown = 3
)

// User-authentication types, the HardwareAuthenticatorType bit mask a key's
// userAuthType (tag 504) carries: which kinds of user authentication may
// unlock the key.
const (
	// userAuthTypeNone is the value an AuthorizationList reads as when it
	// carries no userAuthType claim: no authenticator is bound to the key.
	userAuthTypeNone = 0

	// userAuthTypePassword is the device credential: PIN, pattern or
	// password (AUTH_DEVICE_CREDENTIAL).
	userAuthTypePassword = 1

	// userAuthTypeFingerprint is a Class 3 biometric (AUTH_BIOMETRIC_STRONG).
	userAuthTypeFingerprint = 2
)

// Well-known key-purpose values (KeyMint tag PURPOSE / keymaster_purpose_t).
// Purpose is the set of operations the key's enforcement domain will
// perform with it.
const (
	PurposeEncrypt   = 0
	PurposeDecrypt   = 1
	PurposeSign      = 2
	PurposeVerify    = 3
	PurposeDeriveKey = 4
	PurposeWrapKey   = 5
	PurposeAgreeKey  = 6
	PurposeAttestKey = 7
)

// attestationApplicationIDASN1 mirrors the DER inside the tag-709 OCTET STRING.
type attestationApplicationIDASN1 struct {
	PackageInfos     []attestationPackageInfoASN1 `asn1:"set"`
	SignatureDigests [][]byte                     `asn1:"set"`
}

type attestationPackageInfoASN1 struct {
	PackageName []byte
	Version     int64
}

// findAttestationApplicationID walks the AuthorizationList for tag 709 and
// decodes the application identity inside it.
//
// The value is an OCTET STRING whose contents are themselves DER, so it takes
// two decodes: the outer tagged element, then the structure within.
func findAttestationApplicationID(data []byte) *AttestationApplicationID {
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(data, &outer)
	if err != nil || len(rest) > 0 {
		return nil
	}

	remaining := outer.Bytes
	for len(remaining) > 0 {
		var elem asn1.RawValue
		remaining, err = asn1.Unmarshal(remaining, &elem)
		if err != nil {
			break
		}
		if elem.Class != asn1.ClassContextSpecific || elem.Tag != tagAttestationApplicationID {
			continue
		}

		// Unwrap the OCTET STRING, then decode what it wraps.
		var wrapped []byte
		if _, wrapErr := asn1.Unmarshal(elem.Bytes, &wrapped); wrapErr != nil {
			return nil
		}

		var parsed attestationApplicationIDASN1
		if _, parseErr := asn1.Unmarshal(wrapped, &parsed); parseErr != nil {
			return nil
		}

		appID := &AttestationApplicationID{
			Packages:         make([]AttestationPackageInfo, 0, len(parsed.PackageInfos)),
			SignatureDigests: parsed.SignatureDigests,
		}
		for _, pkg := range parsed.PackageInfos {
			appID.Packages = append(appID.Packages, AttestationPackageInfo{
				Name:    string(pkg.PackageName),
				Version: pkg.Version,
			})
		}
		return appID
	}

	return nil
}

// validateAuthorizationList decodes every element of an AuthorizationList
// SEQUENCE through to its end. The field lookups below stop at the first
// element they cannot decode, so a list read only in part would report its
// unread tags as absent; ParseKeyAttestation refuses such a list instead.
func validateAuthorizationList(name string, rawVal asn1.RawValue) error {
	if len(rawVal.FullBytes) == 0 {
		return nil
	}
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(rawVal.FullBytes, &outer)
	if err != nil {
		return &errs.Detail{Err: ErrExtensionParseFailed, Detail: fmt.Sprintf("%s authorization list: %v", name, err)}
	}
	if len(rest) > 0 {
		return &errs.Detail{Err: ErrExtensionParseFailed, Detail: name + " authorization list: trailing data"}
	}
	if outer.Class != asn1.ClassUniversal || outer.Tag != asn1.TagSequence || !outer.IsCompound {
		return &errs.Detail{Err: ErrExtensionParseFailed, Detail: name + " authorization list: not a SEQUENCE"}
	}

	remaining := outer.Bytes
	userAuthTypes, authTimeouts := 0, 0
	for len(remaining) > 0 {
		var elem asn1.RawValue
		remaining, err = asn1.Unmarshal(remaining, &elem)
		if err != nil {
			return &errs.Detail{Err: ErrExtensionParseFailed, Detail: fmt.Sprintf("%s authorization list element: %v", name, err)}
		}
		if elem.Class != asn1.ClassContextSpecific {
			continue
		}
		if elem.Tag == tagAuthTimeout {
			// A second authTimeout would leave the reported value to field
			// order, so it is ambiguous evidence.
			authTimeouts++
			if authTimeouts > 1 {
				return &errs.Detail{Err: ErrExtensionParseFailed, Detail: name + " authorization list: authTimeout repeated"}
			}
			// A present authTimeout that does not decode would otherwise
			// read as an attested zero-second timeout.
			if _, ok := decodeExplicitInt(elem); !ok {
				return &errs.Detail{Err: ErrExtensionParseFailed, Detail: name + " authorization list: authTimeout is not one [505] EXPLICIT INTEGER"}
			}
			continue
		}
		if elem.Tag == tagNoAuthRequired || elem.Tag == tagAllowWhileOnBody {
			// Both are EXPLICIT NULL; any other shape would otherwise read
			// as an affirmative claim, since presence alone sets the flag.
			if !isExplicitNull(elem) {
				return &errs.Detail{Err: ErrExtensionParseFailed, Detail: fmt.Sprintf("%s authorization list: tag %d is not one [%d] EXPLICIT NULL", name, elem.Tag, elem.Tag)}
			}
			continue
		}
		if elem.Tag != tagUserAuthType {
			continue
		}
		// userAuthType decides whether a key is biometric-only, so it is
		// read only in its exact form: once, [504] EXPLICIT INTEGER.
		userAuthTypes++
		if userAuthTypes > 1 {
			return &errs.Detail{Err: ErrExtensionParseFailed, Detail: name + " authorization list: userAuthType repeated"}
		}
		if _, ok := decodeExplicitInt(elem); !ok {
			return &errs.Detail{Err: ErrExtensionParseFailed, Detail: name + " authorization list: userAuthType is not one [504] EXPLICIT INTEGER"}
		}
	}
	return nil
}

// decodeExplicitInt reads a context-specific [tag] EXPLICIT INTEGER: a
// constructed wrapper holding exactly one INTEGER and nothing after it.
func decodeExplicitInt(elem asn1.RawValue) (value int, ok bool) {
	if !elem.IsCompound {
		return 0, false
	}
	rest, err := asn1.Unmarshal(elem.Bytes, &value)
	if err != nil || len(rest) > 0 {
		return 0, false
	}
	return value, true
}

// isExplicitNull reports whether a context-specific element is a
// constructed wrapper holding exactly one DER NULL and nothing else.
func isExplicitNull(elem asn1.RawValue) bool {
	if !elem.IsCompound {
		return false
	}
	var inner asn1.RawValue
	rest, err := asn1.Unmarshal(elem.Bytes, &inner)
	if err != nil || len(rest) > 0 {
		return false
	}
	return inner.Class == asn1.ClassUniversal && inner.Tag == asn1.TagNull &&
		!inner.IsCompound && len(inner.Bytes) == 0
}

func parseAuthorizationList(rawVal asn1.RawValue) AuthorizationList {
	authList := AuthorizationList{Origin: OriginUnknown}

	// The AuthorizationList is a SEQUENCE of IMPLICIT tagged values.
	// We do not attempt full parsing here since the tag assignments
	// vary across Keymaster/KeyMint versions. Instead each field this
	// package consumes is located by its own context-specific tag,
	// independent of the others' presence or absence.
	//
	// The zero value is not returned for Origin, deliberately: the caller
	// must be able to tell "the TEE never claimed an origin" apart from "the
	// TEE claimed origin 0 (GENERATED)" (go-xkms#132).

	if len(rawVal.FullBytes) == 0 {
		return authList
	}

	// Attempt to find and parse RootOfTrust (tag 704 / 0x02C0)
	// within the teeEnforced AuthorizationList.
	rot := findRootOfTrust(rawVal.FullBytes)
	if rot != nil {
		authList.RootOfTrust = rot
	}

	if appID := findAttestationApplicationID(rawVal.FullBytes); appID != nil {
		authList.AttestationApplicationID = appID
	}

	if origin, ok := findOrigin(rawVal.FullBytes); ok {
		authList.Origin = origin
	}

	authList.Purpose = findPurpose(rawVal.FullBytes)

	authList.NoAuthRequired = hasTag(rawVal.FullBytes, tagNoAuthRequired)
	authList.AllowWhileOnBody = hasTag(rawVal.FullBytes, tagAllowWhileOnBody)
	authList.UserAuthType, authList.HasUserAuthType = findInt(rawVal.FullBytes, tagUserAuthType)
	authList.AuthTimeout, _ = findInt(rawVal.FullBytes, tagAuthTimeout)
	authList.HasAuthTimeout = hasTag(rawVal.FullBytes, tagAuthTimeout)

	return authList
}

// findOrigin walks the AuthorizationList for tag 702 and decodes the
// EXPLICIT INTEGER inside it -- the enforcement domain's claim about how the
// key came to exist (go-xkms#132). ok is false when the tag is absent or
// does not decode; the caller must treat that as "no claim", never as
// OriginGenerated, because zero is also OriginGenerated's value.
func findOrigin(data []byte) (origin int, ok bool) {
	return findInt(data, tagOrigin)
}

// findTagged returns the element of the AuthorizationList SEQUENCE in data
// that carries the context-specific tag, and whether there is one. Each
// field is located by its own tag, independent of the others' presence,
// position or parseability.
func findTagged(data []byte, tag int) (asn1.RawValue, bool) {
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(data, &outer)
	if err != nil || len(rest) > 0 {
		return asn1.RawValue{}, false
	}

	remaining := outer.Bytes
	for len(remaining) > 0 {
		var elem asn1.RawValue
		remaining, err = asn1.Unmarshal(remaining, &elem)
		if err != nil {
			break
		}
		if elem.Class == asn1.ClassContextSpecific && elem.Tag == tag {
			return elem, true
		}
	}

	return asn1.RawValue{}, false
}

// findInt extracts an [tag] EXPLICIT INTEGER from an AuthorizationList. ok is
// false when the tag is absent or its content is not an INTEGER.
func findInt(data []byte, tag int) (value int, ok bool) {
	elem, found := findTagged(data, tag)
	if !found {
		return 0, false
	}
	return decodeExplicitInt(elem)
}

// hasTag reports whether an AuthorizationList carries the tag at all. It
// reads the [tag] EXPLICIT NULL flags (noAuthRequired, allowWhileOnBody),
// whose presence is the claim.
func hasTag(data []byte, tag int) bool {
	_, found := findTagged(data, tag)
	return found
}

// findPurpose walks the AuthorizationList for tag 1 and decodes the EXPLICIT
// SET OF INTEGER inside it -- the operations the enforcement domain will
// perform with the key (go-xkms#132). Returns nil if the tag is absent or
// does not decode.
func findPurpose(data []byte) []int {
	elem, found := findTagged(data, tagPurpose)
	if !found {
		return nil
	}

	var purposes []int
	if _, err := asn1.UnmarshalWithParams(elem.Bytes, &purposes, "set"); err != nil {
		return nil
	}
	return purposes
}

// findRootOfTrust attempts to locate and parse a RootOfTrust SEQUENCE
// within the raw bytes of an AuthorizationList. Returns nil if not found
// or not parseable.
func findRootOfTrust(data []byte) *RootOfTrust {
	// RootOfTrust is tagged with context-specific tag [704] EXPLICIT.
	// In practice, finding it requires walking the ASN.1 SEQUENCE elements.
	// For robustness, we attempt to find a SEQUENCE that can be parsed
	// as rootOfTrustASN1 within the data. This is a best-effort approach.

	// Walk through the outer SEQUENCE
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(data, &outer)
	if err != nil || len(rest) > 0 {
		return nil
	}

	// Iterate through elements in the SEQUENCE
	remaining := outer.Bytes
	for len(remaining) > 0 {
		var elem asn1.RawValue
		remaining, err = asn1.Unmarshal(remaining, &elem)
		if err != nil {
			break
		}

		// RootOfTrust is context-specific class, constructed, tag 704.
		// The tag is checked rather than trying every compound element in
		// turn: several other entries in this list are also context-specific
		// SEQUENCEs, and one of them parsing as a RootOfTrust by coincidence
		// would report a boot state that was never attested.
		if elem.Class == asn1.ClassContextSpecific && elem.IsCompound &&
			elem.Tag == tagRootOfTrust {
			// Try to parse as RootOfTrust
			var rot rootOfTrustASN1
			if _, parseErr := asn1.Unmarshal(elem.Bytes, &rot); parseErr == nil {
				return &RootOfTrust{
					VerifiedBootKey:   rot.VerifiedBootKey,
					DeviceLocked:      rot.DeviceLocked,
					VerifiedBootState: VerifiedBootState(rot.VerifiedBootState),
					VerifiedBootHash:  rot.VerifiedBootHash,
				}
			}
		}
	}

	return nil
}

// VerifyKeyAttestation verifies an Android Key Attestation certificate chain
// and validates the attestation extension claims.
//
// Verification steps:
//  1. Validates the certificate chain against trusted roots
//  2. Parses the attestation extension from the leaf certificate
//  3. Verifies the attestation challenge matches the expected nonce
//  4. Verifies the attestation and keymaster security levels meet the minimum requirement
//  5. Optionally verifies the device boot state
//
// Parameters:
//   - chain: The certificate chain with the leaf (attestation) cert at index 0
//   - opts: Verification options controlling what checks are performed
//
// Returns:
//   - The parsed KeyDescription if verification succeeds, or an error
func VerifyKeyAttestation(chain []*x509.Certificate, opts *VerifyOptions) (*KeyDescription, error) {
	if opts == nil {
		return nil, ErrNilVerifyOptions
	}

	if len(chain) < 1 {
		return nil, ErrChainTooShort
	}

	// Verify the certificate chain against trusted roots if provided
	var verified [][]*x509.Certificate
	if opts.TrustedRoots != nil {
		var err error
		verified, err = verifyCertificateChain(chain, opts.TrustedRoots, opts.CurrentTime)
		if err != nil {
			return nil, &errs.Detail{Err: ErrChainVerificationFailed, Detail: fmt.Sprintf("%v", err)}
		}
	}

	// Check each certificate's revocation status: the presented chain and
	// every chain it verified to, so the trust anchor is checked as well
	// (§Retrieve and verify a hardware-backed key pair, step 4).
	if opts.Revocation != nil {
		if err := CheckRevocation(opts.Revocation, append(verified, chain)...); err != nil {
			return nil, err
		}
	}

	// Parse the attestation extension from the leaf certificate
	leaf := chain[0]
	desc, err := ParseKeyAttestation(leaf)
	if err != nil {
		return nil, err
	}

	// Verify the attestation challenge (nonce) using constant-time comparison
	if opts.ExpectedNonce != nil {
		if len(desc.AttestationChallenge) != len(opts.ExpectedNonce) ||
			subtle.ConstantTimeCompare(desc.AttestationChallenge, opts.ExpectedNonce) != 1 {
			return nil, ErrNonceMismatch
		}
	}

	// Both security levels must be defined values before any comparison:
	// an unknown enumeration value must not pass as "above the minimum".
	if _, ok := securityLevelNames[desc.AttestationSecurityLevel]; !ok {
		return nil, &errs.Detail{Err: ErrInvalidSecurityLevel, Detail: fmt.Sprintf("attestation security level %d", int(desc.AttestationSecurityLevel))}
	}
	if _, ok := securityLevelNames[desc.KeymasterSecurityLevel]; !ok {
		return nil, &errs.Detail{Err: ErrInvalidSecurityLevel, Detail: fmt.Sprintf("keymaster security level %d", int(desc.KeymasterSecurityLevel))}
	}

	// Verify the security level meets the minimum requirement
	if desc.AttestationSecurityLevel < opts.MinSecurityLevel {
		return nil, &errs.Detail{Err: ErrInsufficientSecurityLevel, Detail: fmt.Sprintf("got %s, require %s", desc.AttestationSecurityLevel, opts.MinSecurityLevel)}
	}
	if desc.KeymasterSecurityLevel < opts.MinSecurityLevel {
		return nil, &errs.Detail{Err: ErrInsufficientSecurityLevel, Detail: fmt.Sprintf("keymaster got %s, require %s", desc.KeymasterSecurityLevel, opts.MinSecurityLevel)}
	}

	// Verify boot state if requested
	if opts.VerifyBootState {
		if desc.TeeEnforced.RootOfTrust != nil {
			if desc.TeeEnforced.RootOfTrust.VerifiedBootState != VerifiedBootVerified {
				return nil, ErrUnverifiedBoot
			}
		}
	}

	return desc, nil
}

// verifyCertificateChain verifies the certificate chain against the provided
// trusted root certificate pool, as of now. A zero now is passed through to
// crypto/x509, which substitutes the current time.
func verifyCertificateChain(chain []*x509.Certificate, roots *x509.CertPool, now time.Time) ([][]*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, ErrChainTooShort
	}

	leaf := chain[0]

	// Build intermediate pool from the chain (excluding leaf and root)
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}

	verifyOpts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime:   now,
	}

	return leaf.Verify(verifyOpts)
}

// AttestationExtensionOptions carries the teeEnforced AuthorizationList
// claims a fixture can assert beyond RootOfTrust: Origin and Purpose
// (go-xkms#132).
//
// It exists as a sibling to BuildAttestationExtension's rot parameter rather
// than a further positional argument, per the doc comment BuildAttestation
// Extension already carried: that function cannot grow again without
// breaking its callers a second time.
//
// HasOrigin distinguishes an explicit teeEnforced claim of Origin=GENERATED
// (0) from no origin claim at all -- the same distinction findOrigin makes
// when parsing one back.
type AttestationExtensionOptions struct {
	// RootOfTrust is teeEnforced's boot-state claim. Nil omits tag 704.
	RootOfTrust *RootOfTrust

	// Origin is teeEnforced's key-origin claim, encoded as tag 702 only
	// when HasOrigin is true.
	Origin    int
	HasOrigin bool

	// Purpose is teeEnforced's key-purpose claim, encoded as tag 1 when
	// non-empty. A nil or empty slice omits the tag.
	Purpose []int

	// NoAuthRequired encodes teeEnforced's noAuthRequired (tag 503) when
	// true; SoftwareNoAuthRequired encodes it in softwareEnforced.
	NoAuthRequired         bool
	SoftwareNoAuthRequired bool

	// UserAuthType is teeEnforced's userAuthType (tag 504), encoded when
	// non-zero.
	UserAuthType int

	// AuthTimeout is teeEnforced's authTimeout (tag 505) in seconds, encoded
	// only when HasAuthTimeout is true.
	AuthTimeout    int
	HasAuthTimeout bool

	// AllowWhileOnBody encodes teeEnforced's allowWhileOnBody (tag 506) when
	// true.
	//
	// These user-authentication claims are exported because the
	// user-verification fixtures outside this package (pkg/attestation/
	// userverify, xkey attesttest; ruling 180) build their evidence through
	// them; userAuthOptions carries the same tags for the package's own tests.
	AllowWhileOnBody bool

	// ApplicationID is the attestationApplicationId, encoded as tag 709 in
	// softwareEnforced -- where the Keystore daemon writes it -- when
	// non-nil. Nil omits the tag, which is how a fixture presents evidence
	// naming no application (go-xkms#1305).
	ApplicationID *AttestationApplicationID
}

// marshalApplicationID DER-encodes an attestationApplicationId as tag 709
// EXPLICIT around an OCTET STRING wrapping the AttestationApplicationId
// SEQUENCE, matching how findAttestationApplicationID reads it back.
func marshalApplicationID(appID *AttestationApplicationID) ([]byte, error) {
	parsed := attestationApplicationIDASN1{
		PackageInfos:     make([]attestationPackageInfoASN1, 0, len(appID.Packages)),
		SignatureDigests: appID.SignatureDigests,
	}
	for _, pkg := range appID.Packages {
		parsed.PackageInfos = append(parsed.PackageInfos, attestationPackageInfoASN1{
			PackageName: []byte(pkg.Name),
			Version:     pkg.Version,
		})
	}
	if parsed.SignatureDigests == nil {
		parsed.SignatureDigests = [][]byte{}
	}

	inner, err := asn1.Marshal(parsed)
	if err != nil {
		return nil, err
	}
	wrapped, err := asn1.Marshal(inner)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tagAttestationApplicationID,
		IsCompound: true,
		Bytes:      wrapped,
	})
}

// marshalExplicitInt DER-encodes an EXPLICIT context-specific INTEGER tag,
// matching how findOrigin reads it back: the tag's content is the DER of a
// plain INTEGER.
func marshalExplicitInt(tag, value int) ([]byte, error) {
	body, err := asn1.Marshal(value)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tag,
		IsCompound: true,
		Bytes:      body,
	})
}

// marshalExplicitNull encodes a [tag] EXPLICIT NULL, the form of the
// AuthorizationList's flag fields (noAuthRequired, allowWhileOnBody).
func marshalExplicitNull(tag int) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tag,
		IsCompound: true,
		Bytes:      asn1.NullBytes,
	})
}

// marshalExplicitIntSet DER-encodes an EXPLICIT context-specific SET OF
// INTEGER tag, matching how findPurpose reads it back.
func marshalExplicitIntSet(tag int, values []int) ([]byte, error) {
	body, err := asn1.MarshalWithParams(values, "set")
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tag,
		IsCompound: true,
		Bytes:      body,
	})
}

// BuildAttestationExtension builds a KeyDescription extension whose
// teeEnforced AuthorizationList carries a RootOfTrust.
//
// rot may be nil, which reproduces the minimal builder's shape: a verified,
// nonce-matching chain that says nothing at all about boot state. That case
// exists to be REFUSED by a caller that requires the claim, so it needs to be
// constructible on purpose.
//
// This is BuildAttestationExtensionWithOptions with only RootOfTrust set; a
// fixture that also needs Origin or Purpose claims calls that instead.
func BuildAttestationExtension(
	version int,
	attestSecLevel SecurityLevel,
	kmVersion int,
	kmSecLevel SecurityLevel,
	challenge []byte,
	uniqueID []byte,
	rot *RootOfTrust,
) ([]byte, error) {
	return BuildAttestationExtensionWithOptions(version, attestSecLevel, kmVersion, kmSecLevel,
		challenge, uniqueID, &AttestationExtensionOptions{RootOfTrust: rot})
}

// BuildAttestationExtensionWithOptions builds a KeyDescription extension
// whose teeEnforced AuthorizationList carries the claims in opts:
// RootOfTrust, Origin, and Purpose (go-xkms#132).
//
// A nil opts reproduces BuildMinimalAttestationExtension's shape: neither
// authorization list makes any claim.
func BuildAttestationExtensionWithOptions(
	version int,
	attestSecLevel SecurityLevel,
	kmVersion int,
	kmSecLevel SecurityLevel,
	challenge []byte,
	uniqueID []byte,
	opts *AttestationExtensionOptions,
) ([]byte, error) {
	return buildAttestationExtensionWithUserAuth(version, attestSecLevel, kmVersion, kmSecLevel,
		challenge, uniqueID, opts, userAuthOptions{})
}

// userAuthOptions are the user-authentication tags (503 to 506) a fixture
// encodes. They are kept out of AttestationExtensionOptions so the
// package's exported surface carries only the parsed tags; the package's
// own tests build user-auth evidence through
// buildAttestationExtensionWithUserAuth.
type userAuthOptions struct {
	// noAuthRequired encodes teeEnforced's noAuthRequired (tag 503) when
	// true; softwareNoAuthRequired encodes it in softwareEnforced.
	noAuthRequired         bool
	softwareNoAuthRequired bool

	// userAuthType is teeEnforced's userAuthType (tag 504), encoded when
	// non-zero.
	userAuthType int

	// authTimeout is teeEnforced's authTimeout (tag 505) in seconds,
	// encoded only when hasAuthTimeout is true.
	authTimeout    int
	hasAuthTimeout bool

	// allowWhileOnBody encodes teeEnforced's allowWhileOnBody (tag 506)
	// when true.
	allowWhileOnBody bool
}

// buildAttestationExtensionWithUserAuth is BuildAttestationExtensionWithOptions
// with the user-authentication tags of ua encoded as well.
func buildAttestationExtensionWithUserAuth(
	version int,
	attestSecLevel SecurityLevel,
	kmVersion int,
	kmSecLevel SecurityLevel,
	challenge []byte,
	uniqueID []byte,
	opts *AttestationExtensionOptions,
	ua userAuthOptions,
) ([]byte, error) {
	if opts == nil {
		opts = &AttestationExtensionOptions{}
	}
	ua.noAuthRequired = ua.noAuthRequired || opts.NoAuthRequired
	ua.softwareNoAuthRequired = ua.softwareNoAuthRequired || opts.SoftwareNoAuthRequired
	if ua.userAuthType == userAuthTypeNone {
		ua.userAuthType = opts.UserAuthType
	}
	if !ua.hasAuthTimeout && opts.HasAuthTimeout {
		ua.authTimeout, ua.hasAuthTimeout = opts.AuthTimeout, true
	}
	ua.allowWhileOnBody = ua.allowWhileOnBody || opts.AllowWhileOnBody

	var teeEnforced bytes.Buffer

	// Ordered to match the schema's own field order (tags 1, 503-506, 702,
	// 704), not that the parser cares: each field is looked up by its own
	// tag independent of position.
	if len(opts.Purpose) > 0 {
		tagged, err := marshalExplicitIntSet(tagPurpose, opts.Purpose)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "android: failed to marshal purpose", Err: err}
		}
		teeEnforced.Write(tagged)
	}

	if ua.noAuthRequired {
		tagged, err := marshalExplicitNull(tagNoAuthRequired)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "android: failed to marshal noAuthRequired", Err: err}
		}
		teeEnforced.Write(tagged)
	}

	if ua.userAuthType != userAuthTypeNone {
		tagged, err := marshalExplicitInt(tagUserAuthType, ua.userAuthType)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "android: failed to marshal userAuthType", Err: err}
		}
		teeEnforced.Write(tagged)
	}

	if ua.hasAuthTimeout {
		tagged, err := marshalExplicitInt(tagAuthTimeout, ua.authTimeout)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "android: failed to marshal authTimeout", Err: err}
		}
		teeEnforced.Write(tagged)
	}

	if ua.allowWhileOnBody {
		tagged, err := marshalExplicitNull(tagAllowWhileOnBody)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "android: failed to marshal allowWhileOnBody", Err: err}
		}
		teeEnforced.Write(tagged)
	}

	if opts.HasOrigin {
		tagged, err := marshalExplicitInt(tagOrigin, opts.Origin)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "android: failed to marshal origin", Err: err}
		}
		teeEnforced.Write(tagged)
	}

	if opts.RootOfTrust != nil {
		body, err := asn1.Marshal(rootOfTrustASN1{
			VerifiedBootKey:   opts.RootOfTrust.VerifiedBootKey,
			DeviceLocked:      opts.RootOfTrust.DeviceLocked,
			VerifiedBootState: asn1.Enumerated(opts.RootOfTrust.VerifiedBootState),
			VerifiedBootHash:  opts.RootOfTrust.VerifiedBootHash,
		})
		if err != nil {
			return nil, &errs.Wrapped{Msg: "android: failed to marshal root of trust", Err: err}
		}

		// [704] EXPLICIT, matching findRootOfTrust: it takes the element's
		// CONTENT and unmarshals that as the RootOfTrust SEQUENCE.
		tagged, err := asn1.Marshal(asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        tagRootOfTrust,
			IsCompound: true,
			Bytes:      body,
		})
		if err != nil {
			return nil, &errs.Wrapped{Msg: "android: failed to marshal tagged root of trust", Err: err}
		}
		teeEnforced.Write(tagged)
	}

	var softwareEnforced bytes.Buffer
	if ua.softwareNoAuthRequired {
		tagged, err := marshalExplicitNull(tagNoAuthRequired)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "android: failed to marshal software noAuthRequired", Err: err}
		}
		softwareEnforced.Write(tagged)
	}
	if opts.ApplicationID != nil {
		tagged, err := marshalApplicationID(opts.ApplicationID)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "android: failed to marshal attestation application id", Err: err}
		}
		softwareEnforced.Write(tagged)
	}

	return buildAttestationExtension(version, attestSecLevel, kmVersion, kmSecLevel,
		challenge, uniqueID, softwareEnforced.Bytes(), teeEnforced.Bytes())
}

// BuildMinimalAttestationExtension builds a KeyDescription extension whose
// authorization lists are both empty SEQUENCEs, so nothing it produces can
// exercise any TeeEnforced check -- RootOfTrust, Origin, or Purpose. A
// fixture that needs to make one of those claims calls
// BuildAttestationExtension or BuildAttestationExtensionWithOptions instead.
func BuildMinimalAttestationExtension(
	version int,
	attestSecLevel SecurityLevel,
	kmVersion int,
	kmSecLevel SecurityLevel,
	challenge []byte,
	uniqueID []byte,
) ([]byte, error) {
	return buildAttestationExtension(version, attestSecLevel, kmVersion, kmSecLevel,
		challenge, uniqueID, nil, nil)
}

// buildAttestationExtension is the shared encoder. softwareEnforcedContent and
// teeEnforcedContent are the DER of each AuthorizationList's ELEMENTS (nil for
// an empty list).
func buildAttestationExtension(
	version int,
	attestSecLevel SecurityLevel,
	kmVersion int,
	kmSecLevel SecurityLevel,
	challenge []byte,
	uniqueID []byte,
	softwareEnforcedContent []byte,
	teeEnforcedContent []byte,
) ([]byte, error) {
	softwareSeq, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      softwareEnforcedContent,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "android: failed to marshal software authorization list", Err: err}
	}

	teeSeq, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      teeEnforcedContent,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "android: failed to marshal tee authorization list", Err: err}
	}

	// Workaround: build the KeyDescription manually since the encoding
	// of the AuthorizationList requires passing through RawValue.
	// We marshal each field individually and concatenate.
	versionBytes, err := asn1.Marshal(version)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "android: failed to marshal version", Err: err}
	}

	attestSecBytes, err := asn1.Marshal(asn1.Enumerated(attestSecLevel))
	if err != nil {
		return nil, &errs.Wrapped{Msg: "android: failed to marshal attestation security level", Err: err}
	}

	kmVersionBytes, err := asn1.Marshal(kmVersion)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "android: failed to marshal keymaster version", Err: err}
	}

	kmSecBytes, err := asn1.Marshal(asn1.Enumerated(kmSecLevel))
	if err != nil {
		return nil, &errs.Wrapped{Msg: "android: failed to marshal keymaster security level", Err: err}
	}

	challengeBytes, err := asn1.Marshal(challenge)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "android: failed to marshal challenge", Err: err}
	}

	uniqueIDBytes, err := asn1.Marshal(uniqueID)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "android: failed to marshal unique ID", Err: err}
	}

	// Concatenate all fields into the SEQUENCE content
	var seqContent bytes.Buffer
	seqContent.Write(versionBytes)
	seqContent.Write(attestSecBytes)
	seqContent.Write(kmVersionBytes)
	seqContent.Write(kmSecBytes)
	seqContent.Write(challengeBytes)
	seqContent.Write(uniqueIDBytes)
	seqContent.Write(softwareSeq) // softwareEnforced
	seqContent.Write(teeSeq)      // teeEnforced

	// Wrap in SEQUENCE
	result, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      seqContent.Bytes(),
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "android: failed to marshal KeyDescription sequence", Err: err}
	}

	return result, nil
}
