// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package deviceattest01

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// The registry-anchored DICE verifier (go-xkms#1441)
//
// A DICE alias certificate is signed by the device's DeviceID key, so on its own it
// vouches only for itself: a host can mint one for a key it generated and name
// any device's UEID in it. What says which key is a device's DeviceID key is
// the device's provisioning record, written at provisioning outside any field
// host and returned by the injected DeviceResolver. Every "dice" attestation is
// anchored there before any claim of its leaf is believed, along one of two
// paths:
//
//   - raw key: the record holds the DeviceID public key, and the leaf's
//     signature over its TBSCertificate must verify under it. The leaf
//     carries either that key (a self-signed alias) or an ECDSA P-256 alias
//     key of its own that the DeviceID key certified (the two-tier chain,
//     issue #2673). Carrying the registered key is never enough: a leaf can
//     copy it and forge its measurements, and dice.Verify does not check a
//     leaf's signature when no roots are given.
//   - endorsement: the record holds a DeviceID certificate. It must name the
//     same UEID, and [alias, DeviceID certificate] must anchor in
//     TrustAnchors.DICERoots. With no DICE root configured the device is
//     refused; it never falls back to the raw-key path or to no anchor.
//
// Only then does dice.Verify check the claims: the eat_nonce that makes the
// answer this challenge's, the UEID, and the configured DICE policy. The key
// the record vouches for is returned as the attested SPKI: the alias leaf's
// own key on every path, which the possession request at finalize must
// carry. Finalize re-confirms it against the registry
// (ConfirmRegisteredDevice) so a device decommissioned in between is refused,
// and selects the registered application reference the request must carry
// (RegisteredApplicationReference); a record without one passes the
// challenge but is refused there.

var (
	// ErrDeviceNotAuthorized leads every refusal the device registry makes:
	// no registry, no record, a lookup failure, a record that does not vouch
	// for the evidence's key. The ACME server reports it as unauthorized. The
	// specific reason is joined to it.
	ErrDeviceNotAuthorized = errors.New("device-attest-01: the device's provisioning record does not authorize this attestation")

	// ErrDeviceNotProvisioned is what a DeviceResolver wraps when it holds no
	// record for a UEID. It is distinct from a lookup that failed, so a caller
	// can tell a device nobody provisioned from a registry that is down; both
	// refuse the device.
	ErrDeviceNotProvisioned = errors.New("device-attest-01: no provisioning record for the device")

	// ErrNoDeviceResolver is returned when a "dice" attestation reaches a
	// verifier with no device registry. There is no default registry, so the
	// absence is a refusal.
	ErrNoDeviceResolver = errors.New("device-attest-01: no device registry configured")

	// ErrProvisioningRecordInvalid is returned when a registry returns a record
	// that cannot vouch for anything: neither or both of a key and a
	// certificate, a key that is not an ECDSA P-256 SubjectPublicKeyInfo, or a
	// certificate that does not parse.
	ErrProvisioningRecordInvalid = errors.New("device-attest-01: the provisioning record is invalid")

	// ErrAttestedKeyMismatch is returned when the alias certificate's key is
	// neither the provisioned DeviceID key nor a key that DeviceID key
	// signed the alias for, or when the provisioned key changed between the
	// challenge and finalization.
	ErrAttestedKeyMismatch = errors.New("device-attest-01: the attested key is not the provisioned DeviceID key")

	// ErrAliasSignatureInvalid is returned when the alias certificate's
	// signature does not verify under the provisioned DeviceID key.
	ErrAliasSignatureInvalid = errors.New("device-attest-01: the alias certificate's signature does not verify under the provisioned DeviceID key")

	// ErrDeviceEndorsementInvalid is returned when a provisioned DeviceID
	// certificate does not endorse the alias certificate: it names another
	// UEID, or [alias, DeviceID certificate] does not anchor in the DICE roots.
	ErrDeviceEndorsementInvalid = errors.New("device-attest-01: the DeviceID certificate does not endorse the alias certificate")

	// ErrEATProfileNotAccepted is returned when the alias certificate's claims
	// set names the trusted-firmware EAT profile
	// (docs/dice-device-identity/eat-profile.md). device-attest-01 has no
	// possession template and no finalize-time reference recheck for that
	// claims set yet, so the profile is outside ACME: the challenge refuses
	// it rather than reading it as version 1.
	ErrEATProfileNotAccepted = errors.New("device-attest-01: the alias claims set names the trusted-firmware EAT profile, which device-attest-01 does not accept")
)

// RegisteredDeviceVerifier is the half of an AttestationVerifier that anchors
// "dice" evidence in the device registry. An AttestationVerifier that does not
// implement it refuses every "dice" attestation with ErrNoDeviceResolver.
type RegisteredDeviceVerifier interface {
	// VerifyRegisteredDevice anchors the alias leaf in its device's
	// provisioning record and then checks its claims against
	// keyAuthorization. It returns the verified attestation's Leaf,
	// AttestedSPKI -- the DER SubjectPublicKeyInfo of the key the
	// provisioning record vouches for -- and RootType, the root of trust the
	// verified chain's DiceTcbInfo declares.
	VerifyRegisteredDevice(ctx context.Context, leaf *x509.Certificate, keyAuthorization string) (*VerifiedAttestation, error)

	// ConfirmRegisteredDevice authorizes the device at finalization against
	// record, the provisioning record the finalization read once
	// (VerifiedAttestation.RegistrySnapshot), and refuses, under
	// ErrDeviceNotAuthorized, a device whose record no longer vouches for
	// attestedSPKI -- on the DeviceID certificate path, whose registered
	// DeviceID certificate did not issue leaf -- or whose registered
	// application reference the leaf's application evidence
	// no longer matches. A nil record re-queries the registry for ueid.
	ConfirmRegisteredDevice(ctx context.Context, record *ProvisionedDevice, ueid string, attestedSPKI []byte, leaf *x509.Certificate) error

	// RegisteredApplicationReference selects, at finalization, the device's
	// registered application reference from record, the provisioning record
	// the finalization read once (VerifiedAttestation.RegistrySnapshot), or
	// refuses the device. A nil record re-queries the registry for ueid.
	RegisteredApplicationReference(ctx context.Context, record *ProvisionedDevice, ueid string) ([]byte, error)

	// RegisteredDevice reads the device's provisioning record once, for a
	// finalization to check the possession request and the leaf against the
	// same record (VerifiedAttestation.RegistrySnapshot).
	RegisteredDevice(ctx context.Context, ueid string) (*ProvisionedDevice, error)
}

var _ RegisteredDeviceVerifier = (*TrustAnchorVerifier)(nil)

// VerifyRegisteredDevice implements RegisteredDeviceVerifier. Every refusal of
// the device by its record is reported under ErrDeviceNotAuthorized; evidence
// the record vouches for but whose claims fail (a nonce from another
// challenge, a refused operational state) is ErrCertificateChainInvalid.
func (v *TrustAnchorVerifier) VerifyRegisteredDevice(ctx context.Context, leaf *x509.Certificate, keyAuthorization string) (*VerifiedAttestation, error) {
	if leaf == nil {
		return nil, &errs.Detail{Err: ErrInvalidAttestationObject, Detail: "no dice leaf certificate"}
	}
	if keyAuthorization == "" {
		return nil, &errs.Detail{Err: ErrInvalidAttestationObject, Detail: "no key authorization to bind the dice attestation to"}
	}

	// The UEID is only the lookup key here. Nothing the leaf says is believed
	// until the record has vouched for the key that signed it.
	ueid, err := diceDeviceIdentity(leaf)
	if err != nil {
		return nil, notAuthorized(err)
	}
	record, err := v.resolve(ctx, ueid)
	if err != nil {
		return nil, err
	}
	if len(record.DeviceIDCertificate) > 0 {
		return v.verifyEndorsedDevice(leaf, record, ueid, keyAuthorization)
	}
	return v.verifyRawKeyDevice(leaf, record, keyAuthorization)
}

// ConfirmRegisteredDevice implements RegisteredDeviceVerifier.
func (v *TrustAnchorVerifier) ConfirmRegisteredDevice(ctx context.Context, record *ProvisionedDevice, ueid string, attestedSPKI []byte, leaf *x509.Certificate) error {
	if record == nil {
		resolved, err := v.resolve(ctx, ueid)
		if err != nil {
			return err
		}
		record = resolved
	}
	return v.confirmRecord(record, ueid, attestedSPKI, leaf)
}

// RegisteredDevice implements RegisteredDeviceVerifier: one read of the
// registry, copied so a later change to the registry's record cannot reach it.
func (v *TrustAnchorVerifier) RegisteredDevice(ctx context.Context, ueid string) (*ProvisionedDevice, error) {
	record, err := v.resolve(ctx, ueid)
	if err != nil {
		return nil, err
	}
	return &ProvisionedDevice{
		DeviceIDKey:          bytes.Clone(record.DeviceIDKey),
		DeviceIDCertificate:  bytes.Clone(record.DeviceIDCertificate),
		ApplicationReference: bytes.Clone(record.ApplicationReference),
	}, nil
}

// confirmRecord refuses a record that no longer vouches for attestedSPKI, or
// whose registered application reference leaf's application evidence does
// not match. The record is held to the checks of its own path at the
// challenge: a DeviceID certificate to the endorsement checks, a raw key to
// the alias signature under it, whichever path validated the challenge.
func (v *TrustAnchorVerifier) confirmRecord(record *ProvisionedDevice, ueid string, attestedSPKI []byte, leaf *x509.Certificate) error {
	current, err := v.vouchedSPKI(record, ueid, leaf)
	if err != nil {
		return notAuthorized(err)
	}
	if !bytes.Equal(current, attestedSPKI) {
		return notAuthorized(&errs.Detail{Err: ErrAttestedKeyMismatch, Detail: "the provisioned DeviceID key changed after the challenge was validated"})
	}
	if record.ApplicationReference == nil {
		return nil
	}
	// The registered application may have changed since the challenge; the
	// leaf it validated is held to the reference the record holds now.
	if leaf == nil {
		return notAuthorized(&errs.Detail{Err: dice.ErrApplicationEvidenceMismatch, Detail: "no leaf to read the application evidence from"})
	}
	claims, err := dice.UccsFromCertificate(leaf)
	if err != nil {
		return notAuthorized(&errs.Joined{Lead: dice.ErrApplicationEvidenceMismatch, Cause: err})
	}
	if err := dice.VerifyApplicationReference(claims, record.ApplicationReference); err != nil {
		return notAuthorized(err)
	}
	return nil
}

// resolve looks ueid up in the registry and refuses a record that does not
// carry exactly one of a key and a certificate.
func (v *TrustAnchorVerifier) resolve(ctx context.Context, ueid string) (*ProvisionedDevice, error) {
	if v.devices == nil {
		return nil, notAuthorized(ErrNoDeviceResolver)
	}
	record, err := v.devices.ResolveDevice(ctx, ueid)
	if err != nil {
		return nil, notAuthorized(err)
	}
	if record == nil {
		return nil, notAuthorized(&errs.Detail{Err: ErrProvisioningRecordInvalid, Detail: "the registry returned neither a record nor an error"})
	}
	if (len(record.DeviceIDKey) > 0) == (len(record.DeviceIDCertificate) > 0) {
		return nil, notAuthorized(&errs.Detail{Err: ErrProvisioningRecordInvalid, Detail: "a record carries exactly one of a DeviceID key and a DeviceID certificate"})
	}
	if record.ApplicationReference != nil && len(record.ApplicationReference) != ApplicationReferenceSize {
		return nil, notAuthorized(&errs.Joined{Lead: ErrProvisioningRecordInvalid, Cause: dice.ErrInvalidApplicationReference})
	}
	return record, nil
}

// RegisteredApplicationReference selects, at finalization, the application
// reference the device's possession request must carry from record, the
// finalization's one RegistrySnapshot, re-querying the registry for ueid
// when record is nil. A device registered without one is refused:
// docs/SPEC.md matches the evidence against the registered reference,
// always.
func (v *TrustAnchorVerifier) RegisteredApplicationReference(ctx context.Context, record *ProvisionedDevice, ueid string) ([]byte, error) {
	if record == nil {
		var err error
		if record, err = v.resolve(ctx, ueid); err != nil {
			return nil, err
		}
	}
	return recordApplicationReference(record)
}

// recordApplicationReference is the application reference record registers;
// a record without one is refused.
func recordApplicationReference(record *ProvisionedDevice) ([]byte, error) {
	if len(record.ApplicationReference) == 0 {
		return nil, &errs.Detail{Err: ErrPossessionApplicationEvidenceMismatch, Detail: "no application reference is registered for the device"}
	}
	return bytes.Clone(record.ApplicationReference), nil
}

// verifyRawKeyDevice is the raw-key path: the provisioned DeviceID key must
// have signed the leaf (rawKeyAnchor) before its claims are checked. The leaf
// carries that key or an alias key it certified; the attested SPKI is the
// leaf's key, the one the possession CSR must carry.
func (v *TrustAnchorVerifier) verifyRawKeyDevice(leaf *x509.Certificate, record *ProvisionedDevice, keyAuthorization string) (*VerifiedAttestation, error) {
	attested, key, err := rawKeyAnchor(leaf, record.DeviceIDKey)
	if err != nil {
		return nil, notAuthorized(err)
	}
	// No roots: rawKeyAnchor's signature check is the anchor. dice.Verify runs
	// the same check (LeafSignerKey) so that it reads a version-2 claims
	// set here; rawKeyAnchor runs first so that a foreign signer is
	// refused as ErrAliasSignatureInvalid or ErrAttestedKeyMismatch, not as
	// a DICE policy failure. It is not a trusted root, so the root type
	// reads unreported (CA m452); only the endorsed DeviceID path below
	// reports one.
	rootType, claimsV2, err := v.verifyDICEClaims([]*x509.Certificate{leaf}, nil, key, keyAuthorization, record.ApplicationReference)
	if err != nil {
		return nil, err
	}
	return &VerifiedAttestation{Leaf: leaf, AttestedSPKI: attested, RootType: rootType, ClaimsV2: claimsV2}, nil
}

// verifyEndorsedDevice is the endorsement path: the provisioned DeviceID
// certificate must name the leaf's UEID and be the leaf's issuer, and the two
// must anchor in the DICE roots together.
func (v *TrustAnchorVerifier) verifyEndorsedDevice(leaf *x509.Certificate, record *ProvisionedDevice, ueid, keyAuthorization string) (*VerifiedAttestation, error) {
	deviceID, _, err := v.endorsingDeviceID(record.DeviceIDCertificate, ueid, leaf)
	if err != nil {
		if errors.Is(err, ErrCertificateChainInvalid) {
			return nil, err
		}
		return nil, notAuthorized(err)
	}
	rootType, claimsV2, err := v.verifyDICEClaims([]*x509.Certificate{leaf, deviceID}, v.dicePool, nil, keyAuthorization, record.ApplicationReference)
	if err != nil {
		if errors.Is(err, dice.ErrChainVerificationFailed) {
			return nil, notAuthorized(&errs.Joined{Lead: ErrDeviceEndorsementInvalid, Cause: err})
		}
		return nil, err
	}
	// The DeviceID key vouches for the alias key by signing the alias, and
	// the alias key is the one the CSR carries (eat-profile.md §6.3.9).
	return &VerifiedAttestation{Leaf: leaf, AttestedSPKI: bytes.Clone(leaf.RawSubjectPublicKeyInfo), RootType: rootType, ClaimsV2: claimsV2}, nil
}

// verifyDICEClaims runs dice.Verify over chain with the configured DICE policy
// and the nonce derived from keyAuthorization, and returns the root type the
// chain's DiceTcbInfo declares. signer is the raw-key path's provisioned
// DeviceID key, the leaf's anchor when roots is nil; the endorsed path passes
// nil.
//
// The device echoes SHA-256 of the key authorization, not the string (see
// DICENonce). EAT bounds eat_nonce at 8-64 bytes, and a key authorization is
// "<token>.<RFC 7638 thumbprint>" -- 87 bytes, since the thumbprint alone is 43
// base64url characters -- so the raw form cannot be carried by a conforming
// UCCS claims set at all. Hashing is what Apple's device-attest-01 profile
// does, for the same reason.
// pathsCarryDeviceID anchors [leaf, deviceID] in roots, returns the verified
// paths, and refuses, under
// ErrDeviceEndorsementInvalid, a verified path on which deviceID is not the
// alias's issuer. A configured certificate with the DeviceID certificate's
// subject and key anchors the alias on its own; the registered certificate,
// which names the device's UEID, would then be read without being anchored.
func pathsCarryDeviceID(leaf, deviceID *x509.Certificate, roots *x509.CertPool) ([][]*x509.Certificate, error) {
	paths, err := dice.VerifyChain([]*x509.Certificate{leaf, deviceID}, roots, time.Time{})
	if err != nil {
		// The alias's own critical DICE evidence that does not decode is a
		// malformed attestation, not a fault in the registration. VerifyChain
		// decodes the leaf first, so a leaf read alone tells the two apart.
		if errors.Is(err, dice.ErrCriticalEvidenceUnreadable) {
			if _, leafErr := dice.VerifyChain([]*x509.Certificate{leaf}, x509.NewCertPool(), time.Time{}); errors.Is(leafErr, dice.ErrCriticalEvidenceUnreadable) {
				return nil, &errs.Joined{Lead: ErrCertificateChainInvalid, Detail: "the alias certificate's critical DICE evidence does not decode", Cause: leafErr}
			}
		}
		return nil, &errs.Joined{Lead: ErrDeviceEndorsementInvalid, Cause: err}
	}
	for _, path := range paths {
		if len(path) < 2 || !bytes.Equal(path[1].Raw, deviceID.Raw) {
			return nil, &errs.Detail{Err: ErrDeviceEndorsementInvalid, Detail: "a path from the alias certificate to a configured DICE root leaves out the registered DeviceID certificate"}
		}
	}
	return paths, nil
}

func (v *TrustAnchorVerifier) verifyDICEClaims(chain []*x509.Certificate, roots *x509.CertPool, signer *ecdsa.PublicKey, keyAuthorization string, applicationReference []byte) (dice.RootType, *dice.ClaimsSetV2, error) {
	// The profile is refused before dice.Verify appraises the record's
	// application reference, so a trusted-firmware alias is reported as an
	// unaccepted profile on every path, never as a firmware mismatch.
	// Claims that do not decode fall through to dice.Verify, whose reason
	// names the defect.
	if len(chain) > 0 && chain[0] != nil {
		if claims, err := dice.UccsFromCertificate(chain[0]); err == nil {
			if version, err := dice.ClaimsSetProfile(claims); err == nil && (version == dice.ProfileTrustedFirmware || version == dice.ProfileTrustedFirmware2) {
				return dice.RootTypeUnreported, nil, &errs.Joined{Lead: ErrCertificateChainInvalid, Detail: "the eat_profile is outside ACME", Cause: ErrEATProfileNotAccepted}
			}
		}
	}
	evidence, err := dice.Verify(chain, &dice.VerifyOptions{
		// The registered application, when the record holds one.
		ApplicationReference: applicationReference,
		TrustedRoots:         roots,
		// The raw-key path's anchor, the provisioned DeviceID key.
		LeafSignerKey: signer,
		// The identity is read from the Ueid, so it is not optional.
		RequireUeid:             true,
		ExpectedNonce:           DICENonce(keyAuthorization),
		RequireDeviceSignedLeaf: v.dice.RequireDeviceSignedLeaf,
		RequireMeasurement:      v.dice.RequireMeasurement,
		RequireTcbInfo:          v.dice.RequireTcbInfo,
		PermittedFlags:          v.dice.PermittedFlags,
	})
	if err != nil {
		return dice.RootTypeUnreported, nil, &errs.Joined{Lead: ErrCertificateChainInvalid, Detail: "the dice evidence does not satisfy the configured DICE policy", Cause: err}
	}
	if evidence.ClaimsTrustedFirmware != nil {
		return dice.RootTypeUnreported, nil, &errs.Joined{Lead: ErrCertificateChainInvalid, Detail: "the eat_profile is outside ACME", Cause: ErrEATProfileNotAccepted}
	}
	return evidence.RootType, evidence.ClaimsV2, nil
}

// vouchedSPKI is the DER SubjectPublicKeyInfo record vouches for: on the
// raw-key path the alias leaf's key once the provisioned key verifies the
// leaf's signature (rawKeyAnchor: the provisioned key itself, or the alias
// key it certified); or, on the DeviceID certificate path, the key of the
// alias leaf the registered DeviceID certificate endorses under
// endorsingDeviceID. Either way the possession CSR's key must match it. A
// leaf of nil leaves a provisioned key's signature unchecked and returns the
// provisioned key, so it confirms only a self-signed alias; a DeviceID
// certificate has nothing to endorse without one.
func (v *TrustAnchorVerifier) vouchedSPKI(record *ProvisionedDevice, ueid string, leaf *x509.Certificate) ([]byte, error) {
	if len(record.DeviceIDKey) > 0 {
		if leaf == nil {
			return record.DeviceIDKey, nil
		}
		attested, _, err := rawKeyAnchor(leaf, record.DeviceIDKey)
		if err != nil {
			return nil, err
		}
		return attested, nil
	}
	_, paths, err := v.endorsingDeviceID(record.DeviceIDCertificate, ueid, leaf)
	if err != nil {
		return nil, err
	}
	// The record may hold another DeviceID certificate than the one the
	// challenge validated: its paths are held to the challenge's root-type
	// policy, as dice.Verify held the challenge's.
	rootType, err := dice.RootTypeFromPaths(paths)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrDeviceEndorsementInvalid, Cause: err}
	}
	if rootType == dice.RootTypeSoftware && !v.dice.PermittedFlags.NotSecure {
		return nil, &errs.Detail{Err: dice.ErrOperationalStateNotPermitted, Detail: "the registered DeviceID certificate's chain declares a software root of trust (notSecure)"}
	}
	return leaf.RawSubjectPublicKeyInfo, nil
}

// endorsingDeviceID parses deviceIDDER, a registered DeviceID certificate,
// and returns it, with the verified paths from leaf to a configured DICE
// root, once it endorses leaf for ueid: it names ueid, is the leaf's issuer
// and signed it, and every one of those paths runs through it. The challenge and the finalization's
// confirmation run the same checks, so a record replaced between the two is
// held to them too.
func (v *TrustAnchorVerifier) endorsingDeviceID(deviceIDDER []byte, ueid string, leaf *x509.Certificate) (*x509.Certificate, [][]*x509.Certificate, error) {
	deviceID, err := x509.ParseCertificate(deviceIDDER)
	if err != nil {
		return nil, nil, &errs.Joined{Lead: ErrProvisioningRecordInvalid, Detail: "the DeviceID certificate does not parse", Cause: err}
	}
	if v.dicePool == nil {
		return nil, nil, &errs.Detail{Err: ErrNoTrustAnchors, Detail: "a DeviceID certificate anchors in the DICE roots, and none is configured"}
	}
	if leaf == nil {
		return nil, nil, &errs.Detail{Err: ErrDeviceEndorsementInvalid, Detail: "no alias certificate to confirm the DeviceID certificate's endorsement of"}
	}
	endorsed, err := diceDeviceIdentity(deviceID)
	if err != nil {
		return nil, nil, &errs.Joined{Lead: ErrDeviceEndorsementInvalid, Cause: err}
	}
	if endorsed != ueid {
		return nil, nil, &errs.Detail{Err: ErrDeviceEndorsementInvalid, Detail: "the DeviceID certificate names ueid " + endorsed + ", not " + ueid}
	}
	// The registered DeviceID certificate is the alias's issuer: its key
	// signed the alias. A path from the alias to a configured root that
	// leaves it out would anchor the alias without showing that the
	// registered device signed it.
	if !bytes.Equal(leaf.RawIssuer, deviceID.RawSubject) {
		return nil, nil, &errs.Detail{Err: ErrDeviceEndorsementInvalid, Detail: "the alias certificate's issuer is not the registered DeviceID certificate's subject"}
	}
	if err := leaf.CheckSignatureFrom(deviceID); err != nil {
		return nil, nil, &errs.Joined{Lead: ErrDeviceEndorsementInvalid, Detail: "the registered DeviceID certificate did not issue the alias certificate", Cause: err}
	}
	paths, err := pathsCarryDeviceID(leaf, deviceID, v.dicePool)
	if err != nil {
		return nil, nil, err
	}
	return deviceID, paths, nil
}

// provisionedKey parses a provisioned DeviceID key, which must be ECDSA P-256:
// the key a DICE secure element signs with.
func provisionedKey(spki []byte) (*ecdsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrProvisioningRecordInvalid, Detail: "the DeviceID key is not a DER SubjectPublicKeyInfo", Cause: err}
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, &errs.Detail{Err: ErrProvisioningRecordInvalid, Detail: "the DeviceID key is not an ECDSA P-256 key"}
	}
	return key, nil
}

// rawKeyAnchor anchors leaf in a raw DeviceIDKey record and returns the key
// the record vouches for, the attested SPKI, with the provisioned key. The
// leaf is anchored when the provisioned DeviceID key signed it (ECDSA with
// SHA-256), along one of two shapes (issue #2673):
//
//   - the leaf carries the DeviceID key itself (a self-signed alias): the
//     attested SPKI is the provisioned key;
//   - the leaf carries another ECDSA P-256 key, the alias key the DeviceID
//     key certified (the DICE two-tier chain, CN=DeviceID over CN=Alias):
//     the attested SPKI is the alias key, the one the possession CSR
//     carries.
//
// A leaf carrying the provisioned key but signed by another is
// ErrAliasSignatureInvalid; a leaf for another key the DeviceID key did not
// sign is ErrAttestedKeyMismatch (joined with the signature failure).
func rawKeyAnchor(leaf *x509.Certificate, deviceIDKey []byte) ([]byte, *ecdsa.PublicKey, error) {
	key, err := provisionedKey(deviceIDKey)
	if err != nil {
		return nil, nil, err
	}
	if bytes.Equal(leaf.RawSubjectPublicKeyInfo, deviceIDKey) {
		if err := verifyAliasSignature(leaf, key); err != nil {
			return nil, nil, err
		}
		return bytes.Clone(deviceIDKey), key, nil
	}
	if err := verifyAliasSignature(leaf, key); err != nil {
		return nil, nil, &errs.Joined{Lead: ErrAttestedKeyMismatch, Detail: "the alias carries another key, and the provisioned DeviceID key did not sign it", Cause: err}
	}
	alias, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || alias.Curve != elliptic.P256() {
		return nil, nil, &errs.Detail{Err: ErrAttestedKeyMismatch, Detail: "the alias the provisioned DeviceID key signed does not carry an ECDSA P-256 key"}
	}
	return bytes.Clone(leaf.RawSubjectPublicKeyInfo), key, nil
}

// verifyAliasSignature verifies the alias certificate's signature over its
// TBSCertificate with the provisioned key, under the ECDSA with SHA-256
// algorithm the device signs with. The check is dice.VerifyLeafSignature,
// the one dice.Verify runs for LeafSignerKey; a refusal leads with
// ErrAliasSignatureInvalid.
func verifyAliasSignature(leaf *x509.Certificate, key *ecdsa.PublicKey) error {
	if err := dice.VerifyLeafSignature(leaf, key); err != nil {
		return &errs.Joined{Lead: ErrAliasSignatureInvalid, Cause: err}
	}
	return nil
}

// refuseUnacceptedProfile refuses, under ErrEATProfileNotAccepted, an alias
// whose claims set names the trusted-firmware EAT profile. verifyDICEAttestation
// runs it before any registry verifier, so the refusal holds for an injected
// RegisteredDeviceVerifier too and comes before any appraisal of the claims
// set (a populated application reference would otherwise refuse the
// profile's measurements for their shape). An alias whose claims set or
// eat_profile cannot be read is refused here too, as evidence that does not
// satisfy the DICE policy: an injected registry verifier need not read the
// claims set, so nothing the gate could not place reaches it. A refusal
// needs no anchor, so nothing here is believed.
func refuseUnacceptedProfile(leaf *x509.Certificate) error {
	claims, err := dice.UccsFromCertificate(leaf)
	if err != nil {
		return &errs.Joined{Lead: ErrCertificateChainInvalid, Detail: "the alias claims set could not be read", Cause: err}
	}
	version, err := dice.ClaimsSetProfile(claims)
	if err != nil {
		return &errs.Joined{Lead: ErrCertificateChainInvalid, Detail: "the alias eat_profile could not be read", Cause: err}
	}
	if version == dice.ProfileTrustedFirmware || version == dice.ProfileTrustedFirmware2 {
		return &errs.Joined{Lead: ErrCertificateChainInvalid, Detail: "the eat_profile is outside ACME", Cause: ErrEATProfileNotAccepted}
	}
	return nil
}

// notAuthorized reports a refusal of the device by its provisioning record.
func notAuthorized(reason error) error {
	return &errs.Joined{Lead: ErrDeviceNotAuthorized, Cause: reason}
}

// ConfirmRegistration asks verifier's RegisteredDeviceVerifier to confirm a
// "dice" attestation at finalization (go-xkms#1441); it refuses, under
// ErrDeviceNotAuthorized, a device the verifier no longer authorizes. record
// is the finalization's RegistrySnapshot, so the possession request and the
// registration are checked against the same record while the verifier keeps
// the authorization decision; a nil record lets the verifier read the
// registry. Only "dice" evidence is anchored in the registry, so any other
// format, one a deployment registers included, has nothing to confirm and the
// registry is not asked.
func (v *VerifiedAttestation) ConfirmRegistration(ctx context.Context, verifier AttestationVerifier, record *ProvisionedDevice) error {
	if v == nil {
		return ErrNoVerifiedAttestation
	}
	if v.Format != FormatDICE {
		return nil
	}
	registry, ok := verifier.(RegisteredDeviceVerifier)
	if !ok {
		return notAuthorized(ErrNoDeviceResolver)
	}
	leaf, err := v.verifiedLeaf()
	if err != nil {
		return notAuthorized(err)
	}
	ueid, err := diceDeviceIdentity(leaf)
	if err != nil {
		return notAuthorized(err)
	}
	return registry.ConfirmRegisteredDevice(ctx, record, ueid, v.AttestedSPKI, leaf)
}

// ApplicationReference returns, for FormatDICE, the application reference
// the device's provisioning record registers, re-read from verifier's
// registry: the value VerifyPossessionCSR compares the request's
// application evidence with. It is nil, without a registry read, for any
// other format, and nil for a device registered without one that the policy
// admits.
func (v *VerifiedAttestation) ApplicationReference(ctx context.Context, verifier AttestationVerifier) ([]byte, error) {
	if v == nil {
		return nil, ErrNoVerifiedAttestation
	}
	if v.Format != FormatDICE {
		return nil, nil
	}
	registry, ok := verifier.(RegisteredDeviceVerifier)
	if !ok {
		return nil, notAuthorized(ErrNoDeviceResolver)
	}
	ueid, err := diceEvidenceIdentity(v)
	if err != nil {
		return nil, notAuthorized(err)
	}
	return registry.RegisteredApplicationReference(ctx, nil, ueid)
}

// RegistrySnapshot reads, for FormatDICE, the attested device's provisioning
// record from verifier's registry once. A finalization checks the possession
// request (ApplicationReferenceIn) and the registration (ConfirmRegistration)
// against this one record, so a registry change between two reads cannot
// authorize evidence no single record does. It is nil, without a registry
// read, for any other format.
func (v *VerifiedAttestation) RegistrySnapshot(ctx context.Context, verifier AttestationVerifier) (*ProvisionedDevice, error) {
	if v == nil {
		return nil, ErrNoVerifiedAttestation
	}
	if v.Format != FormatDICE {
		return nil, nil
	}
	registry, ok := verifier.(RegisteredDeviceVerifier)
	if !ok {
		return nil, notAuthorized(ErrNoDeviceResolver)
	}
	ueid, err := diceEvidenceIdentity(v)
	if err != nil {
		return nil, notAuthorized(err)
	}
	return registry.RegisteredDevice(ctx, ueid)
}

// ApplicationReferenceIn is ApplicationReference selected from record, a
// RegistrySnapshot: verifier's RegisteredApplicationReference decides it from
// that record, so a verifier that refuses the device refuses it on the same
// snapshot the finalization confirms the key against. It is nil for any
// format but FormatDICE, whatever record is.
func (v *VerifiedAttestation) ApplicationReferenceIn(ctx context.Context, verifier AttestationVerifier, record *ProvisionedDevice) ([]byte, error) {
	if v == nil {
		return nil, ErrNoVerifiedAttestation
	}
	if v.Format != FormatDICE {
		return nil, nil
	}
	if record == nil {
		return nil, notAuthorized(ErrNoDeviceResolver)
	}
	registry, ok := verifier.(RegisteredDeviceVerifier)
	if !ok {
		return nil, notAuthorized(ErrNoDeviceResolver)
	}
	ueid, err := diceEvidenceIdentity(v)
	if err != nil {
		return nil, notAuthorized(err)
	}
	return registry.RegisteredApplicationReference(ctx, record, ueid)
}
