// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-License-Identifier: commercial

package xkms

import (
	"crypto/x509"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// DICE device identity (go-xkms#646): a device whose key is derived from a
// Unique Device Secret and a measurement of its own firmware, presenting an
// X.509 chain carrying the TCG DICE evidence extensions.
//
// THIS FILE IS WHY THE CAPABILITY IS REACHABLE AT ALL. The constitution is
// explicit that a capability originating in go-xkms is implemented in go-xkms,
// EXPOSED THROUGH ITS SDK, and only routed by quicbaas. pkg/attestation/dice is
// the canonical implementation; these aliases are the surface go-quicbaas
// re-exports and go-trusted-platform reaches. Without them the work exists and
// no consumer can legally use it -- go-trusted-platform's own layer guard
// refuses a direct go-xkms import, so pkg/ is not an alternative route.
//
// Identifiers carry a DICE prefix for the same reason the peer surface carries
// Peer: Evidence, VerifyOptions and Verify already name the x509
// key-attestation surface in this flat namespace.

// DICEEvidence is what a verified DICE chain yielded: the decoded TcbInfo when
// the leaf carried one, the CWT claims set, the device identifier and the
// operational flags.
type DICEEvidence = dice.Evidence

// DICEVerifyOptions is what the verifier demands: trust anchors, the expected
// nonce, an expected UEID, and whether a TcbInfo and a measurement are
// required.
//
// Note RequireTcbInfo. TCG DICE r23 section 6.1.4 permits a UCCS evidence
// extension "in place of" DiceTcbInfo, so a conforming certificate may carry no
// TcbInfo at all -- and a constrained device mints exactly that. Operational
// flags live in TcbInfo, so on such a certificate there are NONE: "no flags"
// and "flags say notSecure is clear" are different facts, and a policy that
// turns on notSecure must require the structure that states it.
//
// ApplicationReference holds the leaf's measurements claim (273) to the
// device's registered 32 bytes; nil checks nothing.
type DICEVerifyOptions = dice.VerifyOptions

// DICETcbInfo is the decoded tcg-dice-TcbInfo extension: what the device says
// about the TCB layer this key was derived for.
type DICETcbInfo = dice.TcbInfo

// DICEFWID is one firmware measurement inside a DICETcbInfo.
type DICEFWID = dice.FWID

// DICEOperationalFlags are the states the target TCB declared -- notConfigured,
// notSecure, recovery, debug. Each says the target is not in its expected
// operating state.
type DICEOperationalFlags = dice.OperationalFlags

// DICERootType is where a DICE device keeps its Unique Device Secret, as its
// chain declares it in DiceTcbInfo: vendorInfo names it with one of the
// DICEOIDRootOfTrust values and notSecure agrees with it. DICEEvidence and
// the attestation Result carry it.
type DICERootType = dice.RootType

const (
	// DICERootTypeUnreported is the zero value: the chain declares nothing.
	DICERootTypeUnreported = dice.RootTypeUnreported

	// DICERootTypeHardware is a UDS held in a secure element.
	DICERootTypeHardware = dice.RootTypeHardware

	// DICERootTypeSoftware is a UDS held in device storage.
	DICERootTypeSoftware = dice.RootTypeSoftware
)

var (
	// DICEOIDRootOfTrust is the arc of the root-type vendorInfo values.
	DICEOIDRootOfTrust = dice.OIDRootOfTrust

	// DICEOIDRootOfTrustHardware is the vendorInfo value for a hardware root.
	DICEOIDRootOfTrustHardware = dice.OIDRootOfTrustHardware

	// DICEOIDRootOfTrustSoftware is the vendorInfo value for a software root.
	DICEOIDRootOfTrustSoftware = dice.OIDRootOfTrustSoftware

	// DICERootTypeVendorInfo returns the DiceTcbInfo vendorInfo value that
	// names a root type, for a device minting its chain.
	DICERootTypeVendorInfo = dice.RootTypeVendorInfo

	// DICERootTypeFromPaths derives the root type from the DiceTcbInfo of the
	// certificates on the paths x509 verified to a trusted root: unreported
	// with no path, software when notSecure or a software vendorInfo is on
	// any layer, and the weakest answer across several paths.
	DICERootTypeFromPaths = dice.RootTypeFromPaths
)

// DICEUeid is the decoded tcg-dice-Ueid extension, the device's unique
// identifier.
type DICEUeid = dice.Ueid

// DICEClaimsSet is the CBOR Unprotected CWT Claims Set carried in
// tcg-dice-UCCS-evidence. Its Nonce is the challenge the device echoed; Other
// carries every claim this profile does not model, kept as raw CBOR so a
// verifier's report of what the device said stays true.
type DICEClaimsSet = dice.ClaimsSet

// DICEClaimsSetV2 is what a verified version-2 alias claims set states beyond
// the version-1 set: its eat_profile and its security-event submodule. It is
// DICEEvidence.ClaimsV2.
type DICEClaimsSetV2 = dice.ClaimsSetV2

// DICEClaimsSetTrustedFirmware is a verified trusted-firmware claims set
// (eat_profile 1.3.6.1.4.1.29377.102.1 or .102.2): the device's UEID, oemid,
// hwmodel and measured layers. It is DICEEvidence.ClaimsTrustedFirmware.
type DICEClaimsSetTrustedFirmware = dice.ClaimsSetTrustedFirmware

// DICEOEMID is a trusted-firmware oemid: an IANA Private Enterprise Number
// or a random 16-byte OEM ID.
type DICEOEMID = dice.OEMID

// DICESoftwareTag is a reference CoSWID's tag-id, tag-version and files, the
// reference a trusted-firmware image's measured layers are appraised against.
type DICESoftwareTag = refvalue.SoftwareTag

// DICELayerReference is an image's reference CoSWID together with the model
// (oemid, hwmodel) it was issued for. DICEVerifyOptions.LayerReferences takes
// the references of the model the caller registered the device as, and
// DICEVerify then appraises the device's layers against them.
type DICELayerReference = dice.LayerReference

// DICESoftwareTagFromCoSWID reads a reference CoSWID (RFC 9393), such as a
// verified CoRIM's software tag, into a DICESoftwareTag.
func DICESoftwareTagFromCoSWID(coswid []byte) (DICESoftwareTag, error) {
	return refvalue.SoftwareTagFromCoSWID(coswid)
}

// DICEAppraiseModelLayers appraises a verified trusted-firmware claims set's
// layers against the references of the model the device is registered as,
// the same appraisal DICEVerify runs when DICEVerifyOptions.LayerReferences
// is set.
func DICEAppraiseModelLayers(claims *DICEClaimsSetTrustedFirmware, references []DICELayerReference) error {
	return dice.AppraiseModelLayers(claims, references)
}

// DICECryptoTier is the crypto tier a model's provisioner endorses for it
// (docs/dice-device-identity/eat-profile.md section 4.1).
type DICECryptoTier = dice.CryptoTier

const (
	// DICECryptoTierNone is an unattested model.
	DICECryptoTierNone = dice.CryptoTierNone
	// DICECryptoTierSoftware keeps its keys in flash behind lock bits.
	DICECryptoTierSoftware = dice.CryptoTierSoftware
	// DICECryptoTierSecureElement holds a non-exportable key in a secure
	// element.
	DICECryptoTierSecureElement = dice.CryptoTierSecureElement
	// DICECryptoTierTPM is a TPM 2.0 with a manufacturer EK chain.
	DICECryptoTierTPM = dice.CryptoTierTPM
	// DICECryptoTierTrustZone holds the key on the TrustZone secure side.
	DICECryptoTierTrustZone = dice.CryptoTierTrustZone
	// DICECryptoTierSoCEnclave holds the key in the SoC's own enclave.
	DICECryptoTierSoCEnclave = dice.CryptoTierSoCEnclave
)

// DICEModel is a device model, the (oemid, hwmodel) pair.
type DICEModel = dice.Model

// DICETierEndorsement is one model's endorsed crypto tier, read from a CoRIM
// that verified under a signer the caller trusts to endorse that model.
// DICEVerifyOptions.TierEndorsements takes them.
type DICETierEndorsement = dice.TierEndorsement

// DICEHardwareClaim is the value of the EAR hardware claim.
type DICEHardwareClaim = dice.HardwareClaim

const (
	// DICEHardwareNoClaim states nothing about the device's hardware.
	DICEHardwareNoClaim = dice.HardwareNoClaim
	// DICEHardwareAffirming states the device is of its bound model and its
	// chain agrees with that model's endorsed tier.
	DICEHardwareAffirming = dice.HardwareAffirming
	// DICEHardwareContraindicated states the device's claims or root type
	// disagree with its bound model or that model's endorsed tier.
	DICEHardwareContraindicated = dice.HardwareContraindicated
)

// DICEHardwareAppraisal is the hardware claim and the endorsed tier beside
// it, as DICEEvidence.Hardware reports them.
type DICEHardwareAppraisal = dice.HardwareAppraisal

// DICEAppraiseHardware appraises a verified trusted-firmware claims set's
// hardware against the model the device is bound to and the endorsements
// the caller holds, the same appraisal DICEVerify reports in
// DICEEvidence.Hardware.
func DICEAppraiseHardware(claims *DICEClaimsSetTrustedFirmware, rootType DICERootType, bound *DICEModel, endorsements []DICETierEndorsement) (DICEHardwareAppraisal, error) {
	return dice.AppraiseHardware(claims, rootType, bound, endorsements)
}

// DICEVerify verifies a DICE certificate chain and returns its evidence.
//
// Freshness is the nonce and nothing else: a DICE device has no clock, so
// nothing here compares a device-supplied value against the current time.
func DICEVerify(chain []*x509.Certificate, opts *DICEVerifyOptions) (*DICEEvidence, error) {
	return dice.Verify(chain, opts)
}

// DICEChallenge returns the nonce the leaf echoed, from the eat_nonce claim of
// its tcg-dice-UCCS-evidence extension.
var DICEChallenge = dice.Challenge

// DICEUccsFromCertificate decodes the claims set from a leaf's UCCS evidence
// extension.
var DICEUccsFromCertificate = dice.UccsFromCertificate

// DICETcbInfoFromCertificate decodes a leaf's TcbInfo, or reports that it
// carried none.
var DICETcbInfoFromCertificate = dice.TcbInfoFromCertificate

// DICEUeidFromCertificate decodes a leaf's device identifier.
var DICEUeidFromCertificate = dice.UeidFromCertificate

// DICEDeviceUeid returns a leaf's device identifier from either place a DICE
// device states it: the tcg-dice-Ueid extension or the ueid claim of the
// UCCS evidence. Prefer it to DICEUeidFromCertificate, which reads only the
// extension and so finds nothing on a device, like the trusted-firmware AVR
// profile, that uses the claim.
var DICEDeviceUeid = dice.DeviceUeid

// DICEClaimUeid is the CWT claim key (256) of the ueid in a claims set.
const DICEClaimUeid = dice.ClaimUeid

const (
	// DICEClaimEatProfile is the CWT claim key (265) of the eat_profile a
	// version-2 alias claims set names.
	DICEClaimEatProfile = dice.ClaimEatProfile

	// DICEClaimSubmods is the CWT claim key (266) of the submodules a
	// version-2 alias claims set carries.
	DICEClaimSubmods = dice.ClaimSubmods

	// DICEProfileAliasClaimsSetV2 is the eat_profile value of a version-2
	// alias claims set.
	DICEProfileAliasClaimsSetV2 = dice.ProfileAliasClaimsSetV2

	// DICESubmodSecurityEvent is the submods name of the security-event
	// record's Detached Submodule Digest.
	DICESubmodSecurityEvent = dice.SubmodSecurityEvent
)

// DICEHasExtensions reports whether a certificate carries any DICE evidence
// extension at all, for a caller deciding which verifier to route to.
var DICEHasExtensions = dice.HasExtensions

// DICECreateUccsEvidenceExtension builds the extension a device or a test
// signs into an alias certificate.
var DICECreateUccsEvidenceExtension = dice.CreateUccsEvidenceExtension

// DICECreateTcbInfoExtension builds a TcbInfo extension.
var DICECreateTcbInfoExtension = dice.CreateTcbInfoExtension

// DICECreateUeidExtension builds a Ueid extension.
var DICECreateUeidExtension = dice.CreateUeidExtension

// DICEClaimMeasurements is the CWT claim key (273) of the measurements in a
// claims set, kept verbatim in DICEClaimsSet.Other.
const DICEClaimMeasurements = dice.ClaimMeasurements

// DICEApplicationEvidence reads the 32-byte application evidence out of a
// measurements claim: one [258, CoSWID] entry whose one file "app" carries a
// sha-256 digest. Any other shape is refused with ErrDICEMeasurementsShape.
var DICEApplicationEvidence = dice.ApplicationEvidence

// DICEVerifyApplicationReference holds a leaf's claims set to a registered
// 32-byte reference without re-verifying the chain, as a registry re-query at
// finalization does. A nil reference checks nothing; the comparison is in
// constant time.
var DICEVerifyApplicationReference = dice.VerifyApplicationReference

// DICE refusals, re-exported so a consumer can tell them apart with errors.Is.
//
// Without these a downstream project can call DICEVerify and read the error's
// text, and nothing else: go-trusted-platform's layer guard refuses a direct
// go-xkms/pkg import, so `errors.Is(err, dice.ErrNonceMismatch)` is not
// available to it at any price. A gate that cannot distinguish "this device
// replayed an old answer" from "this chain does not reach my roots" from "this
// certificate is malformed" cannot report which happened, and the three call
// for three different operator actions.
//
// They are the canonical values rather than copies, so errors.Is matches an
// error produced anywhere in the stack.
var (
	// ErrDICENilCertificate reports a nil certificate.
	ErrDICENilCertificate = dice.ErrNilCertificate

	// ErrDICENilTcbInfo reports a nil TcbInfo supplied for encoding.
	ErrDICENilTcbInfo = dice.ErrNilTcbInfo

	// ErrDICETcbInfoNotFound reports a certificate carrying no
	// tcg-dice-TcbInfo. Section 6.1.4 permits it: a UCCS-only certificate is
	// conforming, so this is a fact to route on rather than a failure.
	ErrDICETcbInfoNotFound = dice.ErrTcbInfoNotFound

	// ErrDICEUeidNotFound reports a certificate carrying no tcg-dice-Ueid.
	ErrDICEUeidNotFound = dice.ErrUeidNotFound

	// ErrDICEMalformedTcbInfo reports a DiceTcbInfo that did not decode.
	ErrDICEMalformedTcbInfo = dice.ErrMalformedTcbInfo

	// ErrDICEMalformedUeid reports a TcgUeid that did not decode.
	ErrDICEMalformedUeid = dice.ErrMalformedUeid

	// ErrDICEMalformedFWID reports an FWID naming no usable measurement.
	ErrDICEMalformedFWID = dice.ErrMalformedFWID

	// ErrDICEUnknownTcbInfoField reports a DiceTcbInfo field tag outside the
	// ten the structure defines: a claim the verifier cannot weigh.
	ErrDICEUnknownTcbInfoField = dice.ErrUnknownTcbInfoField

	// ErrDICETcbInfoFieldOrder reports DiceTcbInfo fields out of DER order or
	// repeated.
	ErrDICETcbInfoFieldOrder = dice.ErrTcbInfoFieldOrder

	// ErrDICENegativeTcbInfoValue reports a negative svn, layer or index.
	ErrDICENegativeTcbInfoValue = dice.ErrNegativeTcbInfoValue

	// ErrDICEUnknownOperationalFlag reports a flags bit beyond the four states
	// the specification names -- an operational state nobody can read.
	ErrDICEUnknownOperationalFlag = dice.ErrUnknownOperationalFlag

	// ErrDICEEmptyUeid reports a UEID octet string that identifies no device.
	ErrDICEEmptyUeid = dice.ErrEmptyUeid

	// ErrDICENilClaimsSet reports a nil claims set supplied for encoding.
	ErrDICENilClaimsSet = dice.ErrNilClaimsSet

	// ErrDICEUccsEvidenceNotFound reports a leaf with no
	// tcg-dice-UCCS-evidence extension: a device that answered without the
	// challenge, which is distinct from one that answered with the wrong one.
	ErrDICEUccsEvidenceNotFound = dice.ErrUccsEvidenceNotFound

	// ErrDICEMalformedUccsEvidence reports an UccsEvidence that did not decode.
	ErrDICEMalformedUccsEvidence = dice.ErrMalformedUccsEvidence

	// ErrDICEMalformedClaimsSet reports CBOR that is not a claims set this
	// profile reads.
	ErrDICEMalformedClaimsSet = dice.ErrMalformedClaimsSet

	// ErrDICEDuplicateClaim reports one claim key carried twice.
	ErrDICEDuplicateClaim = dice.ErrDuplicateClaim

	// ErrDICENonceClaimMissing reports a claims set with no eat_nonce claim.
	ErrDICENonceClaimMissing = dice.ErrNonceClaimMissing

	// ErrDICEMalformedNonceClaim reports an eat_nonce that is not the single
	// byte string EAT defines.
	ErrDICEMalformedNonceClaim = dice.ErrMalformedNonceClaim

	// ErrDICENonceClaimLength reports an eat_nonce shorter than eight bytes,
	// which is guessable and establishes no freshness.
	ErrDICENonceClaimLength = dice.ErrNonceClaimLength

	// ErrDICENilVerifyOptions reports verification asked for with no options.
	ErrDICENilVerifyOptions = dice.ErrNilVerifyOptions

	// ErrDICEEmptyChain reports verification asked for with no certificates.
	ErrDICEEmptyChain = dice.ErrEmptyChain

	// ErrDICEChainVerificationFailed reports a chain that does not terminate at
	// a configured trust anchor.
	ErrDICEChainVerificationFailed = dice.ErrChainVerificationFailed

	// ErrDICEUnsupportedKeyType reports a device identity key that is not ECDSA
	// on P-256, which the hardware root of trust could not have produced.
	ErrDICEUnsupportedKeyType = dice.ErrUnsupportedKeyType

	// ErrDICEUnsupportedSignatureAlgorithm reports a certificate a device key
	// signed with something other than ECDSA-SHA256.
	ErrDICEUnsupportedSignatureAlgorithm = dice.ErrUnsupportedSignatureAlgorithm

	// ErrDICENonceMismatch reports a device that did not echo the verifier's
	// nonce: a replay, or an answer to somebody else's challenge. The nonce is
	// the whole of the freshness argument here, because the device has no clock.
	ErrDICENonceMismatch = dice.ErrNonceMismatch

	// ErrDICENonceRequired reports verification asked for with no challenge.
	ErrDICENonceRequired = dice.ErrNonceRequired

	// ErrDICEUeidMismatch reports a device other than the one expected.
	ErrDICEUeidMismatch = dice.ErrUeidMismatch

	// ErrDICEUeidConflict reports a leaf that states its device identifier in
	// both the tcg-dice-Ueid extension and the UCCS ueid claim, with two
	// different values.
	ErrDICEUeidConflict = dice.ErrUeidConflict

	// ErrDICEOperationalStateNotPermitted reports a device declaring
	// notConfigured, notSecure, recovery or debug where policy allows none.
	ErrDICEOperationalStateNotPermitted = dice.ErrOperationalStateNotPermitted

	// ErrDICENoMeasurement reports a leaf whose DiceTcbInfo carries no fwids,
	// so it attests an identity without attesting what the device runs.
	ErrDICENoMeasurement = dice.ErrNoMeasurement

	// ErrDICECriticalEvidenceUnreadable reports a certificate in the chain
	// marking DICE evidence critical that the verifier cannot decode.
	ErrDICECriticalEvidenceUnreadable = dice.ErrCriticalEvidenceUnreadable

	// ErrDICEUnknownRootType reports a root type with no vendorInfo value:
	// DICERootTypeUnreported or an undefined one.
	ErrDICEUnknownRootType = dice.ErrUnknownRootType

	// ErrDICEClaimsSetV2Unanchored reports a version-2 claims set read from
	// a chain verified to no trusted root.
	ErrDICEClaimsSetV2Unanchored = dice.ErrClaimsSetV2Unanchored

	// ErrDICEMalformedEatProfile reports an eat_profile that is absent or not
	// a CBOR text string.
	ErrDICEMalformedEatProfile = dice.ErrMalformedEatProfile

	// ErrDICEUnknownEatProfile reports an eat_profile this verifier does not
	// know.
	ErrDICEUnknownEatProfile = dice.ErrUnknownEatProfile

	// ErrDICEMalformedSubmods reports a submods claim that is absent, not a
	// map, empty or keyed by something other than text.
	ErrDICEMalformedSubmods = dice.ErrMalformedSubmods

	// ErrDICEUnknownSubmodule reports a submodule this verifier does not
	// know.
	ErrDICEUnknownSubmodule = dice.ErrUnknownSubmodule

	// ErrDICESubmoduleInvalid reports a known submodule whose value fails its
	// check.
	ErrDICESubmoduleInvalid = dice.ErrSubmoduleInvalid

	// ErrDICEApplicationEvidenceMismatch reports a leaf whose measurements
	// claim does not carry the registered application reference, or that
	// carries no measurements claim at all.
	ErrDICEApplicationEvidenceMismatch = dice.ErrApplicationEvidenceMismatch

	// ErrDICEInvalidApplicationReference reports an application reference that
	// is set but is not 32 bytes: a configuration error, not the device's.
	ErrDICEInvalidApplicationReference = dice.ErrInvalidApplicationReference

	// ErrDICEMeasurementsShape reports a measurements claim (273) that is not
	// the application evidence shape DICEApplicationEvidence reads.
	ErrDICEMeasurementsShape = dice.ErrMeasurementsShape

	// ErrDICEEATProfileClaims reports a trusted-firmware claims set that
	// lacks a claim the profile requires or carries one it does not list.
	ErrDICEEATProfileClaims = dice.ErrEATProfileClaims

	// ErrDICEMalformedOemid reports an oemid claim (258) that is neither an
	// IANA Private Enterprise Number nor a random 16-byte OEM ID.
	ErrDICEMalformedOemid = dice.ErrMalformedOemid

	// ErrDICEMalformedHwmodel reports a hwmodel claim (259) that is not a
	// 3-byte byte string.
	ErrDICEMalformedHwmodel = dice.ErrMalformedHwmodel

	// ErrDICEDuplicateLayer reports evidence that names one layer twice.
	ErrDICEDuplicateLayer = dice.ErrDuplicateLayer

	// ErrDICELayerReferenceNotFound reports layer references given for a
	// device whose claims set carries no trusted-firmware layers, whose
	// model is not the references' model, or whose tag-id no reference has.
	ErrDICELayerReferenceNotFound = dice.ErrLayerReferenceNotFound

	// ErrDICELayerSetMismatch reports a device whose measured layers are not
	// the set its reference lists.
	ErrDICELayerSetMismatch = dice.ErrLayerSetMismatch

	// ErrDICELayerMismatch reports a measured layer whose digest or
	// tag-version does not match its reference.
	ErrDICELayerMismatch = dice.ErrLayerMismatch

	// ErrDICEMalformedLayerReference reports layer references that cannot be
	// appraised against: more than one model, or a malformed reference.
	ErrDICEMalformedLayerReference = dice.ErrMalformedLayerReference

	// ErrDICEUnknownCryptoTier reports a tier endorsement naming a crypto
	// tier this verifier does not know.
	ErrDICEUnknownCryptoTier = dice.ErrUnknownCryptoTier

	// ErrDICEConflictingTierEndorsement reports two endorsements of one
	// model naming different crypto tiers.
	ErrDICEConflictingTierEndorsement = dice.ErrConflictingTierEndorsement
)
