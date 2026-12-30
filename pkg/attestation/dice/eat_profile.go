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

package dice

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/securityevent"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// The trusted-firmware EAT profile, docs/dice-device-identity/eat-profile.md:
// the claims set a trusted-firmware DICE device declares by naming the OID
// 1.3.6.1.4.1.29377.102.1 in eat_profile. Versions 1 and 2 of the alias
// claims set stay accepted as they were; the Verifier chooses the rules by
// the eat_profile value (the document's Migration table).

// ClaimOemid is the CWT claim key of the EAT oemid claim, 258 (RFC 9711
// §4.2.3). The trusted-firmware profile reads it as a PEN or a random 16-byte
// OEM ID.
const ClaimOemid = 258

// ClaimHwmodel is the CWT claim key of the EAT hwmodel claim, 259 (RFC 9711
// §4.2.4). The trusted-firmware profile reads it as 3 opaque bytes, unique
// only within the oemid.
const ClaimHwmodel = 259

// OIDEATProfileTrustedFirmware is the first revision of the trusted-firmware
// EAT profile in go-xkms's private arc (.102), whose evidence files are
// always a list of one or more file-entries (§1, §6).
var OIDEATProfileTrustedFirmware = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 29377, 102, 1}

// OIDEATProfileTrustedFirmware2 is the second revision of the
// trusted-firmware EAT profile. It differs from the first only in what a
// device sends for one layer: a bare file-entry, as CoSWID's one-or-more rule
// says (RFC 9393), with two or more layers a list (§1, §6). A revision that
// changes what a device sends takes the next number in the arc, so a
// producer and a verifier of either revision upgrade independently.
var OIDEATProfileTrustedFirmware2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 29377, 102, 2}

// profileTrustedFirmwareContent and profileTrustedFirmware2Content are the
// OIDs' DER content bytes, which a device sends in eat_profile as an
// untagged CBOR byte string (RFC 9711 §7.2.1, RFC 9090).
var (
	profileTrustedFirmwareContent  = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x01}
	profileTrustedFirmware2Content = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x02}
)

const (
	// tfwNonceLen is the profile's eat_nonce length, the Verifier's 32-byte
	// challenge.
	tfwNonceLen = 32

	// randomOemidLen is the length of a random OEM ID (RFC 9711 §4.2.3.1).
	randomOemidLen = 16

	// hwmodelLen is the profile's hwmodel length: a 16-bit board number and
	// the crypto tier.
	hwmodelLen = 3

	// tfwName is the profile's CoSWID software-name and entity-name.
	tfwName = "tfw"

	// ueidMinLen and ueidMaxLen bound the UEID's length, type byte included:
	// RFC 9711 §4.2.1's CBOR type is a byte string of 7 to 33 bytes.
	ueidMinLen = 7
	ueidMaxLen = 33
)

// tfwLayerNames are the profile's fs-names in the order a device lists them
// (§2).
var tfwLayerNames = []string{"boot", "fw", "app", "s", "m7", "ta"}

// tfwRequiredClaims are the claims every trusted-firmware claims set carries
// beside the nonce. submods (266) is allowed only for the security-event
// record.
var tfwRequiredClaims = []int64{ClaimUeid, ClaimOemid, ClaimHwmodel, ClaimEatProfile, ClaimMeasurements}

// profileDecMode is uccsDecMode with tags allowed: it reads a claims set
// whole so that checkClaimTags, not the decoder, refuses a tagged claim and
// names it.
var profileDecMode = mustUccsDecMode(cbor.DecOptions{
	DupMapKey:       cbor.DupMapKeyEnforcedAPF,
	IndefLength:     cbor.IndefLengthForbidden,
	TagsMd:          cbor.TagsAllowed,
	UTF8:            cbor.UTF8RejectInvalid,
	MaxNestedLevels: cborMaxNestedLevels,
})

// ProfileVersion names the rules a claims set is read by.
type ProfileVersion int

const (
	// ProfileVersion1 is the version-1 set, {10, 256, 273}: no eat_profile.
	ProfileVersion1 ProfileVersion = 1
	// ProfileVersion2 is the version-2 set, eat_profile
	// ProfileAliasClaimsSetV2.
	ProfileVersion2 ProfileVersion = 2
	// ProfileTrustedFirmware is the trusted-firmware EAT profile's first
	// revision, eat_profile OIDEATProfileTrustedFirmware.
	ProfileTrustedFirmware ProfileVersion = 3
	// ProfileTrustedFirmware2 is the trusted-firmware EAT profile's second
	// revision, eat_profile OIDEATProfileTrustedFirmware2.
	ProfileTrustedFirmware2 ProfileVersion = 4
)

// trustedFirmware reports whether v is a revision of the trusted-firmware
// EAT profile.
func (v ProfileVersion) trustedFirmware() bool {
	return v == ProfileTrustedFirmware || v == ProfileTrustedFirmware2
}

// oid is the eat_profile OID of a trusted-firmware revision, nil for any
// other version.
func (v ProfileVersion) oid() asn1.ObjectIdentifier {
	switch v {
	case ProfileTrustedFirmware:
		return slices.Clone(OIDEATProfileTrustedFirmware)
	case ProfileTrustedFirmware2:
		return slices.Clone(OIDEATProfileTrustedFirmware2)
	default:
		return nil
	}
}

// ClaimsSetProfile chooses the rules a claims set is read by from its
// eat_profile (265): none is version 1, the uccs/2 URL version 2, the
// trusted-firmware OID that profile. A set with submods (266) and no
// eat_profile is version 2, whose rules refuse it as they always have. Any
// other text profile is ErrUnknownEatProfile; any other OID is
// ErrUnknownEatProfile joined with ErrMalformedEatProfile, since a version-2
// profile is a text URI; a value that is neither is ErrMalformedEatProfile.
func ClaimsSetProfile(claims *ClaimsSet) (ProfileVersion, error) {
	if claims == nil {
		return 0, ErrNilClaimsSet
	}
	raw, present := claims.Other[ClaimEatProfile]
	if !present {
		if IsClaimsSetV2(claims) {
			return ProfileVersion2, nil
		}
		return ProfileVersion1, nil
	}
	return profileFromClaim(raw)
}

// profileFromClaim reads an eat_profile value: a text URI or an OID.
func profileFromClaim(raw []byte) (ProfileVersion, error) {
	if len(raw) == 0 {
		return 0, &errs.Detail{Err: ErrMalformedEatProfile, Detail: "the eat_profile claim is empty"}
	}
	switch raw[0] >> cborMajorTypeShift {
	case cborMajorTypeText:
		profile, err := decodeEatProfile(raw)
		if err != nil {
			return 0, err
		}
		if profile != ProfileAliasClaimsSetV2 {
			return 0, &errs.Detail{Err: ErrUnknownEatProfile, Detail: strconv.Quote(profile)}
		}
		return ProfileVersion2, nil
	case cborMajorTypeByteString:
		return profileFromOID(raw)
	case cborMajorTypeTag:
		// One encoding per OID: RFC 9711 §7.2.1 sends it without RFC 9090's
		// tag 111, and the certificate path refuses any tag in a claims set.
		return 0, &errs.Detail{Err: ErrMalformedEatProfile, Detail: "eat_profile is tagged, and an OID is sent untagged"}
	default:
		return 0, &errs.Detail{Err: ErrMalformedEatProfile, Detail: "eat_profile is neither a text URI nor an OID"}
	}
}

// oidContent decodes an eat_profile OID, a CBOR byte string, to its DER
// content bytes.
func oidContent(raw []byte) ([]byte, error) {
	if len(raw) == 0 || raw[0]>>cborMajorTypeShift != cborMajorTypeByteString {
		return nil, &errs.Detail{Err: ErrMalformedEatProfile, Detail: "the OID in eat_profile is not a byte string"}
	}
	var content []byte
	if err := uccsDecMode.Unmarshal(raw, &content); err != nil {
		return nil, &errs.Joined{Lead: ErrMalformedEatProfile, Detail: "the OID in eat_profile could not be decoded", Cause: err}
	}
	return content, nil
}

// profileFromOID reads an eat_profile OID, a byte string of DER content
// bytes.
func profileFromOID(raw []byte) (ProfileVersion, error) {
	content, err := oidContent(raw)
	if err != nil {
		return 0, err
	}
	switch {
	case bytes.Equal(content, profileTrustedFirmwareContent):
		return ProfileTrustedFirmware, nil
	case bytes.Equal(content, profileTrustedFirmware2Content):
		return ProfileTrustedFirmware2, nil
	}
	return 0, &errs.Joined{
		Lead:   ErrUnknownEatProfile,
		Detail: "the OID with content bytes " + hex.EncodeToString(content),
		Cause:  &errs.Detail{Err: ErrMalformedEatProfile, Detail: "eat_profile names an OID this verifier does not know"},
	}
}

// isOIDProfile reports whether the claims set's eat_profile is an OID,
// tagged or not, and so not read by the version-2 rules.
func isOIDProfile(claims *ClaimsSet) bool {
	raw := claims.Other[ClaimEatProfile]
	if len(raw) == 0 {
		return false
	}
	major := raw[0] >> cborMajorTypeShift
	return major == cborMajorTypeByteString || major == cborMajorTypeTag
}

// OEMID is the oemid claim (258) in one of the two forms the profile allows.
type OEMID struct {
	// PEN is the IANA Private Enterprise Number, when Random is nil.
	PEN uint64
	// Random is the random 16-byte OEM ID, or nil when the oemid is a PEN.
	Random []byte
}

// String renders the oemid as an endorsement's class-map vendor names it
// (§4.3): a PEN as its decimal digits, a random OEM ID as 32 lower-case hex
// digits.
func (o OEMID) String() string {
	if o.Random != nil {
		return hex.EncodeToString(o.Random)
	}
	return strconv.FormatUint(o.PEN, 10)
}

// ClaimsSetTrustedFirmware is what a verified trusted-firmware claims set
// states beside its nonce.
type ClaimsSetTrustedFirmware struct {
	// Profile is the OID the claims set names, OIDEATProfileTrustedFirmware
	// or OIDEATProfileTrustedFirmware2.
	Profile asn1.ObjectIdentifier

	// Ueid is the device's UEID (256), type byte included.
	Ueid []byte

	// OEMID is the oemid claim (258).
	OEMID OEMID

	// HWModel is the hwmodel claim (259), 3 bytes, opaque: unique only within
	// OEMID, and compared with an endorsement's model as bytes.
	HWModel []byte

	// Measurements are the measured layers (273).
	Measurements *LayerEvidence

	// SecurityEventDigest and SecurityEvent are as in ClaimsSetV2: the
	// security-event record's Detached Submodule Digest, when the set carries
	// submods, and the record when the caller handed in one that matched.
	SecurityEventDigest []byte
	SecurityEvent       *securityevent.Record
}

// Layer is one measured layer: a file-entry of the evidence CoSWID.
type Layer struct {
	// FsName is one of the profile's fs-names (§2).
	FsName string
	// Algorithm is the hash-entry's Named Information algorithm, 1 (sha-256).
	Algorithm uint64
	// Digest is the layer's 32-byte digest; all zero when the layer's
	// measurement was missing at run time.
	Digest []byte
}

// LayerEvidence is the evidence CoSWID of the trusted-firmware profile's
// measurements claim (§6).
type LayerEvidence struct {
	// TagID is the CoSWID tag-id as its CBOR encoding, the key a reference
	// CoSWID is found by (refvalue.SoftwareTag.TagID).
	TagID []byte
	// TagVersion is the CoSWID tag-version.
	TagVersion int64
	// Layers are the file-entries in the order the device listed them.
	Layers []Layer
}

// VerifyClaimsSetTrustedFirmware checks a claims set naming the
// trusted-firmware profile and returns its claims.
//
// The set must carry exactly {10, 256, 258, 259, 265, 273}, plus 266 only for
// the security-event record, which is checked as version 2 checks it, with
// securityEventRecord when non-nil. A missing or extra claim is
// ErrEATProfileClaims. Each claim must be in core deterministic encoding
// (ErrMalformedClaimsSet), and so must the whole set when ParseClaimsSet read
// it: the set is held to the encoding it was read from. The nonce must be 32 bytes, the UEID 7 to 33 bytes
// (ErrMalformedUeid), oemid a PEN or a random 16-byte OEM ID, hwmodel 3 bytes,
// and measurements one evidence CoSWID of the profile's layers
// (ParseLayerEvidence). A security-event record given for a set without 266
// is ErrMalformedSubmods: the record has no digest to be held to.
//
// Like VerifyClaimsSetV2 it does not authenticate the set: the caller reads
// it only from an anchored leaf, as Verify does.
// canonicalClaimsCBOR refuses a claim, or a whole claims set, that is not in
// core deterministic encoding (RFC 8949 §4.2.1), so a trusted-firmware claims
// set has exactly one encoding (§5).
func canonicalClaimsCBOR(raw []byte, what string) error {
	var decoded any
	if err := uccsDecMode.Unmarshal(raw, &decoded); err != nil {
		return &errs.Joined{Lead: ErrMalformedClaimsSet, Detail: what + " is not one CBOR item", Cause: err}
	}
	encoded, err := uccsEncMode.Marshal(decoded)
	if err != nil {
		return &errs.Joined{Lead: ErrMalformedClaimsSet, Detail: what + " could not be re-encoded", Cause: err}
	}
	if !bytes.Equal(encoded, raw) {
		return &errs.Detail{Err: ErrMalformedClaimsSet, Detail: what + " is not in core deterministic encoding"}
	}
	return nil
}

// verifyClaimsSetEncoding refuses a trusted-firmware claims set whose map,
// as the leaf carries it, is not in core deterministic encoding: claims out
// of key order, or a header longer than it needs.
func VerifyClaimsSetTrustedFirmware(claims *ClaimsSet, securityEventRecord []byte) (*ClaimsSetTrustedFirmware, error) {
	if claims == nil {
		return nil, ErrNilClaimsSet
	}
	version, err := ClaimsSetProfile(claims)
	if err != nil {
		return nil, err
	}
	if !version.trustedFirmware() {
		return nil, &errs.Detail{Err: ErrEATProfileClaims, Detail: "the claims set does not name the trusted-firmware profile"}
	}
	if len(claims.Nonce) != tfwNonceLen {
		return nil, &errs.Detail{
			Err:    ErrNonceClaimLength,
			Detail: "the eat_nonce claim is " + strconv.Itoa(len(claims.Nonce)) + " bytes, and the profile's challenge is 32",
		}
	}
	for _, key := range tfwRequiredClaims {
		if _, present := claims.Other[key]; !present {
			return nil, &errs.Detail{Err: ErrEATProfileClaims, Detail: "the claims set carries no claim " + strconv.FormatInt(key, 10)}
		}
	}
	for key := range claims.Other {
		if key != ClaimSubmods && !slices.Contains(tfwRequiredClaims, key) {
			return nil, &errs.Detail{Err: ErrEATProfileClaims, Detail: "claim " + strconv.FormatInt(key, 10) + " is not one the profile lists"}
		}
	}
	keys := make([]int64, 0, len(claims.Other))
	for key := range claims.Other {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if err := canonicalClaimsCBOR(claims.Other[key], "claim "+strconv.FormatInt(key, 10)); err != nil {
			return nil, err
		}
	}

	for key, value := range claims.Other {
		if err := deterministicClaim(value, "claim "+strconv.FormatInt(key, 10)); err != nil {
			return nil, err
		}
	}
	if claims.nonDeterministic {
		return nil, &errs.Detail{Err: ErrMalformedClaimsSet, Detail: "the claims set was read from an encoding that is not core deterministic"}
	}

	ueid, err := claims.Ueid()
	if err != nil {
		return nil, err
	}
	if len(ueid) < ueidMinLen || len(ueid) > ueidMaxLen {
		return nil, &errs.Detail{
			Err:    ErrMalformedUeid,
			Detail: "the UEID is " + strconv.Itoa(len(ueid)) + " bytes, and RFC 9711 §4.2.1 allows 7 to 33",
		}
	}
	oemid, err := decodeOemid(claims.Other[ClaimOemid])
	if err != nil {
		return nil, err
	}
	hwmodel, err := decodeHwmodel(claims.Other[ClaimHwmodel])
	if err != nil {
		return nil, err
	}
	layers, err := ParseLayerEvidence(version, claims.Other[ClaimMeasurements])
	if err != nil {
		return nil, err
	}
	result := &ClaimsSetTrustedFirmware{
		Profile:      version.oid(),
		Ueid:         ueid,
		OEMID:        oemid,
		HWModel:      hwmodel,
		Measurements: layers,
	}

	raw, present := claims.Other[ClaimSubmods]
	if !present {
		if securityEventRecord != nil {
			// Only the a6 digest binds a record to this device and this
			// challenge (§8): a record with nothing to bind it is unverified.
			return nil, &errs.Detail{
				Err:    ErrMalformedSubmods,
				Detail: "a security-event record was supplied and the claims set carries no submods digest to bind it",
			}
		}
		return result, nil
	}
	submods, err := decodeSubmods(raw)
	if err != nil {
		return nil, err
	}
	for name, value := range submods {
		if name != SubmodSecurityEvent {
			return nil, &errs.Detail{Err: ErrUnknownSubmodule, Detail: strconv.Quote(name)}
		}
		record, err := verifySecurityEventSubmodule(value, securityEventRecord)
		if err != nil {
			return nil, &errs.Joined{Lead: ErrSubmoduleInvalid, Detail: "submodule " + strconv.Quote(name), Cause: err}
		}
		result.SecurityEventDigest = bytes.Clone(value)
		result.SecurityEvent = record
	}
	return result, nil
}

// decodeOemid reads the oemid claim: a CBOR unsigned integer (a PEN) or a
// 16-byte byte string (a random OEM ID).
func decodeOemid(raw []byte) (OEMID, error) {
	if len(raw) == 0 {
		return OEMID{}, &errs.Detail{Err: ErrMalformedOemid, Detail: "the oemid claim is empty"}
	}
	switch raw[0] >> cborMajorTypeShift {
	case 0:
		var pen uint64
		if err := uccsDecMode.Unmarshal(raw, &pen); err != nil {
			return OEMID{}, &errs.Joined{Lead: ErrMalformedOemid, Detail: "the PEN could not be decoded", Cause: err}
		}
		return OEMID{PEN: pen}, nil
	case cborMajorTypeByteString:
		var random []byte
		if err := uccsDecMode.Unmarshal(raw, &random); err != nil {
			return OEMID{}, &errs.Joined{Lead: ErrMalformedOemid, Detail: "the random OEM ID could not be decoded", Cause: err}
		}
		if len(random) != randomOemidLen {
			return OEMID{}, &errs.Detail{Err: ErrMalformedOemid, Detail: "the random OEM ID is " + strconv.Itoa(len(random)) + " bytes, not 16"}
		}
		return OEMID{Random: random}, nil
	default:
		return OEMID{}, &errs.Detail{Err: ErrMalformedOemid, Detail: "the oemid is neither an unsigned integer nor a byte string"}
	}
}

// decodeHwmodel reads the hwmodel claim, a 3-byte byte string.
func decodeHwmodel(raw []byte) ([]byte, error) {
	if len(raw) == 0 || raw[0]>>cborMajorTypeShift != cborMajorTypeByteString {
		return nil, &errs.Detail{Err: ErrMalformedHwmodel, Detail: "the hwmodel claim is not a byte string"}
	}
	var hwmodel []byte
	if err := uccsDecMode.Unmarshal(raw, &hwmodel); err != nil {
		return nil, &errs.Joined{Lead: ErrMalformedHwmodel, Detail: "the hwmodel claim could not be decoded", Cause: err}
	}
	if len(hwmodel) != hwmodelLen {
		return nil, &errs.Detail{Err: ErrMalformedHwmodel, Detail: "the hwmodel is " + strconv.Itoa(len(hwmodel)) + " bytes, not 3"}
	}
	return hwmodel, nil
}

// ParseLayerEvidence reads the trusted-firmware profile's measurements claim
// (273, §6): exactly one [258, bstr .cbor concise-swid-tag] entry whose
// CoSWID holds only tag-id, tag-version, software-name "tfw", the entity
// {entity-name "tfw", role tag-creator} and evidence {file: ...}, under the
// rules of the profile revision the claims set names. Under
// ProfileTrustedFirmware (.102.1) the file is always a list of one or more
// file-entries and a bare file-entry is refused; under
// ProfileTrustedFirmware2 (.102.2) one layer is a bare file-entry, two or
// more are a list, and a list of one is refused (RFC 9393's one-or-more
// rule). Any other version is ErrEATProfileClaims.
// Each file-entry is a hash [1, 32-byte digest] and one of the profile's
// fs-names, each at most once (ErrDuplicateLayer) and in the order of §2. A
// claim that is not this shape is ErrMeasurementsShape.
func ParseLayerEvidence(profile ProfileVersion, measurements []byte) (*LayerEvidence, error) {
	if !profile.trustedFirmware() {
		return nil, &errs.Detail{Err: ErrEATProfileClaims, Detail: "the layer evidence is read only under a trusted-firmware profile revision"}
	}
	coswid, err := measurementsCoSWID(measurements)
	if err != nil {
		return nil, err
	}
	if err := producerFields(coswid); err != nil {
		return nil, err
	}
	if err := tfwProducer(coswid); err != nil {
		return nil, err
	}
	var tagVersion int64
	if err := measurementsDecMode.Unmarshal(coswid[coswidTagVersion], &tagVersion); err != nil {
		return nil, measurementsShapeError("the tag-version is not a 64-bit integer", err)
	}
	files, err := evidenceFiles(coswid, profile)
	if err != nil {
		return nil, err
	}
	evidence := &LayerEvidence{TagID: bytes.Clone(coswid[coswidTagID]), TagVersion: tagVersion}
	last := -1
	for _, raw := range files {
		layer, err := evidenceLayer(raw)
		if err != nil {
			return nil, err
		}
		for _, seen := range evidence.Layers {
			if seen.FsName == layer.FsName {
				return nil, &errs.Detail{Err: ErrDuplicateLayer, Detail: "fs-name " + strconv.Quote(layer.FsName)}
			}
		}
		position := slices.Index(tfwLayerNames, layer.FsName)
		if position < last {
			return nil, measurementsShapeError("the layer "+strconv.Quote(layer.FsName)+" is out of the profile's order", nil)
		}
		last = position
		evidence.Layers = append(evidence.Layers, layer)
	}
	return evidence, nil
}

// tfwProducer checks the profile's fixed producer values: software-name and
// entity-name "tfw", and the one role tag-creator.
func tfwProducer(coswid map[int64]cbor.RawMessage) error {
	var name string
	if err := measurementsDecMode.Unmarshal(coswid[coswidSoftwareName], &name); err != nil || name != tfwName {
		return measurementsShapeError("the software-name is not \""+tfwName+"\"", err)
	}
	var entity map[int64]cbor.RawMessage
	if err := measurementsDecMode.Unmarshal(coswid[coswidEntity], &entity); err != nil {
		return measurementsShapeError("the entity is not one entity-entry", err)
	}
	var entityName string
	if err := measurementsDecMode.Unmarshal(entity[coswidEntityName], &entityName); err != nil || entityName != tfwName {
		return measurementsShapeError("the entity-name is not \""+tfwName+"\"", err)
	}
	var role uint64
	if err := measurementsDecMode.Unmarshal(entity[coswidRole], &role); err != nil || role != coswidRoleTagCreator {
		return measurementsShapeError("the entity's role is not tag-creator alone", err)
	}
	return nil
}

// evidenceFiles returns the evidence's file-entries under the rule of the
// profile revision (§6). Revision .102.1 sends a list of one or more
// ([+ file-entry]) and refuses a bare file-entry; revision .102.2 follows RFC
// 9393's one-or-more rule (file-entry / [2* file-entry]) and refuses a list
// of one. Either way a claims set has one encoding under its revision.
func evidenceFiles(coswid map[int64]cbor.RawMessage, profile ProfileVersion) ([]cbor.RawMessage, error) {
	rawEvidence, present := coswid[coswidEvidence]
	if !present {
		return nil, measurementsShapeError("the payload is not an evidence CoSWID", nil)
	}
	var evidence map[int64]cbor.RawMessage
	if err := measurementsDecMode.Unmarshal(rawEvidence, &evidence); err != nil {
		return nil, measurementsShapeError("the evidence is not a map", err)
	}
	if err := onlyFields(evidence, "the evidence", coswidFile); err != nil {
		return nil, err
	}
	rawFiles := evidence[coswidFile]
	if len(rawFiles) == 0 {
		return nil, measurementsShapeError("the evidence holds no file", nil)
	}
	switch rawFiles[0] >> cborMajorTypeShift {
	case cborMajorTypeMap:
		if profile == ProfileTrustedFirmware {
			return nil, measurementsShapeError("the evidence's file is a bare file-entry, and profile .102.1 sends a list", nil)
		}
		return []cbor.RawMessage{rawFiles}, nil
	case cborMajorTypeArray:
	default:
		return nil, measurementsShapeError("the evidence's files are neither a file-entry nor a list", nil)
	}
	var files []cbor.RawMessage
	if err := measurementsDecMode.Unmarshal(rawFiles, &files); err != nil {
		return nil, measurementsShapeError("the evidence's files are not a list of file-entries", err)
	}
	switch len(files) {
	case 0:
		return nil, measurementsShapeError("the evidence holds no file", nil)
	case 1:
		if profile == ProfileTrustedFirmware2 {
			return nil, measurementsShapeError("the evidence's one file is a list, and profile .102.2 sends a bare file-entry", nil)
		}
	}
	return files, nil
}

// evidenceLayer reads one file-entry: a sha-256 hash-entry and a profile
// fs-name.
func evidenceLayer(raw cbor.RawMessage) (Layer, error) {
	var file map[int64]cbor.RawMessage
	if err := measurementsDecMode.Unmarshal(raw, &file); err != nil {
		return Layer{}, measurementsShapeError("a file-entry is not a map", err)
	}
	if err := onlyFields(file, "a file-entry", coswidFsName, coswidHash); err != nil {
		return Layer{}, err
	}
	var name string
	if err := measurementsDecMode.Unmarshal(file[coswidFsName], &name); err != nil {
		return Layer{}, measurementsShapeError("a file-entry's fs-name is missing or not text", err)
	}
	if !slices.Contains(tfwLayerNames, name) {
		return Layer{}, measurementsShapeError("the fs-name "+strconv.Quote(name)+" is not one of "+strings.Join(tfwLayerNames, ", "), nil)
	}
	rawHash, present := file[coswidHash]
	if !present {
		return Layer{}, measurementsShapeError("the layer "+strconv.Quote(name)+" has no hash", nil)
	}
	hash, err := decodeHashEntry(rawHash, "the layer "+strconv.Quote(name)+"'s hash")
	if err != nil {
		return Layer{}, err
	}
	if hash.Algorithm != hashAlgSHA256 {
		return Layer{}, measurementsShapeError("the layer "+strconv.Quote(name)+"'s hash algorithm is not sha-256", nil)
	}
	if len(hash.Value) != sha256.Size {
		return Layer{}, measurementsShapeError("the layer "+strconv.Quote(name)+"'s digest is "+strconv.Itoa(len(hash.Value))+" bytes, not 32", nil)
	}
	return Layer{FsName: name, Algorithm: hashAlgSHA256, Digest: hash.Value}, nil
}

// LayerReference is an image's reference CoSWID together with the model it
// is authorized for: the (oemid, hwmodel) pair (§3) whose devices may run the
// image. The caller builds it only from references whose signer it trusts for
// that model, and hands AppraiseModelLayers those of the model the device is
// registered as; the tag-id alone is the producer's and never selects a model.
type LayerReference struct {
	// OEMID and HWModel are the model the reference is authorized for,
	// compared with the evidence's claims as values and bytes.
	OEMID   OEMID
	HWModel []byte
	// Tag is the image's reference CoSWID.
	Tag refvalue.SoftwareTag
}

// AppraiseModelLayers appraises a trusted-firmware claims set's layers
// against references, the references of the one model the device is bound
// to by something other than its own claims: the (oemid, hwmodel) its
// provisioning record names (§4.4). The caller selects them from the
// registered device, never from the evidence, so the device's claim cannot
// choose which model's references authorize its firmware: references naming
// more than one model are ErrMalformedLayerReference, and a claims set whose
// (oemid, hwmodel) is not that model is ErrLayerReferenceNotFound, whatever
// tag-id it carries (§7 step 1). With no reference it is
// ErrLayerReferenceNotFound; the rest is AppraiseLayers.
func AppraiseModelLayers(claims *ClaimsSetTrustedFirmware, references []LayerReference) error {
	if claims == nil {
		return ErrNilClaimsSet
	}
	if len(references) == 0 {
		return &errs.Detail{Err: ErrLayerReferenceNotFound, Detail: "no reference is given for the device's model"}
	}
	bound := references[0]
	scoped := make([]refvalue.SoftwareTag, 0, len(references))
	for _, reference := range references {
		if !reference.OEMID.equal(bound.OEMID) || !bytes.Equal(reference.HWModel, bound.HWModel) {
			return &errs.Detail{Err: ErrMalformedLayerReference, Detail: "the references name more than one model: give only those of the model the device is registered as"}
		}
		scoped = append(scoped, reference.Tag)
	}
	if !bound.OEMID.equal(claims.OEMID) || !bytes.Equal(bound.HWModel, claims.HWModel) {
		return &errs.Detail{
			Err: ErrLayerReferenceNotFound,
			Detail: "the device reports oemid " + claims.OEMID.String() + ", hwmodel " + hex.EncodeToString(claims.HWModel) +
				", and is bound to oemid " + bound.OEMID.String() + ", hwmodel " + hex.EncodeToString(bound.HWModel),
		}
	}
	return AppraiseLayers(claims.Measurements, scoped)
}

// equal reports whether two OEM IDs are the same: the same form and value.
func (o OEMID) equal(other OEMID) bool {
	if (o.Random != nil) != (other.Random != nil) {
		return false
	}
	if o.Random != nil {
		return bytes.Equal(o.Random, other.Random)
	}
	return o.PEN == other.PEN
}

// AppraiseLayers appraises the evidence's layers against the image's
// reference values (§7 steps 2 to 4). The references must already be the
// ones authorized for the authenticated model: AppraiseModelLayers scopes
// them, and Verify calls it. Among them it takes the one reference CoSWID
// whose tag-id equals the evidence's; its tag-version must be the
// evidence's, its fs-names exactly the evidence's, and each layer must match
// its reference's algorithm and digest. An all-zero digest never
// matches: in the evidence it fails its layer (ErrLayerMismatch), and in a
// reference it makes the reference malformed (ErrMalformedLayerReference).
func AppraiseLayers(evidence *LayerEvidence, references []refvalue.SoftwareTag) error {
	if evidence == nil {
		return &errs.Detail{Err: ErrMeasurementsShape, Detail: "there is no layer evidence to appraise"}
	}
	var reference *refvalue.SoftwareTag
	for i := range references {
		if !bytes.Equal(references[i].TagID, evidence.TagID) {
			continue
		}
		if reference != nil {
			return &errs.Detail{Err: ErrMalformedLayerReference, Detail: "two references have the evidence's tag-id"}
		}
		reference = &references[i]
	}
	if reference == nil {
		return &errs.Detail{Err: ErrLayerReferenceNotFound, Detail: "tag-id " + hex.EncodeToString(evidence.TagID)}
	}
	// A manifest entry with no file of its own, such as a CoSWID whose files
	// are nested in a directory, lists the tag-id and is not a reference.
	if len(reference.Files) == 0 {
		return &errs.Detail{Err: ErrLayerReferenceNotFound, Detail: "tag-id " + hex.EncodeToString(evidence.TagID) + " names a manifest entry with no files"}
	}
	// The evidence carries the reference's tag-version (§6): the same tag-id
	// at another version is another release of the image.
	if int64(reference.TagVersion) != evidence.TagVersion {
		return &errs.Detail{
			Err:    ErrLayerMismatch,
			Detail: "the evidence's tag-version is " + strconv.FormatInt(evidence.TagVersion, 10) + ", and the reference's " + strconv.Itoa(reference.TagVersion),
		}
	}

	want := make(map[string]refvalue.Digest, len(reference.Files))
	for _, file := range reference.Files {
		if _, seen := want[file.FsName]; seen {
			return &errs.Detail{Err: ErrMalformedLayerReference, Detail: "the reference names fs-name " + strconv.Quote(file.FsName) + " twice"}
		}
		if len(file.Digest.Value) == 0 {
			return &errs.Detail{Err: ErrMalformedLayerReference, Detail: "the reference's " + strconv.Quote(file.FsName) + " has no digest"}
		}
		if isZeroDigest(file.Digest.Value) {
			return &errs.Detail{Err: ErrMalformedLayerReference, Detail: "the reference's " + strconv.Quote(file.FsName) + " digest is all zero"}
		}
		want[file.FsName] = file.Digest
	}

	// Each reference name is matched once: a layer sent twice cannot stand
	// in for one the evidence lacks.
	sameSet := len(want) == len(evidence.Layers)
	matched := make(map[string]bool, len(want))
	for _, layer := range evidence.Layers {
		if _, present := want[layer.FsName]; !present || matched[layer.FsName] {
			sameSet = false
		}
		matched[layer.FsName] = true
	}
	if !sameSet {
		return &errs.Detail{Err: ErrLayerSetMismatch, Detail: "evidence " + layerNames(evidence.Layers) + ", reference " + fileNames(reference.Files)}
	}

	for _, layer := range evidence.Layers {
		digest := want[layer.FsName]
		if isZeroDigest(layer.Digest) {
			return &errs.Detail{Err: ErrLayerMismatch, Detail: "the layer " + strconv.Quote(layer.FsName) + " sent the all-zero digest: its measurement is missing"}
		}
		if digest.Algorithm != layer.Algorithm || subtle.ConstantTimeCompare(digest.Value, layer.Digest) != 1 {
			return &errs.Detail{Err: ErrLayerMismatch, Detail: "the layer " + strconv.Quote(layer.FsName)}
		}
	}
	return nil
}

// isZeroDigest reports whether every byte of a digest is zero.
func isZeroDigest(digest []byte) bool {
	for _, b := range digest {
		if b != 0 {
			return false
		}
	}
	return true
}

func layerNames(layers []Layer) string {
	names := make([]string, 0, len(layers))
	for _, layer := range layers {
		names = append(names, layer.FsName)
	}
	return "[" + strings.Join(names, ", ") + "]"
}

func fileNames(files []refvalue.SoftwareFile) string {
	names := make([]string, 0, len(files))
	for _, file := range files {
		names = append(names, file.FsName)
	}
	return "[" + strings.Join(names, ", ") + "]"
}

// verifyProfileClaims checks a claims set that carries eat_profile or
// submods by the rules its profile chooses. A set naming an OID is read by
// the trusted-firmware rules: the leaf must carry a P-256 key and be signed
// with ecdsa-with-SHA256 (§5, §6.3.7) and the claims set's encoding in the
// leaf must be core deterministic (§6.3.4); its layers are left to the
// caller's appraisal (AppraiseModelLayers, which Verify runs when
// VerifyOptions.LayerReferences is set). Every other set is read by
// VerifyClaimsSetV2 exactly as before.
func verifyProfileClaims(leaf *x509.Certificate, claims *ClaimsSet, opts *VerifyOptions) (*ClaimsSetV2, *ClaimsSetTrustedFirmware, error) {
	if !isOIDProfile(claims) {
		claimsV2, err := VerifyClaimsSetV2(claims, opts.SecurityEventRecord)
		return claimsV2, nil, err
	}
	claimsTFW, err := VerifyClaimsSetTrustedFirmware(claims, opts.SecurityEventRecord)
	if err != nil {
		return nil, nil, err
	}
	if err := verifyDeviceKey(leaf); err != nil {
		return nil, nil, err
	}
	if err := verifyDeviceSignature(leaf); err != nil {
		return nil, nil, err
	}
	uccs, err := uccsBytesFromCertificate(leaf)
	if err != nil {
		return nil, nil, err
	}
	if err := deterministicClaim(uccs, "the claims set"); err != nil {
		return nil, nil, err
	}
	return nil, claimsTFW, nil
}

// deterministicClaim refuses data that is not one CBOR item in core
// deterministic encoding (RFC 8949 §4.2.1), the only encoding the profile
// accepts (§5, §6.3.4). Tags are read here so the check sees the claim
// as sent; checkClaimTags refuses them.
func deterministicClaim(data []byte, what string) error {
	var decoded any
	if err := profileDecMode.Unmarshal(data, &decoded); err != nil {
		return &errs.Joined{Lead: ErrMalformedClaimsSet, Detail: what + " is not one CBOR item", Cause: err}
	}
	encoded, err := uccsEncMode.Marshal(decoded)
	if err != nil {
		return &errs.Joined{Lead: ErrMalformedClaimsSet, Detail: what + " does not re-encode", Cause: err}
	}
	if !bytes.Equal(encoded, data) {
		return &errs.Detail{Err: ErrMalformedClaimsSet, Detail: what + " is not in core deterministic encoding"}
	}
	return nil
}
