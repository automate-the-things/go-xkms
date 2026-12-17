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

// OIDEATProfileTrustedFirmware is the trusted-firmware EAT profile's
// identifier, the first EAT profile in go-xkms's private arc (.102).
var OIDEATProfileTrustedFirmware = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 29377, 102, 1}

// profileTrustedFirmwareContent is the OID's DER content bytes, which a
// device sends in eat_profile as an untagged CBOR byte string (RFC 9711
// §7.2.1, RFC 9090).
var profileTrustedFirmwareContent = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x01}

const (
	// cborTagOID is RFC 9090's tag for an OID. A device never sends it, and
	// the Verifier reads the same content bytes under it (§1).
	cborTagOID = 111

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

// profileDecMode reads a tagged eat_profile. It is uccsDecMode with tags
// allowed, used only to read the tag number before the content is decoded
// under uccsDecMode.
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
	// ProfileTrustedFirmware is the trusted-firmware EAT profile,
	// eat_profile OIDEATProfileTrustedFirmware.
	ProfileTrustedFirmware ProfileVersion = 3
)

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
		var tag cbor.RawTag
		if err := profileDecMode.Unmarshal(raw, &tag); err != nil {
			return 0, &errs.Joined{Lead: ErrMalformedEatProfile, Detail: "the tagged eat_profile could not be decoded", Cause: err}
		}
		if tag.Number != cborTagOID {
			return 0, &errs.Detail{
				Err:    ErrMalformedEatProfile,
				Detail: "eat_profile carries CBOR tag " + strconv.FormatUint(tag.Number, 10) + ", and only tag 111 on an OID is read",
			}
		}
		return profileFromOID(tag.Content)
	default:
		return 0, &errs.Detail{Err: ErrMalformedEatProfile, Detail: "eat_profile is neither a text URI nor an OID"}
	}
}

// profileFromOID reads an eat_profile OID, a byte string of DER content
// bytes.
func profileFromOID(raw []byte) (ProfileVersion, error) {
	if len(raw) == 0 || raw[0]>>cborMajorTypeShift != cborMajorTypeByteString {
		return 0, &errs.Detail{Err: ErrMalformedEatProfile, Detail: "the OID in eat_profile is not a byte string"}
	}
	var content []byte
	if err := uccsDecMode.Unmarshal(raw, &content); err != nil {
		return 0, &errs.Joined{Lead: ErrMalformedEatProfile, Detail: "the OID in eat_profile could not be decoded", Cause: err}
	}
	if bytes.Equal(content, profileTrustedFirmwareContent) {
		return ProfileTrustedFirmware, nil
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
	// Profile is OIDEATProfileTrustedFirmware.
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
// (ErrMalformedClaimsSet). The nonce must be 32 bytes, the UEID 7 to 33 bytes
// (ErrMalformedUeid), oemid a PEN or a random 16-byte OEM ID, hwmodel 3 bytes,
// and measurements one evidence CoSWID of the profile's layers
// (ParseLayerEvidence). A security-event record given for a set without 266
// is ErrMalformedSubmods: the record has no digest to be held to.
//
// Like VerifyClaimsSetV2 it does not authenticate the set: the caller reads
// it only from an anchored leaf, as Verify does.
func VerifyClaimsSetTrustedFirmware(claims *ClaimsSet, securityEventRecord []byte) (*ClaimsSetTrustedFirmware, error) {
	if claims == nil {
		return nil, ErrNilClaimsSet
	}
	version, err := ClaimsSetProfile(claims)
	if err != nil {
		return nil, err
	}
	if version != ProfileTrustedFirmware {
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

	for key, value := range claims.Other {
		if err := deterministicClaim(value, "claim "+strconv.FormatInt(key, 10)); err != nil {
			return nil, err
		}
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
	layers, err := ParseLayerEvidence(claims.Other[ClaimMeasurements])
	if err != nil {
		return nil, err
	}
	result := &ClaimsSetTrustedFirmware{
		Profile:      slices.Clone(OIDEATProfileTrustedFirmware),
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
// {entity-name "tfw", role tag-creator} and evidence {file: [+ file-entry]}.
// Each file-entry is a hash [1, 32-byte digest] and one of the profile's
// fs-names, each at most once (ErrDuplicateLayer) and in the order of §2. A
// claim that is not this shape is ErrMeasurementsShape.
func ParseLayerEvidence(measurements []byte) (*LayerEvidence, error) {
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
	files, err := evidenceFiles(coswid)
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

// evidenceFiles returns the evidence's file-entries, a list of one or more
// (§6: file [ + file-entry ]). A bare file-entry, the version-1 and
// version-2 shape, is refused.
func evidenceFiles(coswid map[int64]cbor.RawMessage) ([]cbor.RawMessage, error) {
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
	if rawFiles[0]>>cborMajorTypeShift != cborMajorTypeArray {
		return nil, measurementsShapeError("the evidence's files are not a list: the profile sends [ + file-entry ]", nil)
	}
	var files []cbor.RawMessage
	if err := measurementsDecMode.Unmarshal(rawFiles, &files); err != nil {
		return nil, measurementsShapeError("the evidence's files are neither a list nor a file-entry", err)
	}
	if len(files) == 0 {
		return nil, measurementsShapeError("the evidence holds no file", nil)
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

// AppraiseLayers appraises the evidence's layers against the image's
// reference values (§7): the one reference CoSWID whose tag-id equals the
// evidence's, whose tag-version must be the evidence's (§6, else
// ErrLayerMismatch), whose fs-names must be exactly the evidence's, each
// matched by one layer (else ErrLayerSetMismatch), each layer
// matching its reference's algorithm and digest. An all-zero digest never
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
	if int64(reference.TagVersion) != evidence.TagVersion {
		return &errs.Detail{
			Err: ErrLayerMismatch,
			Detail: "the evidence names tag-version " + strconv.FormatInt(evidence.TagVersion, 10) +
				" and the reference is tag-version " + strconv.Itoa(reference.TagVersion),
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
// the trusted-firmware rules: the leaf must be signed with ecdsa-with-SHA256
// (§5, §6.3.7), the claims set's encoding in the leaf must be core
// deterministic (§6.3.4), and its layers are appraised against references,
// which must hold the image's reference (§7): none is
// ErrLayerReferenceNotFound. Every other set is read by VerifyClaimsSetV2
// exactly as before.
func verifyProfileClaims(leaf *x509.Certificate, claims *ClaimsSet, securityEventRecord []byte, references []refvalue.SoftwareTag) (*ClaimsSetV2, *ClaimsSetTrustedFirmware, error) {
	if !isOIDProfile(claims) {
		claimsV2, err := VerifyClaimsSetV2(claims, securityEventRecord)
		return claimsV2, nil, err
	}
	claimsTFW, err := VerifyClaimsSetTrustedFirmware(claims, securityEventRecord)
	if err != nil {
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
	if err := AppraiseLayers(claimsTFW.Measurements, references); err != nil {
		return nil, nil, err
	}
	return nil, claimsTFW, nil
}

// VerifyLeafProfileClaims reads the claims set of an anchored leaf and, when
// it carries eat_profile or submods, checks it by the rules its profile
// chooses, as Verify does: a version-2 set with VerifyClaimsSetV2, a
// trusted-firmware set with VerifyClaimsSetTrustedFirmware, the leaf's
// signature algorithm, the set's deterministic encoding and AppraiseLayers
// against references. A version-1 set yields nil results. A leaf with no
// claims set is ErrUccsEvidenceNotFound.
//
// It does not anchor the leaf: the caller has verified it to a trust anchor
// or to the key it holds for the leaf's issuer.
func VerifyLeafProfileClaims(leaf *x509.Certificate, securityEventRecord []byte, references []refvalue.SoftwareTag) (*ClaimsSetV2, *ClaimsSetTrustedFirmware, error) {
	if leaf == nil {
		return nil, nil, ErrNilCertificate
	}
	claims, err := UccsFromCertificate(leaf)
	if err != nil {
		return nil, nil, err
	}
	if !IsClaimsSetV2(claims) {
		return nil, nil, nil
	}
	return verifyProfileClaims(leaf, claims, securityEventRecord, references)
}

// deterministicClaim refuses data that is not one CBOR item in core
// deterministic encoding (RFC 8949 §4.2.1), the only encoding the profile
// accepts (§5, §6.3.4). Tags are read so the tagged eat_profile re-encodes as
// sent.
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
