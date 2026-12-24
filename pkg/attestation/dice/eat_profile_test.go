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
	"encoding/asn1"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// tfwProfileClaim is the eat_profile claim value of the trusted-firmware EAT
// profile's current revision, .102.2, exactly as
// docs/dice-device-identity/eat-profile.md §1 gives it: the OID's DER content
// bytes as an untagged CBOR byte string.
var tfwProfileClaim = []byte{0x4A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x02}

// tfwProfileClaim1 is the eat_profile claim value of the profile's first
// revision, .102.1, whose evidence files are always a list.
var tfwProfileClaim1 = []byte{0x4A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x01}

// tfwTagID is the image's CoSWID tag-id, a 16-byte UUID.
var tfwTagID = []byte{
	0x5a, 0x1d, 0x2c, 0x3b, 0x4e, 0x5f, 0x40, 0x61,
	0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0xf9,
}

// tfwLayerDigest is a layer's 32-byte digest, distinct per seed.
func tfwLayerDigest(seed byte) []byte {
	return bytes.Repeat([]byte{seed}, 32)
}

// tfwLayer is one file-entry: hash [alg, digest] and fs-name.
func tfwLayer(name string, alg int, digest []byte) map[int64]any {
	return map[int64]any{7: []any{alg, digest}, 24: name}
}

// tfwLayers is the recommended three-layer layout, boot, fw and app.
func tfwLayers() []any {
	return []any{
		tfwLayer("boot", 1, tfwLayerDigest(0x11)),
		tfwLayer("fw", 1, tfwLayerDigest(0x22)),
		tfwLayer("app", 1, tfwLayerDigest(0x33)),
	}
}

// tfwProfileCoswid is the evidence CoSWID of §6 holding the given files.
func tfwProfileCoswid(files any) map[int64]any {
	return map[int64]any{
		0:  tfwTagID,
		1:  "tfw",
		2:  map[int64]any{31: "tfw", 33: 1},
		3:  map[int64]any{17: files},
		12: 0,
	}
}

// tfwProfileOther is a conforming claims set beside the nonce: ueid, a PEN
// oemid, the nucleo-h563zi TrustZone hwmodel, the profile OID and the
// three-layer measurements.
func tfwProfileOther(t *testing.T) map[int64][]byte {
	t.Helper()
	return map[int64][]byte{
		ClaimUeid:         ueidClaim(testUeid),
		ClaimOemid:        coreCBOR(t, 29377),
		ClaimHwmodel:      coreCBOR(t, []byte{0x00, 0x0C, 0x04}),
		ClaimEatProfile:   tfwProfileClaim,
		ClaimMeasurements: measurementsClaim(t, tfwProfileCoswid(tfwLayers())),
	}
}

// tfwProfileClaims is the conforming claims set with one claim replaced
// (a nil value removes it).
func tfwProfileClaims(t *testing.T, key int64, value []byte) *ClaimsSet {
	t.Helper()
	other := tfwProfileOther(t)
	if value == nil {
		delete(other, key)
	} else {
		other[key] = value
	}
	return &ClaimsSet{Nonce: v2Nonce(), Other: other}
}

// tfwReference is a reference CoSWID payload tag (§7) for the image, decoded
// through refvalue as a CoRIM would carry it.
func tfwReference(t *testing.T, tagID []byte, files any) refvalue.SoftwareTag {
	t.Helper()
	body := coreCBOR(t, map[int64]any{
		0:  tagID,
		1:  "tfw",
		2:  map[int64]any{31: "tfw", 33: 1},
		6:  map[int64]any{17: files},
		12: 0,
	})
	tag, err := refvalue.SoftwareTagFromCoSWID(body)
	require.NoError(t, err)
	return tag
}

// tfwModelReference authorizes a reference for tfwProfileOther's model:
// oemid PEN 29377, hwmodel 00 0C 04.
func tfwModelReference(tag refvalue.SoftwareTag) LayerReference {
	return LayerReference{OEMID: OEMID{PEN: 29377}, HWModel: []byte{0x00, 0x0C, 0x04}, Tag: tag}
}

// tfwEvidence parses the measurements of the conforming set with the given
// evidence files.
func tfwEvidence(t *testing.T, files any) *LayerEvidence {
	t.Helper()
	evidence, err := ParseLayerEvidence(ProfileTrustedFirmware2, measurementsClaim(t, tfwProfileCoswid(files)))
	require.NoError(t, err)
	return evidence
}

func TestEATProfile_VersionChosenByProfile(t *testing.T) {
	v1 := &ClaimsSet{Nonce: v2Nonce(), Other: map[int64][]byte{
		ClaimUeid:         ueidClaim(testUeid),
		ClaimMeasurements: measurementsClaim(t, tfwCoswid(t)),
	}}
	v2 := &ClaimsSet{Nonce: v2Nonce(), Other: v2GoodOther(t, v2Record(t))}
	tfw := &ClaimsSet{Nonce: v2Nonce(), Other: tfwProfileOther(t)}

	for name, tc := range map[string]struct {
		claims *ClaimsSet
		want   ProfileVersion
	}{
		"no eat_profile is version 1":         {v1, ProfileVersion1},
		"the uccs/2 URL is version 2":         {v2, ProfileVersion2},
		"the OID is the trusted-firmware set": {tfw, ProfileTrustedFirmware2},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ClaimsSetProfile(tc.claims)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("the OID under tag 111 is refused: one encoding per revision", func(t *testing.T) {
		_, err := profileFromClaim(append([]byte{0xD8, 0x6F}, tfwProfileClaim...))
		require.ErrorIs(t, err, ErrMalformedEatProfile)
	})

	t.Run("Verify reads each version by its own rules", func(t *testing.T) {
		chain := v2Chain(t, tfwProfileOther(t))
		opts := v2Options(chain)
		opts.LayerReferences = tfwImageReference(t)
		evidence, err := Verify(chain.certs(), opts)
		require.NoError(t, err)
		assert.Nil(t, evidence.ClaimsV2)
		require.NotNil(t, evidence.ClaimsTrustedFirmware)
		got := evidence.ClaimsTrustedFirmware
		assert.Equal(t, OIDEATProfileTrustedFirmware2, got.Profile)
		assert.Equal(t, testUeid, got.Ueid)
		assert.Equal(t, uint64(29377), got.OEMID.PEN)
		assert.Nil(t, got.OEMID.Random)
		assert.Equal(t, "29377", got.OEMID.String())
		assert.Equal(t, []byte{0x00, 0x0C, 0x04}, got.HWModel)
		require.NotNil(t, got.Measurements)
		assert.Equal(t, coreCBOR(t, tfwTagID), got.Measurements.TagID)
		names := make([]string, 0, len(got.Measurements.Layers))
		for _, layer := range got.Measurements.Layers {
			names = append(names, layer.FsName)
		}
		assert.Equal(t, []string{"boot", "fw", "app"}, names)

		v2chain := v2Chain(t, v2GoodOther(t, v2Record(t)))
		evidence, err = Verify(v2chain.certs(), v2Options(v2chain))
		require.NoError(t, err)
		assert.NotNil(t, evidence.ClaimsV2)
		assert.Nil(t, evidence.ClaimsTrustedFirmware)
	})

	t.Run("the trusted-firmware set is read only from an anchored chain", func(t *testing.T) {
		chain := v2Chain(t, tfwProfileOther(t))
		options := v2Options(chain)
		options.TrustedRoots = nil
		_, err := Verify(chain.certs(), options)
		assert.ErrorIs(t, err, ErrClaimsSetV2Unanchored)
	})
}

func TestEATProfile_UnknownProfileRefused(t *testing.T) {
	nextOID := append(append([]byte(nil), tfwProfileClaim[:len(tfwProfileClaim)-1]...), 0x03)
	for name, tc := range map[string]struct {
		profile []byte
		want    error
	}{
		"another URL":           {coreCBOR(t, "urn:example:another-profile"), ErrUnknownEatProfile},
		"the next OID, .102.3":  {nextOID, ErrUnknownEatProfile},
		"an empty byte string":  {coreCBOR(t, []byte{}), ErrUnknownEatProfile},
		"an integer":            {coreCBOR(t, 1), ErrMalformedEatProfile},
		"a map":                 {coreCBOR(t, map[int]int{1: 1}), ErrMalformedEatProfile},
		"another tag on an OID": {append([]byte{0xD8, 0x70}, tfwProfileClaim...), ErrMalformedEatProfile},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ClaimsSetProfile(tfwProfileClaims(t, ClaimEatProfile, tc.profile))
			assert.ErrorIs(t, err, tc.want)
		})
	}

	t.Run("Verify refuses the next OID", func(t *testing.T) {
		other := tfwProfileOther(t)
		other[ClaimEatProfile] = nextOID
		chain := v2Chain(t, other)
		_, err := Verify(chain.certs(), v2Options(chain))
		assert.ErrorIs(t, err, ErrUnknownEatProfile)
	})
}

func TestEATProfile_ClaimSetExact(t *testing.T) {
	record := v2Record(t)
	submods := v2Submods(t, map[string][]byte{SubmodSecurityEvent: v2Digest(t, record)})

	t.Run("the conforming set", func(t *testing.T) {
		got, err := VerifyClaimsSetTrustedFirmware(&ClaimsSet{Nonce: v2Nonce(), Other: tfwProfileOther(t)}, nil)
		require.NoError(t, err)
		assert.Nil(t, got.SecurityEventDigest)
	})

	t.Run("submods is allowed for the security-event record", func(t *testing.T) {
		got, err := VerifyClaimsSetTrustedFirmware(tfwProfileClaims(t, ClaimSubmods, submods), record)
		require.NoError(t, err)
		assert.Equal(t, v2Digest(t, record), got.SecurityEventDigest)
		assert.NotNil(t, got.SecurityEvent)
	})

	t.Run("a random 16-byte oemid", func(t *testing.T) {
		random := bytes.Repeat([]byte{0xAB}, 16)
		got, err := VerifyClaimsSetTrustedFirmware(tfwProfileClaims(t, ClaimOemid, coreCBOR(t, random)), nil)
		require.NoError(t, err)
		assert.Equal(t, random, got.OEMID.Random)
		assert.Equal(t, "abababababababababababababababab", got.OEMID.String())
	})

	for _, key := range []int64{ClaimUeid, ClaimOemid, ClaimHwmodel, ClaimMeasurements} {
		t.Run("missing claim "+itoa(key), func(t *testing.T) {
			_, err := VerifyClaimsSetTrustedFirmware(tfwProfileClaims(t, key, nil), nil)
			assert.ErrorIs(t, err, ErrEATProfileClaims)
		})
	}
	for _, key := range []int64{1, 257, 260, 261, 267, -71765} {
		t.Run("extra claim "+itoa(key), func(t *testing.T) {
			_, err := VerifyClaimsSetTrustedFirmware(tfwProfileClaims(t, key, coreCBOR(t, 0)), nil)
			assert.ErrorIs(t, err, ErrEATProfileClaims)
		})
	}

	for name, tc := range map[string]struct {
		key   int64
		value []byte
		want  error
	}{
		"oemid of 15 bytes":     {ClaimOemid, coreCBOR(t, bytes.Repeat([]byte{1}, 15)), ErrMalformedOemid},
		"oemid as text":         {ClaimOemid, coreCBOR(t, "29377"), ErrMalformedOemid},
		"oemid negative":        {ClaimOemid, coreCBOR(t, -1), ErrMalformedOemid},
		"hwmodel of 2 bytes":    {ClaimHwmodel, coreCBOR(t, []byte{0x00, 0x0C}), ErrMalformedHwmodel},
		"hwmodel of 4 bytes":    {ClaimHwmodel, coreCBOR(t, []byte{0x00, 0x0C, 0x04, 0x00}), ErrMalformedHwmodel},
		"hwmodel as text":       {ClaimHwmodel, coreCBOR(t, "000c04"), ErrMalformedHwmodel},
		"ueid as text":          {ClaimUeid, coreCBOR(t, "ueid"), ErrMalformedUeid},
		"unknown submodule":     {ClaimSubmods, v2Submods(t, map[string][]byte{"a7": v2Digest(t, record)}), ErrUnknownSubmodule},
		"software-name not tfw": {ClaimMeasurements, measurementsClaim(t, withField(tfwProfileCoswid(tfwLayers()), 1, "other")), ErrMeasurementsShape},
		"extra CoSWID item":     {ClaimMeasurements, measurementsClaim(t, withField(tfwProfileCoswid(tfwLayers()), 13, "1.0")), ErrMeasurementsShape},
		"no files":              {ClaimMeasurements, measurementsClaim(t, tfwProfileCoswid([]any{})), ErrMeasurementsShape},
		"unknown fs-name":       {ClaimMeasurements, measurementsClaim(t, tfwProfileCoswid(tfwLayer("os", 1, tfwLayerDigest(1)))), ErrMeasurementsShape},
		"sha-384 digest":        {ClaimMeasurements, measurementsClaim(t, tfwProfileCoswid(tfwLayer("fw", 7, bytes.Repeat([]byte{1}, 48)))), ErrMeasurementsShape},
		"short digest":          {ClaimMeasurements, measurementsClaim(t, tfwProfileCoswid(tfwLayer("fw", 1, tfwLayerDigest(1)[:31]))), ErrMeasurementsShape},
		"layers out of order": {ClaimMeasurements, measurementsClaim(t, tfwProfileCoswid([]any{
			tfwLayer("app", 1, tfwLayerDigest(1)), tfwLayer("fw", 1, tfwLayerDigest(2)),
		})), ErrMeasurementsShape},
		"two measurements": {ClaimMeasurements, coreCBOR(t, []any{
			[]any{258, coreCBOR(t, tfwProfileCoswid(tfwLayers()))},
			[]any{258, coreCBOR(t, tfwProfileCoswid(tfwLayers()))},
		}), ErrMeasurementsShape},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyClaimsSetTrustedFirmware(tfwProfileClaims(t, tc.key, tc.value), nil)
			assert.ErrorIs(t, err, tc.want)
		})
	}

	t.Run("a nonce other than 32 bytes", func(t *testing.T) {
		claims := &ClaimsSet{Nonce: v2Nonce()[:16], Other: tfwProfileOther(t)}
		_, err := VerifyClaimsSetTrustedFirmware(claims, nil)
		assert.ErrorIs(t, err, ErrNonceClaimLength)
	})
}

func TestEATProfile_LayersMatchReference(t *testing.T) {
	evidence := tfwEvidence(t, tfwLayers())
	reference := tfwReference(t, tfwTagID, tfwLayers())
	other := tfwReference(t, bytes.Repeat([]byte{0x01}, 16), tfwLayers())

	t.Run("the image's reference", func(t *testing.T) {
		require.NoError(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{other, reference}))
	})

	t.Run("no reference with the tag-id", func(t *testing.T) {
		assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{other}), ErrLayerReferenceNotFound)
		assert.ErrorIs(t, AppraiseLayers(evidence, nil), ErrLayerReferenceNotFound)
	})

	t.Run("a digest differs", func(t *testing.T) {
		changed := tfwReference(t, tfwTagID, []any{
			tfwLayer("boot", 1, tfwLayerDigest(0x11)),
			tfwLayer("fw", 1, tfwLayerDigest(0x23)),
			tfwLayer("app", 1, tfwLayerDigest(0x33)),
		})
		assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{changed}), ErrLayerMismatch)
	})

	t.Run("the algorithm differs", func(t *testing.T) {
		changed := tfwReference(t, tfwTagID, []any{
			tfwLayer("boot", 1, tfwLayerDigest(0x11)),
			tfwLayer("fw", 7, bytes.Repeat([]byte{0x22}, 48)),
			tfwLayer("app", 1, tfwLayerDigest(0x33)),
		})
		assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{changed}), ErrLayerMismatch)
	})

	t.Run("Verify returns the layers it appraised", func(t *testing.T) {
		chain := v2Chain(t, tfwProfileOther(t))
		opts := v2Options(chain)
		opts.LayerReferences = []LayerReference{tfwModelReference(reference)}
		got, err := Verify(chain.certs(), opts)
		require.NoError(t, err)
		require.NotNil(t, got.ClaimsTrustedFirmware)
		require.NoError(t, AppraiseModelLayers(got.ClaimsTrustedFirmware, []LayerReference{tfwModelReference(reference)}))
		assert.ErrorIs(t, AppraiseModelLayers(got.ClaimsTrustedFirmware, []LayerReference{tfwModelReference(other)}), ErrLayerReferenceNotFound)
	})

	t.Run("Verify appraises the layers when the caller gives the model's references", func(t *testing.T) {
		chain := v2Chain(t, tfwProfileOther(t))
		opts := v2Options(chain)
		opts.LayerReferences = []LayerReference{tfwModelReference(reference)}
		got, err := Verify(chain.certs(), opts)
		require.NoError(t, err)
		require.NotNil(t, got.ClaimsTrustedFirmware)

		opts = v2Options(chain)
		opts.LayerReferences = []LayerReference{tfwModelReference(other)}
		_, err = Verify(chain.certs(), opts)
		assert.ErrorIs(t, err, ErrLayerReferenceNotFound)
	})

	t.Run("Verify refuses a set without layers when the caller requires their appraisal", func(t *testing.T) {
		chain := v2Chain(t, nil)
		opts := v2Options(chain)
		opts.LayerReferences = []LayerReference{tfwModelReference(reference)}
		_, err := Verify(chain.certs(), opts)
		assert.ErrorIs(t, err, ErrLayerReferenceNotFound)
	})
}

// TestEATProfile_ReferenceScopedToModel pins §7 step 1: only the references
// authorized for the evidence's own (oemid, hwmodel) are candidates, so a
// reference with the evidence's tag-id approved for another model does not
// satisfy it.
func TestEATProfile_ReferenceScopedToModel(t *testing.T) {
	claims, err := VerifyClaimsSetTrustedFirmware(&ClaimsSet{Nonce: v2Nonce(), Other: tfwProfileOther(t)}, nil)
	require.NoError(t, err)
	reference := tfwReference(t, tfwTagID, tfwLayers())
	own := tfwModelReference(reference)

	t.Run("the model's own reference", func(t *testing.T) {
		require.NoError(t, AppraiseModelLayers(claims, []LayerReference{own}))
	})

	for name, other := range map[string]LayerReference{
		"another hwmodel":              {OEMID: own.OEMID, HWModel: []byte{0x00, 0x0E, 0x04}, Tag: reference},
		"the same board, another tier": {OEMID: own.OEMID, HWModel: []byte{0x00, 0x0C, 0x02}, Tag: reference},
		"another PEN":                  {OEMID: OEMID{PEN: 29378}, HWModel: own.HWModel, Tag: reference},
		"a random oemid":               {OEMID: OEMID{Random: bytes.Repeat([]byte{0xAB}, 16)}, HWModel: own.HWModel, Tag: reference},
	} {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, AppraiseModelLayers(claims, []LayerReference{other}), ErrLayerReferenceNotFound)
		})
	}

	t.Run("references for another model beside the own one are refused", func(t *testing.T) {
		stale := tfwReference(t, tfwTagID, []any{
			tfwLayer("boot", 1, tfwLayerDigest(0x11)),
			tfwLayer("fw", 1, tfwLayerDigest(0x22)),
			tfwLayer("app", 1, tfwLayerDigest(0x99)),
		})
		foreign := LayerReference{OEMID: own.OEMID, HWModel: []byte{0x00, 0x0E, 0x04}, Tag: stale}
		assert.ErrorIs(t, AppraiseModelLayers(claims, []LayerReference{foreign, own}), ErrMalformedLayerReference)
	})

	t.Run("by Verify", func(t *testing.T) {
		chain := v2Chain(t, tfwProfileOther(t))
		opts := v2Options(chain)
		opts.LayerReferences = []LayerReference{{OEMID: own.OEMID, HWModel: []byte{0x00, 0x0E, 0x04}, Tag: reference}}
		_, err := Verify(chain.certs(), opts)
		assert.ErrorIs(t, err, ErrLayerReferenceNotFound)
	})

	t.Run("no claims set", func(t *testing.T) {
		assert.ErrorIs(t, AppraiseModelLayers(nil, []LayerReference{own}), ErrNilClaimsSet)
	})
}

func TestEATProfile_LayerSetMustBeEqual(t *testing.T) {
	evidence := tfwEvidence(t, tfwLayers())

	t.Run("the reference lists a layer the evidence lacks", func(t *testing.T) {
		reference := tfwReference(t, tfwTagID, append(tfwLayers(), tfwLayer("s", 1, tfwLayerDigest(0x44))))
		assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{reference}), ErrLayerSetMismatch)
	})

	t.Run("the evidence sends a layer the reference lacks", func(t *testing.T) {
		reference := tfwReference(t, tfwTagID, tfwLayers()[:2])
		assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{reference}), ErrLayerSetMismatch)
	})

	t.Run("the same count under other names", func(t *testing.T) {
		reference := tfwReference(t, tfwTagID, []any{
			tfwLayer("s", 1, tfwLayerDigest(0x11)),
			tfwLayer("fw", 1, tfwLayerDigest(0x22)),
			tfwLayer("app", 1, tfwLayerDigest(0x33)),
		})
		assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{reference}), ErrLayerSetMismatch)
	})
}

func TestEATProfile_ZeroDigestNeverMatches(t *testing.T) {
	zero := make([]byte, 32)
	files := []any{
		tfwLayer("boot", 1, tfwLayerDigest(0x11)),
		tfwLayer("fw", 1, tfwLayerDigest(0x22)),
		tfwLayer("app", 1, zero),
	}

	// A layer whose measurement is missing is still sent, with a zero digest.
	evidence := tfwEvidence(t, files)

	t.Run("against a real reference", func(t *testing.T) {
		reference := tfwReference(t, tfwTagID, tfwLayers())
		assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{reference}), ErrLayerMismatch)
	})

	t.Run("against a zero reference", func(t *testing.T) {
		reference := tfwReference(t, tfwTagID, files)
		err := AppraiseLayers(evidence, []refvalue.SoftwareTag{reference})
		assert.ErrorIs(t, err, ErrMalformedLayerReference)
	})

	t.Run("a zero reference fails a real layer too", func(t *testing.T) {
		reference := tfwReference(t, tfwTagID, files)
		err := AppraiseLayers(tfwEvidence(t, tfwLayers()), []refvalue.SoftwareTag{reference})
		assert.ErrorIs(t, err, ErrMalformedLayerReference)
	})
}

func TestEATProfile_DuplicateFsNameRefused(t *testing.T) {
	t.Run("in the evidence", func(t *testing.T) {
		files := []any{
			tfwLayer("fw", 1, tfwLayerDigest(0x22)),
			tfwLayer("fw", 1, tfwLayerDigest(0x23)),
		}
		_, err := ParseLayerEvidence(ProfileTrustedFirmware2, measurementsClaim(t, tfwProfileCoswid(files)))
		assert.ErrorIs(t, err, ErrDuplicateLayer)
		_, err = VerifyClaimsSetTrustedFirmware(tfwProfileClaims(t, ClaimMeasurements, measurementsClaim(t, tfwProfileCoswid(files))), nil)
		assert.ErrorIs(t, err, ErrDuplicateLayer)
	})

	t.Run("in the reference", func(t *testing.T) {
		reference := tfwReference(t, tfwTagID, append(tfwLayers(), tfwLayer("app", 1, tfwLayerDigest(0x34))))
		err := AppraiseLayers(tfwEvidence(t, tfwLayers()), []refvalue.SoftwareTag{reference})
		assert.ErrorIs(t, err, ErrMalformedLayerReference)
	})
}

// TestEATProfile_EvidenceFilesOneOrMore pins the evidence's file (17),
// eat-profile.md §6, to CoSWID's one-or-more rule (RFC 9393): one layer is a
// bare file-entry, two or more are a list, and a list of one is refused, so
// every claims set has one encoding.
func TestEATProfile_EvidenceFilesOneOrMore(t *testing.T) {
	fw := tfwLayer("fw", 1, tfwLayerDigest(0x22))

	t.Run("one layer, bare", func(t *testing.T) {
		evidence, err := ParseLayerEvidence(ProfileTrustedFirmware2, measurementsClaim(t, tfwProfileCoswid(fw)))
		require.NoError(t, err)
		require.Len(t, evidence.Layers, 1)
		assert.Equal(t, "fw", evidence.Layers[0].FsName)
		_, err = VerifyClaimsSetTrustedFirmware(tfwProfileClaims(t, ClaimMeasurements, measurementsClaim(t, tfwProfileCoswid(fw))), nil)
		require.NoError(t, err)

		// The reference CoSWID follows the same one-or-more rule: one
		// layer is a bare file-entry there too.
		reference := tfwReference(t, tfwTagID, fw)
		require.Len(t, reference.Files, 1)
		assert.Equal(t, "fw", reference.Files[0].FsName)
		require.NoError(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{reference}))
	})

	t.Run("one layer in a list", func(t *testing.T) {
		_, err := ParseLayerEvidence(ProfileTrustedFirmware2, measurementsClaim(t, tfwProfileCoswid([]any{fw})))
		assert.ErrorIs(t, err, ErrMeasurementsShape)
		_, err = VerifyClaimsSetTrustedFirmware(tfwProfileClaims(t, ClaimMeasurements, measurementsClaim(t, tfwProfileCoswid([]any{fw}))), nil)
		assert.ErrorIs(t, err, ErrMeasurementsShape)
	})

	t.Run("neither a file-entry nor a list", func(t *testing.T) {
		_, err := ParseLayerEvidence(ProfileTrustedFirmware2, measurementsClaim(t, tfwProfileCoswid("fw")))
		assert.ErrorIs(t, err, ErrMeasurementsShape)
	})

	t.Run("an empty list", func(t *testing.T) {
		_, err := ParseLayerEvidence(ProfileTrustedFirmware2, measurementsClaim(t, tfwProfileCoswid([]any{})))
		assert.ErrorIs(t, err, ErrMeasurementsShape)
	})

	t.Run("two layers in a list", func(t *testing.T) {
		evidence, err := ParseLayerEvidence(ProfileTrustedFirmware2, measurementsClaim(t, tfwProfileCoswid(tfwLayers()[1:])))
		require.NoError(t, err)
		assert.Len(t, evidence.Layers, 2)
	})
}

// withField returns m with key set to value.
func withField(m map[int64]any, key int64, value any) map[int64]any {
	m[key] = value
	return m
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}

// A reference whose tag-version differs from the evidence's is not the
// image's reference, even with the same tag-id, fs-names and digests (§6:
// the evidence carries the reference's tag-version).
func TestEATProfile_TagVersionMustMatchReference(t *testing.T) {
	fw := tfwLayer("fw", 1, tfwLayerDigest(0x22))
	evidence := tfwEvidence(t, fw)
	require.Equal(t, int64(0), evidence.TagVersion)

	body := coreCBOR(t, map[int64]any{
		0:  tfwTagID,
		1:  "tfw",
		2:  map[int64]any{31: "tfw", 33: 1},
		6:  map[int64]any{17: fw},
		12: 1,
	})
	newer, err := refvalue.SoftwareTagFromCoSWID(body)
	require.NoError(t, err)
	require.Equal(t, 1, newer.TagVersion)

	t.Run("AppraiseLayers", func(t *testing.T) {
		assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{newer}), ErrLayerMismatch)
	})
	t.Run("AppraiseModelLayers", func(t *testing.T) {
		claims, err := VerifyClaimsSetTrustedFirmware(tfwProfileClaims(t, ClaimMeasurements, measurementsClaim(t, tfwProfileCoswid(fw))), nil)
		require.NoError(t, err)
		assert.ErrorIs(t, AppraiseModelLayers(claims, []LayerReference{tfwModelReference(newer)}), ErrLayerMismatch)
		require.NoError(t, AppraiseModelLayers(claims, []LayerReference{tfwModelReference(tfwReference(t, tfwTagID, fw))}))
	})
}

// The references handed in are those of the model the device is bound to
// by its registration: a set spanning two models would let the device's own
// (oemid, hwmodel) claim choose among them, so it is refused, and a device
// claiming another model than its references' is refused (§4.4, §7 step 1).
func TestEATProfile_DeviceDoesNotSelectItsModel(t *testing.T) {
	reference := tfwReference(t, tfwTagID, tfwLayers())
	own := tfwModelReference(reference)
	other := LayerReference{OEMID: own.OEMID, HWModel: []byte{0x00, 0x0E, 0x04}, Tag: reference}

	// The device was provisioned as model 00 0C 04 and reports 00 0E 04,
	// with measurements that match model 00 0E 04's reference.
	claimsOther := tfwProfileClaims(t, ClaimHwmodel, coreCBOR(t, []byte{0x00, 0x0E, 0x04}))
	claims, err := VerifyClaimsSetTrustedFirmware(claimsOther, nil)
	require.NoError(t, err)

	t.Run("references for two models", func(t *testing.T) {
		assert.ErrorIs(t, AppraiseModelLayers(claims, []LayerReference{own, other}), ErrMalformedLayerReference)
	})
	t.Run("the bound model's references only", func(t *testing.T) {
		assert.ErrorIs(t, AppraiseModelLayers(claims, []LayerReference{own}), ErrLayerReferenceNotFound)
	})
	t.Run("Verify, on an otherwise valid chain", func(t *testing.T) {
		otherSet := tfwProfileOther(t)
		otherSet[ClaimHwmodel] = coreCBOR(t, []byte{0x00, 0x0E, 0x04})
		chain := v2Chain(t, otherSet)
		both := v2Options(chain)
		both.LayerReferences = []LayerReference{own, other}
		_, err := Verify(chain.certs(), both)
		assert.ErrorIs(t, err, ErrMalformedLayerReference)

		// Verify itself refuses the device's own model choice: the
		// measurements match the bound model's reference digest for digest,
		// so only the model check stands between them and acceptance.
		opts := v2Options(chain)
		opts.LayerReferences = []LayerReference{own}
		refused, err := Verify(chain.certs(), opts)
		assert.ErrorIs(t, err, ErrLayerReferenceNotFound)
		assert.Nil(t, refused)

		opts = v2Options(chain)
		opts.LayerReferences = []LayerReference{own, other}
		refused, err = Verify(chain.certs(), opts)
		assert.ErrorIs(t, err, ErrMalformedLayerReference)
		assert.Nil(t, refused)

		opts = v2Options(chain)
		opts.LayerReferences = []LayerReference{other}
		accepted, err := Verify(chain.certs(), opts)
		require.NoError(t, err)
		require.NotNil(t, accepted.ClaimsTrustedFirmware)
	})
}

// The profile has one OID, 1.3.6.1.4.1.29377.102.1 (§1), whose evidence
// files follow CoSWID's one-or-more rule; an OID beyond it in the arc is not this
// profile.
// The profile's revisions each have their own OID (§1): .102.1 sends its
// evidence files as a list of one or more, .102.2 follows CoSWID's
// one-or-more rule, and the verifier dispatches the singleton rule by the
// revision the claims set names, so a producer of either revision is read by
// its own contract. An OID beyond them in the arc is not this profile.
func TestEATProfile_OneProfileOID(t *testing.T) {
	fw := tfwLayer("fw", 1, tfwLayerDigest(0x22))
	set := func(profile []byte, files any) *ClaimsSet {
		other := tfwProfileOther(t)
		other[ClaimEatProfile] = profile
		other[ClaimMeasurements] = measurementsClaim(t, tfwProfileCoswid(files))
		return &ClaimsSet{Nonce: v2Nonce(), Other: other}
	}

	assert.Equal(t, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 29377, 102, 1}, OIDEATProfileTrustedFirmware)
	assert.Equal(t, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 29377, 102, 2}, OIDEATProfileTrustedFirmware2)
	assert.Equal(t, []byte{0x4A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x01}, tfwProfileClaim1)
	assert.Equal(t, []byte{0x4A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x02}, tfwProfileClaim)

	t.Run(".102.1, one layer in a list", func(t *testing.T) {
		version, err := ClaimsSetProfile(set(tfwProfileClaim1, []any{fw}))
		require.NoError(t, err)
		assert.Equal(t, ProfileTrustedFirmware, version)
		got, err := VerifyClaimsSetTrustedFirmware(set(tfwProfileClaim1, []any{fw}), nil)
		require.NoError(t, err)
		assert.Equal(t, OIDEATProfileTrustedFirmware, got.Profile)
		assert.Len(t, got.Measurements.Layers, 1)
	})
	t.Run(".102.1, one layer as a bare file-entry, is refused", func(t *testing.T) {
		_, err := VerifyClaimsSetTrustedFirmware(set(tfwProfileClaim1, fw), nil)
		assert.ErrorIs(t, err, ErrMeasurementsShape)
	})
	t.Run(".102.1, two layers in a list", func(t *testing.T) {
		got, err := VerifyClaimsSetTrustedFirmware(set(tfwProfileClaim1, tfwLayers()[1:]), nil)
		require.NoError(t, err)
		assert.Len(t, got.Measurements.Layers, 2)
	})
	t.Run(".102.2, one layer as a bare file-entry", func(t *testing.T) {
		version, err := ClaimsSetProfile(set(tfwProfileClaim, fw))
		require.NoError(t, err)
		assert.Equal(t, ProfileTrustedFirmware2, version)
		got, err := VerifyClaimsSetTrustedFirmware(set(tfwProfileClaim, fw), nil)
		require.NoError(t, err)
		assert.Equal(t, OIDEATProfileTrustedFirmware2, got.Profile)
		assert.Len(t, got.Measurements.Layers, 1)
	})
	t.Run(".102.2, one layer in a list, is refused", func(t *testing.T) {
		_, err := VerifyClaimsSetTrustedFirmware(set(tfwProfileClaim, []any{fw}), nil)
		assert.ErrorIs(t, err, ErrMeasurementsShape)
	})
	t.Run("ParseLayerEvidence reads only a trusted-firmware revision", func(t *testing.T) {
		_, err := ParseLayerEvidence(ProfileVersion2, measurementsClaim(t, tfwProfileCoswid(tfwLayers())))
		assert.ErrorIs(t, err, ErrEATProfileClaims)
	})
	t.Run(".102.3 is not this profile", func(t *testing.T) {
		next := []byte{0x4A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x03}
		_, err := ClaimsSetProfile(set(next, fw))
		assert.ErrorIs(t, err, ErrUnknownEatProfile)
		_, err = VerifyClaimsSetTrustedFirmware(set(next, fw), nil)
		assert.ErrorIs(t, err, ErrUnknownEatProfile)
	})
}

// A trusted-firmware claims set is appraised against the layer references
// of the model the device is registered as (AppraiseModelLayers), never
// against a bare application reference: a set with one app layer comes
// close to the application evidence's shape, and matching it to a
// reference that names no model would accept the device's own model and
// layers unappraised.
func TestEATProfile_ApplicationReferenceRefusesTrustedFirmware(t *testing.T) {
	digest := tfwLayerDigest(0x33)
	other := tfwProfileOther(t)
	other[ClaimMeasurements] = measurementsClaim(t, tfwProfileCoswid(tfwLayer("app", 1, digest)))

	t.Run("VerifyApplicationReference", func(t *testing.T) {
		err := VerifyApplicationReference(&ClaimsSet{Nonce: v2Nonce(), Other: other}, digest)
		assert.ErrorIs(t, err, ErrApplicationEvidenceMismatch)
	})
	t.Run("Verify, without layer references", func(t *testing.T) {
		chain := v2Chain(t, other)
		options := v2Options(chain)
		options.ApplicationReference = digest
		evidence, err := Verify(chain.certs(), options)
		assert.ErrorIs(t, err, ErrApplicationEvidenceMismatch)
		assert.Nil(t, evidence)
	})
	t.Run("no reference refuses the set unappraised", func(t *testing.T) {
		chain := v2Chain(t, other)
		evidence, err := Verify(chain.certs(), v2Options(chain))
		assert.ErrorIs(t, err, ErrLayerReferenceNotFound)
		assert.Nil(t, evidence)
	})
}

// A manifest entry with no file of its own lists its tag-id but is not a
// reference: evidence naming it is refused as having none, empty layers or
// not, and two entries with the tag-id stay ambiguous.
func TestEATProfile_FilelessEntryIsNoReference(t *testing.T) {
	tagID := coreCBOR(t, []byte("fileless-entry"))
	fileless := refvalue.SoftwareTag{TagID: tagID, TagVersion: 1}
	for name, layers := range map[string][]Layer{
		"no layers": nil,
		"a layer":   {{FsName: "app", Algorithm: 1, Digest: tfwLayerDigest(0x33)}},
	} {
		t.Run(name, func(t *testing.T) {
			evidence := &LayerEvidence{TagID: tagID, TagVersion: 1, Layers: layers}
			assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{fileless}), ErrLayerReferenceNotFound)
		})
	}
	t.Run("beside another entry with the tag-id", func(t *testing.T) {
		evidence := &LayerEvidence{TagID: tagID, TagVersion: 1}
		assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{fileless, fileless}), ErrMalformedLayerReference)
	})
}

// A trusted-firmware claims set has one encoding (§1, §5): the OID untagged,
// every claim in preferred serialization and the claims in core
// deterministic key order. The certificate path already refuses a tag
// anywhere in the claims set, so the tagged OID is refused on every path.
func TestEATProfile_OneEncodingPerClaimsSet(t *testing.T) {
	set := func(edit func(map[int64][]byte)) *ClaimsSet {
		other := tfwProfileOther(t)
		edit(other)
		return &ClaimsSet{Nonce: v2Nonce(), Other: other}
	}

	t.Run("the tagged OID", func(t *testing.T) {
		tagged := set(func(other map[int64][]byte) {
			other[ClaimEatProfile] = append([]byte{0xD8, 0x6F}, tfwProfileClaim...)
		})
		_, err := ClaimsSetProfile(tagged)
		assert.ErrorIs(t, err, ErrMalformedEatProfile)
		_, err = VerifyClaimsSetTrustedFirmware(tagged, nil)
		assert.ErrorIs(t, err, ErrMalformedEatProfile)
	})
	for name, edit := range map[string]func(map[int64][]byte){
		"an oemid in a longer head than it needs": func(other map[int64][]byte) {
			other[ClaimOemid] = []byte{0x1A, 0x00, 0x00, 0x72, 0xC1}
		},
		"a hwmodel length in a longer head than it needs": func(other map[int64][]byte) {
			other[ClaimHwmodel] = []byte{0x58, 0x03, 0x00, 0x0C, 0x04}
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyClaimsSetTrustedFirmware(set(edit), nil)
			assert.ErrorIs(t, err, ErrMalformedClaimsSet)
		})
	}

	// The encoder writes only what its own reader reads: the set in its one
	// encoding, and a refusal for a claim in another.
	t.Run("MarshalClaimsSet, the set in its one encoding", func(t *testing.T) {
		encoded, err := MarshalClaimsSet(set(func(map[int64][]byte) {}))
		require.NoError(t, err)
		claims, err := ParseClaimsSet(encoded)
		require.NoError(t, err)
		_, err = VerifyClaimsSetTrustedFirmware(claims, nil)
		require.NoError(t, err)
	})
	t.Run("MarshalClaimsSet, a claim in a longer head than it needs", func(t *testing.T) {
		encoded, err := MarshalClaimsSet(set(func(other map[int64][]byte) {
			other[ClaimOemid] = []byte{0x1A, 0x00, 0x00, 0x72, 0xC1}
		}))
		assert.ErrorIs(t, err, ErrMalformedClaimsSet)
		assert.Nil(t, encoded)
	})

	// encode writes the claims set with its keys in order, so a test can
	// present them out of core deterministic order.
	encode := func(order []int64) []byte {
		other := tfwProfileOther(t)
		uccs := []byte{0xA0 | byte(len(order))}
		for _, key := range order {
			uccs = append(uccs, coreCBOR(t, key)...)
			if key == ClaimEatNonce {
				uccs = append(uccs, coreCBOR(t, v2Nonce())...)
				continue
			}
			uccs = append(uccs, other[key]...)
		}
		value, err := asn1.Marshal(uccsEvidence{Uccs: uccs})
		require.NoError(t, err)
		return value
	}
	t.Run("Verify, the claims in key order", func(t *testing.T) {
		chain := newTestChain(t, withRawUccs(encode([]int64{ClaimEatNonce, ClaimUeid, ClaimOemid, ClaimHwmodel, ClaimEatProfile, ClaimMeasurements})))
		opts := v2Options(chain)
		opts.LayerReferences = tfwImageReference(t)
		evidence, err := Verify(chain.certs(), opts)
		require.NoError(t, err)
		require.NotNil(t, evidence.ClaimsTrustedFirmware)
	})
	t.Run("Verify, the claims out of key order", func(t *testing.T) {
		chain := newTestChain(t, withRawUccs(encode([]int64{ClaimMeasurements, ClaimEatNonce, ClaimUeid, ClaimOemid, ClaimHwmodel, ClaimEatProfile})))
		evidence, err := Verify(chain.certs(), v2Options(chain))
		assert.ErrorIs(t, err, ErrMalformedClaimsSet)
		assert.Nil(t, evidence)
	})
	// The order is the claims set's own, so every reader of the set holds
	// it, not only Verify.
	t.Run("ParseUccsEvidence, the claims in key order", func(t *testing.T) {
		claims, err := ParseUccsEvidence(encode([]int64{ClaimEatNonce, ClaimUeid, ClaimOemid, ClaimHwmodel, ClaimEatProfile, ClaimMeasurements}))
		require.NoError(t, err)
		_, err = VerifyClaimsSetTrustedFirmware(claims, nil)
		require.NoError(t, err)
	})
	t.Run("ParseUccsEvidence and UccsFromCertificate, the claims out of key order", func(t *testing.T) {
		value := encode([]int64{ClaimMeasurements, ClaimEatNonce, ClaimUeid, ClaimOemid, ClaimHwmodel, ClaimEatProfile})
		claims, err := ParseUccsEvidence(value)
		assert.ErrorIs(t, err, ErrMalformedClaimsSet)
		assert.Nil(t, claims)
		chain := newTestChain(t, withRawUccs(value))
		claims, err = UccsFromCertificate(chain.certs()[0])
		assert.ErrorIs(t, err, ErrMalformedClaimsSet)
		assert.Nil(t, claims)
	})
}

// A hash-entry's digest is a byte string (RFC 9393 hash-entry): the same
// 32 bytes sent as an array of integers is another encoding, refused.
func TestEATProfile_DigestIsAByteString(t *testing.T) {
	digest := tfwLayerDigest(0x22)
	asIntegers := make([]any, len(digest))
	for i, b := range digest {
		asIntegers[i] = uint64(b)
	}
	set := func(profile []byte, files any) *ClaimsSet {
		other := tfwProfileOther(t)
		other[ClaimEatProfile] = profile
		other[ClaimMeasurements] = measurementsClaim(t, tfwProfileCoswid(files))
		return &ClaimsSet{Nonce: v2Nonce(), Other: other}
	}

	t.Run("a file-entry", func(t *testing.T) {
		_, err := VerifyClaimsSetTrustedFirmware(set(tfwProfileClaim, tfwLayer("fw", 1, digest)), nil)
		require.NoError(t, err)
		_, err = VerifyClaimsSetTrustedFirmware(set(tfwProfileClaim, map[int64]any{7: []any{1, asIntegers}, 24: "fw"}), nil)
		assert.ErrorIs(t, err, ErrMeasurementsShape)
	})
	t.Run("the application evidence's file", func(t *testing.T) {
		app := func(value any) []byte {
			return measurementsClaim(t, map[int64]any{
				0:  bytes.Repeat([]byte{0x5a}, 16),
				1:  "app-fw",
				2:  map[int64]any{31: "vendor", 33: 1},
				3:  map[int64]any{17: map[int64]any{24: "app", 7: []any{1, value}}},
				12: 0,
			})
		}
		evidence, err := ApplicationEvidence(app(digest))
		require.NoError(t, err)
		assert.Equal(t, digest, evidence)
		_, err = ApplicationEvidence(app(asIntegers))
		assert.ErrorIs(t, err, ErrMeasurementsShape)
	})
}
