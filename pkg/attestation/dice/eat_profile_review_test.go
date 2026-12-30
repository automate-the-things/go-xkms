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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cose "github.com/veraison/go-cose"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// The trusted-firmware profile's review findings (#3268): each test drives
// the step the finding names through the entry point a relying party calls.

// rawClaim is one claim of a hand-encoded claims set: its key and value as
// the CBOR bytes the device sent.
type rawClaim struct {
	key   int64
	value []byte
}

// rawClaimsSet encodes claims as one definite-length map holding the pairs in
// the order given and each value verbatim, so a test can present an encoding
// MarshalClaimsSet would never produce.
func rawClaimsSet(t *testing.T, keyEncodings map[int64][]byte, claims ...rawClaim) []byte {
	t.Helper()
	require.Less(t, len(claims), 24)
	out := []byte{0xA0 | byte(len(claims))}
	for _, claim := range claims {
		key, ok := keyEncodings[claim.key]
		if !ok {
			key = coreCBOR(t, claim.key)
		}
		out = append(out, key...)
		out = append(out, claim.value...)
	}
	return out
}

// tfwCanonicalClaims are the conforming set's claims in core deterministic
// order, with the given eat_profile value.
func tfwCanonicalClaims(t *testing.T, profile []byte) []rawClaim {
	t.Helper()
	other := tfwProfileOther(t)
	return []rawClaim{
		{ClaimEatNonce, coreCBOR(t, v2Nonce())},
		{ClaimUeid, other[ClaimUeid]},
		{ClaimOemid, other[ClaimOemid]},
		{ClaimHwmodel, other[ClaimHwmodel]},
		{ClaimEatProfile, profile},
		{ClaimMeasurements, other[ClaimMeasurements]},
	}
}

// rawUccsChain is a test chain whose leaf carries uccs verbatim.
func rawUccsChain(t *testing.T, uccs []byte, options ...chainOption) *testChain {
	t.Helper()
	der, err := asn1.Marshal(uccsEvidence{Uccs: uccs})
	require.NoError(t, err)
	return newTestChain(t, append([]chainOption{withRawUccs(der)}, options...)...)
}

// tfwImageReference is the image's reference for the conforming set.
func tfwImageReference(t *testing.T) []LayerReference {
	t.Helper()
	return []LayerReference{tfwModelReference(tfwReference(t, tfwTagID, tfwLayers()))}
}

// Verify always appraises a trusted-firmware set: with no layer references
// it refuses the set, and so does the appraisal of a set with no reference
// for its model and image.
func TestEATProfileReview_AppraisalRequiresAReference(t *testing.T) {
	t.Run("a conforming set with no reference configured", func(t *testing.T) {
		chain := v2Chain(t, tfwProfileOther(t))
		evidence, err := Verify(chain.certs(), v2Options(chain))
		assert.ErrorIs(t, err, ErrLayerReferenceNotFound)
		assert.Nil(t, evidence)
		claims, err := VerifyClaimsSetTrustedFirmware(&ClaimsSet{Nonce: v2Nonce(), Other: tfwProfileOther(t)}, nil)
		require.NoError(t, err)
		assert.ErrorIs(t, AppraiseModelLayers(claims, nil), ErrLayerReferenceNotFound)
	})

	t.Run("a missing measurement with no reference configured", func(t *testing.T) {
		other := tfwProfileOther(t)
		other[ClaimMeasurements] = measurementsClaim(t, tfwProfileCoswid([]any{
			tfwLayer("boot", 1, tfwLayerDigest(0x11)),
			tfwLayer("fw", 1, tfwLayerDigest(0x22)),
			tfwLayer("app", 1, make([]byte, 32)),
		}))
		chain := v2Chain(t, other)
		evidence, err := Verify(chain.certs(), v2Options(chain))
		assert.ErrorIs(t, err, ErrLayerReferenceNotFound)
		assert.Nil(t, evidence)
		opts := v2Options(chain)
		opts.LayerReferences = tfwImageReference(t)
		_, err = Verify(chain.certs(), opts)
		assert.Error(t, err)
	})

	t.Run("parsing alone stays available without a reference", func(t *testing.T) {
		claims, err := VerifyClaimsSetTrustedFirmware(&ClaimsSet{Nonce: v2Nonce(), Other: tfwProfileOther(t)}, nil)
		require.NoError(t, err)
		assert.Len(t, claims.Measurements.Layers, 3)
	})
}

func TestEATProfileReview_TaggedProfileThroughASignedLeaf(t *testing.T) {
	tagged := append([]byte{0xD8, 0x6F}, tfwProfileClaim...)

	// One encoding per OID (RFC 9711 §7.2.1): the profile is sent without
	// RFC 9090's tag 111, so the tagged form is refused.
	t.Run("tag 111 on eat_profile is refused", func(t *testing.T) {
		chain := rawUccsChain(t, rawClaimsSet(t, nil, tfwCanonicalClaims(t, tagged)...))
		options := v2Options(chain)
		options.LayerReferences = tfwImageReference(t)
		_, err := Verify(chain.certs(), options)
		assert.ErrorIs(t, err, ErrMalformedEatProfile)
	})

	t.Run("the untagged form through the same raw path", func(t *testing.T) {
		chain := rawUccsChain(t, rawClaimsSet(t, nil, tfwCanonicalClaims(t, tfwProfileClaim)...))
		options := v2Options(chain)
		options.LayerReferences = tfwImageReference(t)
		_, err := Verify(chain.certs(), options)
		require.NoError(t, err)
	})

	t.Run("another tag on eat_profile is refused", func(t *testing.T) {
		other := append([]byte{0xD8, 0x70}, tfwProfileClaim...)
		_, err := ParseClaimsSet(rawClaimsSet(t, nil, tfwCanonicalClaims(t, other)...))
		assert.Error(t, err)
	})

	t.Run("tag 111 on any other claim is refused", func(t *testing.T) {
		claims := tfwCanonicalClaims(t, tfwProfileClaim)
		claims[3].value = append([]byte{0xD8, 0x6F}, claims[3].value...)
		_, err := ParseClaimsSet(rawClaimsSet(t, nil, claims...))
		assert.ErrorIs(t, err, ErrMalformedClaimsSet)
	})

	t.Run("a tag inside the tagged OID is refused", func(t *testing.T) {
		nested := []byte{0xD8, 0x6F, 0xD8, 0x6F}
		nested = append(nested, tfwProfileClaim...)
		_, err := ParseClaimsSet(rawClaimsSet(t, nil, tfwCanonicalClaims(t, nested)...))
		assert.Error(t, err)
	})
}

func TestEATProfileReview_TagVersionCompared(t *testing.T) {
	evidence := tfwEvidence(t, tfwLayers())
	body := coreCBOR(t, map[int64]any{
		0:  tfwTagID,
		1:  "tfw",
		2:  map[int64]any{31: "tfw", 33: 1},
		6:  map[int64]any{17: tfwLayers()},
		12: 1,
	})
	reference, err := refvalue.SoftwareTagFromCoSWID(body)
	require.NoError(t, err)
	require.Equal(t, 1, reference.TagVersion)
	require.Equal(t, int64(0), evidence.TagVersion)
	assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{reference}), ErrLayerMismatch)
}

func TestEATProfileReview_RecordNeedsItsDigest(t *testing.T) {
	record := v2Record(t)

	t.Run("VerifyClaimsSetTrustedFirmware", func(t *testing.T) {
		_, err := VerifyClaimsSetTrustedFirmware(&ClaimsSet{Nonce: v2Nonce(), Other: tfwProfileOther(t)}, record)
		assert.ErrorIs(t, err, ErrMalformedSubmods)
	})

	t.Run("Verify", func(t *testing.T) {
		chain := v2Chain(t, tfwProfileOther(t))
		options := v2Options(chain)
		options.LayerReferences = tfwImageReference(t)
		options.SecurityEventRecord = record
		_, err := Verify(chain.certs(), options)
		assert.ErrorIs(t, err, ErrMalformedSubmods)
	})

	t.Run("a record bound by a6 still verifies", func(t *testing.T) {
		other := tfwProfileOther(t)
		other[ClaimSubmods] = v2Submods(t, map[string][]byte{SubmodSecurityEvent: v2Digest(t, record)})
		chain := v2Chain(t, other)
		options := v2Options(chain)
		options.LayerReferences = tfwImageReference(t)
		options.SecurityEventRecord = record
		evidence, err := Verify(chain.certs(), options)
		require.NoError(t, err)
		require.NotNil(t, evidence.ClaimsTrustedFirmware.SecurityEvent)
	})
}

func TestEATProfileReview_ClaimsSetEncodingIsDeterministic(t *testing.T) {
	verify := func(t *testing.T, uccs []byte) error {
		t.Helper()
		chain := rawUccsChain(t, uccs)
		options := v2Options(chain)
		options.LayerReferences = tfwImageReference(t)
		_, err := Verify(chain.certs(), options)
		return err
	}

	t.Run("a reordered claims map", func(t *testing.T) {
		claims := tfwCanonicalClaims(t, tfwProfileClaim)
		claims[0], claims[5] = claims[5], claims[0]
		assert.ErrorIs(t, verify(t, rawClaimsSet(t, nil, claims...)), ErrMalformedClaimsSet)
	})

	t.Run("an oemid in a longer integer encoding", func(t *testing.T) {
		claims := tfwCanonicalClaims(t, tfwProfileClaim)
		claims[2].value = []byte{0x1A, 0x00, 0x00, 0x72, 0xC1}
		assert.ErrorIs(t, verify(t, rawClaimsSet(t, nil, claims...)), ErrMalformedClaimsSet)
	})

	t.Run("a claim key in a longer integer encoding", func(t *testing.T) {
		keys := map[int64][]byte{ClaimEatNonce: {0x18, 0x0A}}
		assert.ErrorIs(t, verify(t, rawClaimsSet(t, keys, tfwCanonicalClaims(t, tfwProfileClaim)...)), ErrMalformedClaimsSet)
	})
}

// A claim key under the self-described CBOR tag (55799) is a tagged key, not
// a bare integer: the parser refuses it (#3268).
func TestEATProfileReview_SelfDescribedClaimKeyRefused(t *testing.T) {
	keys := map[int64][]byte{ClaimEatNonce: {0xD9, 0xD9, 0xF7, 0x0A}}
	_, err := ParseClaimsSet(rawClaimsSet(t, keys, tfwCanonicalClaims(t, tfwProfileClaim)...))
	assert.ErrorIs(t, err, ErrMalformedClaimsSet)

	t.Run("a self-described claim value", func(t *testing.T) {
		claims := tfwCanonicalClaims(t, tfwProfileClaim)
		claims[2].value = append([]byte{0xD9, 0xD9, 0xF7}, claims[2].value...)
		_, err := ParseClaimsSet(rawClaimsSet(t, nil, claims...))
		assert.ErrorIs(t, err, ErrMalformedClaimsSet)
	})
}

// A trusted-firmware set whose map is not in core deterministic order is
// refused where it is parsed, so no reader of the set, Verify or
// VerifyClaimsSetTrustedFirmware, sees it (#3268).
func TestEATProfileReview_ParsedSetEncodingIsDeterministic(t *testing.T) {
	claims := tfwCanonicalClaims(t, tfwProfileClaim)
	claims[0], claims[5] = claims[5], claims[0]
	_, err := ParseClaimsSet(rawClaimsSet(t, nil, claims...))
	assert.ErrorIs(t, err, ErrMalformedClaimsSet)

	t.Run("the canonical encoding", func(t *testing.T) {
		parsed, err := ParseClaimsSet(rawClaimsSet(t, nil, tfwCanonicalClaims(t, tfwProfileClaim)...))
		require.NoError(t, err)
		_, err = VerifyClaimsSetTrustedFirmware(parsed, nil)
		require.NoError(t, err)
	})
}

// A copy of a parsed set reads as the set does.
func TestEATProfileReview_CopiedSetEncodingIsDeterministic(t *testing.T) {
	parsed, err := ParseClaimsSet(rawClaimsSet(t, nil, tfwCanonicalClaims(t, tfwProfileClaim)...))
	require.NoError(t, err)
	copied := *parsed
	_, err = VerifyClaimsSetTrustedFirmware(&copied, nil)
	require.NoError(t, err)
}

// intArray is data as a CBOR array of unsigned integers, which a typed
// decoder accepts into a []byte.
func intArray(data []byte) []any {
	out := make([]any, len(data))
	for i, b := range data {
		out[i] = uint64(b)
	}
	return out
}

func TestEATProfileReview_ByteStringsAreByteStrings(t *testing.T) {
	t.Run("a digest as an integer array", func(t *testing.T) {
		files := []any{
			map[int64]any{7: []any{1, intArray(tfwLayerDigest(0x11))}, 24: "boot"},
		}
		_, err := ParseLayerEvidence(ProfileTrustedFirmware2, measurementsClaim(t, tfwProfileCoswid(files)))
		assert.ErrorIs(t, err, ErrMeasurementsShape)
	})

	t.Run("the embedded CoSWID as an integer array", func(t *testing.T) {
		coswid := coreCBOR(t, tfwProfileCoswid(tfwLayers()))
		claim := coreCBOR(t, []any{[]any{258, intArray(coswid)}})
		_, err := ParseLayerEvidence(ProfileTrustedFirmware2, claim)
		assert.ErrorIs(t, err, ErrMeasurementsShape)
	})
}

func TestEATProfileReview_LeafSignatureAlgorithmEnforced(t *testing.T) {
	chain := v2Chain(t, tfwProfileOther(t))
	sha384 := newTestChain(t, withNonce(v2Nonce()), withLeafSignatureAlgorithm(x509.ECDSAWithSHA384),
		withClaims(tfwProfileOther(t)))
	options := v2Options(sha384)
	options.LayerReferences = tfwImageReference(t)
	require.False(t, options.RequireDeviceSignedLeaf)
	_, err := Verify(sha384.certs(), options)
	assert.ErrorIs(t, err, ErrUnsupportedSignatureAlgorithm)

	options = v2Options(chain)
	options.LayerReferences = tfwImageReference(t)
	_, err = Verify(chain.certs(), options)
	require.NoError(t, err)
}

// withClaims adds every claim of other beside the nonce.
func withClaims(other map[int64][]byte) chainOption {
	return func(c *chainConfig) {
		for key, value := range other {
			withClaim(key, value)(c)
		}
	}
}

func TestEATProfileReview_AppraiseLayersConsumesEachReferenceName(t *testing.T) {
	reference := tfwReference(t, tfwTagID, tfwLayers()[:2])
	boot := Layer{FsName: "boot", Algorithm: 1, Digest: tfwLayerDigest(0x11)}
	evidence := &LayerEvidence{TagID: tfwEvidence(t, tfwLayers()).TagID, Layers: []Layer{boot, boot}}
	assert.ErrorIs(t, AppraiseLayers(evidence, []refvalue.SoftwareTag{reference}), ErrLayerSetMismatch)
}

func TestEATProfileReview_UeidLength(t *testing.T) {
	for name, ueid := range map[string][]byte{
		"one byte":  {0x01},
		"six bytes": bytes.Repeat([]byte{0x01}, 6),
		"34 bytes":  bytes.Repeat([]byte{0x01}, 34),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyClaimsSetTrustedFirmware(tfwProfileClaims(t, ClaimUeid, coreCBOR(t, ueid)), nil)
			assert.ErrorIs(t, err, ErrMalformedUeid)
		})
	}
	for _, n := range []int{7, 33} {
		claims, err := VerifyClaimsSetTrustedFirmware(tfwProfileClaims(t, ClaimUeid, coreCBOR(t, bytes.Repeat([]byte{0x02}, n))), nil)
		require.NoError(t, err, "a %d-byte UEID", n)
		assert.Len(t, claims.Ueid, n)
	}
}

// signedCoRIM signs an unsigned CoRIM holding the one CoSWID body.
func signedCoRIM(t *testing.T, coswid []byte) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	embedded := append([]byte{0xD9, 0x01, 0xF9}, coswid...)
	unsigned := coreCBOR(t, map[int64]any{0: "tfw-image", 1: []any{embedded}})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signed, err := refvalue.Sign(context.Background(), unsigned, key, cose.AlgorithmES256, "tfw reference provider")
	require.NoError(t, err)
	return signed, key
}

func TestEATProfileReview_ReferenceFromASignedCoRIM(t *testing.T) {
	payload := func(files []any) []byte {
		return coreCBOR(t, map[int64]any{
			0:  tfwTagID,
			1:  "tfw",
			2:  map[int64]any{31: "tfw", 33: 1},
			6:  map[int64]any{17: files},
			12: 0,
		})
	}
	evidence := tfwEvidence(t, tfwLayers())

	signed, key := signedCoRIM(t, payload(tfwLayers()))
	manifest, err := refvalue.VerifySigned(signed, refvalue.VerifyOptions{PublicKey: key.Public()})
	require.NoError(t, err)
	require.Len(t, manifest.SoftwareTags, 1)
	require.NoError(t, AppraiseLayers(evidence, manifest.SoftwareTags))

	changed, key := signedCoRIM(t, payload([]any{
		tfwLayer("boot", 1, tfwLayerDigest(0x11)),
		tfwLayer("fw", 1, tfwLayerDigest(0x24)),
		tfwLayer("app", 1, tfwLayerDigest(0x33)),
	}))
	manifest, err = refvalue.VerifySigned(changed, refvalue.VerifyOptions{PublicKey: key.Public()})
	require.NoError(t, err)
	assert.ErrorIs(t, AppraiseLayers(evidence, manifest.SoftwareTags), ErrLayerMismatch)
}

// A reference CoSWID and a nested-file CoSWID that share a tag-id are refused
// as two candidates for the evidence's tag-id whether the signer put them in
// one CoRIM or in two.
func TestEATProfileReview_SharedTagIDAcrossSignedCoRIMs(t *testing.T) {
	payload := func(content map[int64]any) []byte {
		return coreCBOR(t, map[int64]any{
			0:  tfwTagID,
			1:  "tfw",
			2:  map[int64]any{31: "tfw", 33: 1},
			6:  content,
			12: 0,
		})
	}
	flat := payload(map[int64]any{17: tfwLayers()})
	nested := payload(map[int64]any{
		17: []any{tfwLayer("boot", 1, tfwLayerDigest(0x11))},
		16: []any{map[int64]any{24: "lib", 26: map[int64]any{17: []any{tfwLayer("app", 1, tfwLayerDigest(0x44))}}}},
	})
	manifest := func(bodies ...[]byte) []refvalue.SoftwareTag {
		t.Helper()
		var tags []any
		for _, body := range bodies {
			tags = append(tags, append([]byte{0xD9, 0x01, 0xF9}, body...))
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		signed, err := refvalue.Sign(context.Background(), coreCBOR(t, map[int64]any{0: "tfw-image", 1: tags}), key, cose.AlgorithmES256, "tfw reference provider")
		require.NoError(t, err)
		m, err := refvalue.VerifySigned(signed, refvalue.VerifyOptions{PublicKey: key.Public()})
		require.NoError(t, err)
		return m.SoftwareTags
	}
	evidence := tfwEvidence(t, tfwLayers())

	require.NoError(t, AppraiseLayers(evidence, manifest(flat)))
	one := manifest(flat, nested)
	assert.ErrorIs(t, AppraiseLayers(evidence, one), ErrMalformedLayerReference)
	two := append(manifest(flat), manifest(nested)...)
	assert.ErrorIs(t, AppraiseLayers(evidence, two), ErrMalformedLayerReference)
}
