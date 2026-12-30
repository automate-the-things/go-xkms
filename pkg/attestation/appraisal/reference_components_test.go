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

package appraisal

import (
	"crypto/sha256"
	"crypto/sha512"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// A CoRIM that mixes final PCR values with component measurements is stored:
// quote appraisal compares each component with the event the replayed log
// holds at its position. The registers it covers are the final values'.
func TestReferenceValuesRecord_StoresComponentMeasurements(t *testing.T) {
	record, err := referenceValuesRecord("mixed", []byte("signed"), mixedManifest(0), time.Now())
	require.NoError(t, err)
	assert.Equal(t, []uint32{0}, record.PCRIndices)
}

// A stage table no one bank can appraise is refused at upload: a quote is
// judged in one bank, which must sign both the components and the final
// values of their registers. Components in SHA-256 with final values only
// in SHA-384 (or on another register) would never pass.
func TestReferenceValuesRecord_RefusesTableNoBankCanAppraise(t *testing.T) {
	t.Run("FinalValuesInAnotherBank", func(t *testing.T) {
		manifest := mixedManifest(0)
		final := sha512.Sum384([]byte("pcr 0"))
		manifest.ReferenceValues[0].Measurements[0].Digests = []refvalue.Digest{{Algorithm: swid.Sha384, Value: final[:]}}
		record, err := referenceValuesRecord("mixed", []byte("signed"), manifest, time.Now())
		assert.Nil(t, record)
		require.ErrorIs(t, err, ErrReferenceValuesRejected)
		assert.ErrorIs(t, err, errNoCommonBank)
	})
	t.Run("RegisterWithoutFinalValue", func(t *testing.T) {
		record, err := referenceValuesRecord("mixed", []byte("signed"), mixedManifest(7), time.Now())
		assert.Nil(t, record)
		assert.ErrorIs(t, err, errNoCommonBank)
	})
}

// A malformed component digest in one bank is refused at upload, though
// another bank yields every component: the bank a quote is appraised in
// must never find the stored table unusable. A bank the entry holds no
// digest for stays allowed (it is judged absent at appraisal).
func TestReferenceValuesRecord_RefusesMalformedDigestInAnyBank(t *testing.T) {
	t.Run("WrongLength", func(t *testing.T) {
		manifest := mixedManifest(0)
		meas := &manifest.ReferenceValues[1].Measurements[0]
		meas.Digests = append(meas.Digests, refvalue.Digest{Algorithm: swid.Sha384, Value: []byte{1, 2, 3}})
		record, err := referenceValuesRecord("mixed", []byte("signed"), manifest, time.Now())
		assert.Nil(t, record)
		require.ErrorIs(t, err, ErrReferenceValuesRejected)
		assert.ErrorIs(t, err, refvalue.ErrDigestLength)
	})
	t.Run("TwoOfOneHash", func(t *testing.T) {
		manifest := mixedManifest(0)
		meas := &manifest.ReferenceValues[1].Measurements[0]
		a, b := sha512.Sum384([]byte("a")), sha512.Sum384([]byte("b"))
		meas.Digests = append(meas.Digests,
			refvalue.Digest{Algorithm: swid.Sha384, Value: a[:]}, refvalue.Digest{Algorithm: swid.Sha384, Value: b[:]})
		record, err := referenceValuesRecord("mixed", []byte("signed"), manifest, time.Now())
		assert.Nil(t, record)
		assert.ErrorIs(t, err, refvalue.ErrComponentDigest)
	})
	t.Run("NoDigestInAnotherBank", func(t *testing.T) {
		_, err := referenceValuesRecord("mixed", []byte("signed"), mixedManifest(0), time.Now())
		assert.NoError(t, err)
	})
}

// An indexed entry the verifier cannot interpret, or two entries naming one
// event, is refused at upload rather than skipped.
func TestReferenceValuesRecord_RefusesEntriesItCannotPlace(t *testing.T) {
	t.Run("OIDKey", func(t *testing.T) {
		manifest := mixedManifest(0)
		manifest.ReferenceValues[1].Measurements[0].Key = refvalue.MeasurementKey{Kind: refvalue.KeyKindOID, String: "1.2.3.4"}
		_, err := referenceValuesRecord("mixed", []byte("signed"), manifest, time.Now())
		assert.ErrorIs(t, err, errStageKey)
	})
	t.Run("SameEventTwice", func(t *testing.T) {
		manifest := mixedManifest(0)
		firmware, boot := uint64(0), uint64(1)
		twin := manifest.ReferenceValues[1]
		manifest.ReferenceValues[1].Environment.Layer = &firmware
		twin.Environment.Layer, twin.Environment.Model = &boot, "kernel"
		manifest.ReferenceValues = append(manifest.ReferenceValues, twin)
		_, err := referenceValuesRecord("mixed", []byte("signed"), manifest, time.Now())
		assert.ErrorIs(t, err, errStageDuplicate)
	})
	// An entry keyed by a file path names no event: it would drop out of
	// the stage-table appraisal unjudged, and is refused instead.
	t.Run("PathKey", func(t *testing.T) {
		manifest := mixedManifest(0)
		manifest.ReferenceValues[1].Measurements[0].Key = refvalue.MeasurementKey{Kind: refvalue.KeyKindPath, String: "/boot/vmlinuz"}
		_, err := referenceValuesRecord("mixed", []byte("signed"), manifest, time.Now())
		assert.ErrorIs(t, err, errStageKey)
	})
	// A stage claim is made under the entry's name: an entry with none
	// would be signed as a measured stage that names nothing.
	t.Run("NoStageName", func(t *testing.T) {
		manifest := mixedManifest(0)
		manifest.ReferenceValues[1].Environment.Model = ""
		_, err := referenceValuesRecord("mixed", []byte("signed"), manifest, time.Now())
		assert.ErrorIs(t, err, errStageName)
	})
	// No parsed event log holds more than evidence.MaxEvents events, so a
	// position at or past it could never be judged.
	t.Run("PositionPastAnyLog", func(t *testing.T) {
		manifest := mixedManifest(0)
		past := uint64(evidence.MaxEvents)
		manifest.ReferenceValues[1].Environment.Index = &past
		_, err := referenceValuesRecord("mixed", []byte("signed"), manifest, time.Now())
		assert.ErrorIs(t, err, errStagePosition)
		last := past - 1
		manifest.ReferenceValues[1].Environment.Index = &last
		_, err = referenceValuesRecord("mixed", []byte("signed"), manifest, time.Now())
		assert.NoError(t, err)
	})
}

// A component a quote could never be judged against is refused at upload,
// as it was before components were judged: here, a register past PCR 23.
func TestReferenceValuesRecord_RefusesComponentOutsideTheBank(t *testing.T) {
	record, err := referenceValuesRecord("mixed", []byte("signed"), mixedManifest(24), time.Now())
	assert.Nil(t, record)
	require.ErrorIs(t, err, ErrReferenceValuesRejected)
	assert.ErrorIs(t, err, refvalue.ErrPCRIndex)
}

// mixedManifest holds a final SHA-256 value for PCR 0 and one component on
// register pcr.
func mixedManifest(pcr uint64) *refvalue.Manifest {
	final := sha256.Sum256([]byte("pcr 0"))
	component := sha256.Sum256([]byte("kernel image"))
	ordinal := uint64(2)
	return &refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{
		{Measurements: []refvalue.Measurement{{
			Key:     refvalue.MeasurementKey{Kind: refvalue.KeyKindUint, Uint: 0, String: "0"},
			Digests: []refvalue.Digest{{Algorithm: swid.Sha256, Value: final[:]}},
		}}},
		{Environment: refvalue.Environment{Model: "kernel", Index: &ordinal}, Measurements: []refvalue.Measurement{{
			Key:     refvalue.MeasurementKey{Kind: refvalue.KeyKindUint, Uint: pcr, String: strconv.FormatUint(pcr, 10)},
			Digests: []refvalue.Digest{{Algorithm: swid.Sha256, Value: component[:]}},
		}}},
	}}
}
