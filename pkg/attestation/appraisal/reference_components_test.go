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
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// A CoRIM that mixes final PCR values with component measurements is stored:
// quote appraisal compares each component with the event the replayed log
// holds at its position. The registers it covers are the final values'.
func TestReferenceValuesRecord_StoresComponentMeasurements(t *testing.T) {
	record, err := referenceValuesRecord("mixed", []byte("signed"), mixedManifest(7), time.Now())
	require.NoError(t, err)
	assert.Equal(t, []uint32{0}, record.PCRIndices)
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
		{Environment: refvalue.Environment{Index: &ordinal}, Measurements: []refvalue.Measurement{{
			Key:     refvalue.MeasurementKey{Kind: refvalue.KeyKindUint, Uint: pcr, String: strconv.FormatUint(pcr, 10)},
			Digests: []refvalue.Digest{{Algorithm: swid.Sha256, Value: component[:]}},
		}}},
	}}
}
