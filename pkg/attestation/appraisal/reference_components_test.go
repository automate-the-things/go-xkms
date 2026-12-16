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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// A CoRIM that mixes final PCR values with component measurements is
// refused at upload: quote appraisal compares final PCR values only, so
// storing it would let a quote pass without the components being checked.
func TestReferenceValuesRecord_RefusesComponentMeasurements(t *testing.T) {
	final := sha256.Sum256([]byte("pcr 0"))
	component := sha256.Sum256([]byte("kernel image"))
	ordinal := uint64(2)
	manifest := &refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{
		{Measurements: []refvalue.Measurement{{
			Key:     refvalue.MeasurementKey{Kind: refvalue.KeyKindUint, Uint: 0, String: "0"},
			Digests: []refvalue.Digest{{Algorithm: swid.Sha256, Value: final[:]}},
		}}},
		{Environment: refvalue.Environment{Index: &ordinal}, Measurements: []refvalue.Measurement{{
			Key:     refvalue.MeasurementKey{Kind: refvalue.KeyKindUint, Uint: 7, String: "7"},
			Digests: []refvalue.Digest{{Algorithm: swid.Sha256, Value: component[:]}},
		}}},
	}}

	record, err := referenceValuesRecord("mixed", []byte("signed"), manifest, time.Now())
	assert.Nil(t, record)
	require.ErrorIs(t, err, ErrReferenceValuesRejected)
	assert.Contains(t, err.Error(), "component")
}
