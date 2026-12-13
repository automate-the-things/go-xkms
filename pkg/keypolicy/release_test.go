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

package keypolicy

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validCondition() *ReleaseCondition {
	return &ReleaseCondition{
		PlatformClasses: []string{"confidential-vm"},
		ReferenceValues: []string{"payments-cvm-2026-12"},
		LaunchMeasurements: []LaunchMeasurement{
			{Name: "launch", Digest: []byte{0x01, 0x02, 0x03}},
		},
		MaxEvidenceAgeSeconds: 300,
	}
}

// The release condition is a field of the key's policy: it is stored and
// loaded with the record, not in a second store.
func TestReleaseConditionRoundTripsThroughStore(t *testing.T) {
	ctx := context.Background()
	s, raw := newTestStore(t)

	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: validCondition()}
	require.NoError(t, s.Put(ctx, "acme", rec))

	got, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	require.NotNil(t, got.Policy)
	assert.Equal(t, validCondition(), got.Policy.Release)

	count, err := raw.Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, count, "the condition adds no second record")
}

func TestReleaseConditionMaxEvidenceAge(t *testing.T) {
	assert.Equal(t, 5*time.Minute, validCondition().MaxEvidenceAge())
}

func TestReleaseConditionValidate(t *testing.T) {
	require.NoError(t, validCondition().Validate())

	cases := map[string]func(c *ReleaseCondition){
		"no platform class":      func(c *ReleaseCondition) { c.PlatformClasses = nil },
		"blank platform class":   func(c *ReleaseCondition) { c.PlatformClasses = []string{""} },
		"no reference values":    func(c *ReleaseCondition) { c.ReferenceValues = nil },
		"blank reference values": func(c *ReleaseCondition) { c.ReferenceValues = []string{" "} },
		"zero max age":           func(c *ReleaseCondition) { c.MaxEvidenceAgeSeconds = 0 },
		"negative max age":       func(c *ReleaseCondition) { c.MaxEvidenceAgeSeconds = -1 },
		"unnamed measurement":    func(c *ReleaseCondition) { c.LaunchMeasurements[0].Name = "" },
		"empty digest":           func(c *ReleaseCondition) { c.LaunchMeasurements[0].Digest = nil },
		"duplicate measurement": func(c *ReleaseCondition) {
			c.LaunchMeasurements = append(c.LaunchMeasurements, c.LaunchMeasurements[0])
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := validCondition()
			mutate(c)
			err := c.Validate()
			var invalid *InvalidReleaseConditionError
			require.True(t, errors.As(err, &invalid), "got %v", err)
			assert.NotEmpty(t, invalid.Reason)
		})
	}

	var nilCondition *ReleaseCondition
	var invalid *InvalidReleaseConditionError
	assert.True(t, errors.As(nilCondition.Validate(), &invalid), "a nil condition releases nothing")
}
