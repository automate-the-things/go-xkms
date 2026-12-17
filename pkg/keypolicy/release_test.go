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
		PlatformClasses:       []string{"confidential-vm"},
		ReferenceValues:       []string{"payments-cvm-2026-12"},
		LaunchMeasurements:    [][]byte{{0x01, 0x02, 0x03}},
		ForbidExceptions:      true,
		MinTCB:                map[string]TCB{"confidential-vm": {"snp": 22, "microcode": 213}},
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
	c := validCondition()
	c.MaxEvidenceAgeSeconds = 0
	assert.Zero(t, c.MaxEvidenceAge(), "zero leaves the server's maximum to apply")
}

// A TCB meets a floor when it reports every component the floor names at
// the same or a higher version; a missing component never meets it.
func TestTCB_Meets(t *testing.T) {
	floor := TCB{"snp": 22, "microcode": 213}
	assert.True(t, TCB{"snp": 22, "microcode": 213}.Meets(floor))
	assert.True(t, TCB{"snp": 23, "microcode": 214, "tee": 1}.Meets(floor))
	assert.False(t, TCB{"snp": 21, "microcode": 250}.Meets(floor))
	assert.False(t, TCB{"snp": 30}.Meets(floor), "a missing component is below the floor")
	assert.True(t, TCB(nil).Meets(nil))
}

func TestReleaseCondition_Validate(t *testing.T) {
	require.NoError(t, validCondition().Validate())

	valid := map[string]func(c *ReleaseCondition){
		"zero max age is the server maximum": func(c *ReleaseCondition) { c.MaxEvidenceAgeSeconds = 0 },
		"no launch condition":                func(c *ReleaseCondition) { c.LaunchMeasurements = nil },
		"exceptions do not block":            func(c *ReleaseCondition) { c.ForbidExceptions = false },
		"no TCB floor":                       func(c *ReleaseCondition) { c.MinTCB = nil },
	}
	for name, mutate := range valid {
		t.Run(name, func(t *testing.T) {
			c := validCondition()
			mutate(c)
			require.NoError(t, c.Validate())
		})
	}

	cases := map[string]func(c *ReleaseCondition){
		"no platform class":      func(c *ReleaseCondition) { c.PlatformClasses = nil },
		"blank platform class":   func(c *ReleaseCondition) { c.PlatformClasses = []string{""} },
		"no reference values":    func(c *ReleaseCondition) { c.ReferenceValues = nil },
		"blank reference values": func(c *ReleaseCondition) { c.ReferenceValues = []string{" "} },
		"negative max age":       func(c *ReleaseCondition) { c.MaxEvidenceAgeSeconds = -1 },
		"empty digest":           func(c *ReleaseCondition) { c.LaunchMeasurements[0] = nil },
		"duplicate measurement": func(c *ReleaseCondition) {
			c.LaunchMeasurements = append(c.LaunchMeasurements, []byte{0x01, 0x02, 0x03})
		},
		"TCB floor for a class not admitted": func(c *ReleaseCondition) { c.MinTCB["tdx"] = TCB{"tee": 1} },
		"TCB floor with no component":        func(c *ReleaseCondition) { c.MinTCB["confidential-vm"] = TCB{} },
		"TCB floor with an unnamed component": func(c *ReleaseCondition) {
			c.MinTCB["confidential-vm"] = TCB{" ": 1}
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
