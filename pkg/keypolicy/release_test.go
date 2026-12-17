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
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validCondition() *ReleasePolicy {
	return &ReleasePolicy{
		PlatformClasses:    []string{"sev-snp"},
		ReferenceValues:    []string{"payments-cvm-2026-12"},
		LaunchMeasurements: [][]byte{{0x01, 0x02, 0x03}},
		ForbidExceptions:   true,
		MinTCB:             []byte{0x07},
		MaxEvidenceAge:     5 * time.Minute,
	}
}

// The release condition is a field of the key's policy: it is stored and
// loaded with the record, not in a second store.
func TestReleasePolicyRoundTripsThroughStore(t *testing.T) {
	ctx := context.Background()
	s, raw := newTestStore(t)

	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, AllowedOperations: []Operation{OpReleaseKey}, Release: validCondition()}
	require.NoError(t, s.Put(ctx, "acme", rec))

	got, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	require.NotNil(t, got.Policy)
	assert.Equal(t, validCondition(), got.Policy.Release)
	assert.Equal(t, []Operation{OpReleaseKey}, got.Policy.AllowedOperations)

	count, err := raw.Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, count, "the condition adds no second record")
}

// The JSON names are the stored form of the record; renaming one loses
// every stored condition.
func TestReleasePolicyJSONNames(t *testing.T) {
	raw, err := json.Marshal(validCondition())
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &fields))
	for _, name := range []string{"platform_classes", "reference_values", "launch_measurements", "forbid_exceptions", "min_tcb", "max_evidence_age"} {
		assert.Contains(t, fields, name)
	}
	assert.Len(t, fields, 6)
}

// The optional fields default as section 5 says: an empty launch list,
// exceptions not forbidden, no TCB floor and the server's maximum age are
// all valid.
func TestReleasePolicyOptionalFieldsEmpty(t *testing.T) {
	c := &ReleasePolicy{PlatformClasses: []string{"tdx"}, ReferenceValues: []string{"rv"}}
	require.NoError(t, c.Validate())
}

// A release is governed by its own operation name, which a policy may
// name, and it is not an AEAD invocation of the key.
func TestCheckReleaseKey(t *testing.T) {
	assert.Equal(t, Operation("release_key"), OpReleaseKey)
	assert.False(t, CountsTowardSafety(OpReleaseKey))

	allowed := &Record{KeyID: "k", Policy: &Policy{AllowedOperations: []Operation{OpReleaseKey}}}
	require.NoError(t, allowed.Check("alice", OpReleaseKey, 0, time.Now()))

	other := &Record{KeyID: "k", Policy: &Policy{AllowedOperations: []Operation{OpDecrypt}}}
	var denied *PolicyDeniedError
	require.ErrorAs(t, other.Check("alice", OpReleaseKey, 0, time.Now()), &denied)
	assert.Equal(t, OpReleaseKey, denied.Operation)

	used := &Record{KeyID: "k"}
	used.Use(OpReleaseKey, 0, time.Now())
	assert.Equal(t, uint64(1), used.Usage.Uses, "a release counts as one use")
	assert.Equal(t, uint64(1), used.OperationCounts[OpReleaseKey])
}

func TestReleasePolicyValidate(t *testing.T) {
	require.NoError(t, validCondition().Validate())

	cases := map[string]func(c *ReleasePolicy){
		"no platform class":      func(c *ReleasePolicy) { c.PlatformClasses = nil },
		"blank platform class":   func(c *ReleasePolicy) { c.PlatformClasses = []string{""} },
		"no reference values":    func(c *ReleasePolicy) { c.ReferenceValues = nil },
		"blank reference values": func(c *ReleasePolicy) { c.ReferenceValues = []string{" "} },
		"negative max age":       func(c *ReleasePolicy) { c.MaxEvidenceAge = -time.Second },
		"empty digest":           func(c *ReleasePolicy) { c.LaunchMeasurements[0] = nil },
		"duplicate measurement": func(c *ReleasePolicy) {
			c.LaunchMeasurements = append(c.LaunchMeasurements, []byte{0x01, 0x02, 0x03})
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := validCondition()
			mutate(c)
			err := c.Validate()
			var invalid *InvalidReleasePolicyError
			require.True(t, errors.As(err, &invalid), "got %v", err)
			assert.NotEmpty(t, invalid.Reason)
		})
	}

	var nilCondition *ReleasePolicy
	var invalid *InvalidReleasePolicyError
	assert.True(t, errors.As(nilCondition.Validate(), &invalid), "a nil condition releases nothing")
}
