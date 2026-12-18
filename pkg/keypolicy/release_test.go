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

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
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

// A record whose release condition does not validate is refused by Put and
// CompareAndPut, and the stored record stays as it was.
func TestStoreRefusesInvalidReleaseCondition(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)

	bad := validCondition()
	bad.MinRootClass = claims.RootVirtual // no boundary named

	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: bad}
	var invalid *InvalidReleaseConditionError
	require.ErrorAs(t, s.Put(ctx, "acme", rec), &invalid)
	_, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	assert.False(t, found, "a refused Put stores nothing")

	swapped, err := s.CompareAndPut(ctx, "acme", nil, rec)
	require.ErrorAs(t, err, &invalid)
	assert.False(t, swapped)

	good := Implicit("k", "software")
	good.Policy = &Policy{Version: 1, Release: validCondition()}
	require.NoError(t, s.Put(ctx, "acme", good))
	stored, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)

	next := stored.Clone()
	next.Policy.Release = bad
	swapped, err = s.CompareAndPut(ctx, "acme", stored, next)
	require.ErrorAs(t, err, &invalid)
	assert.False(t, swapped)
	require.ErrorAs(t, s.Put(ctx, "acme", next), &invalid)

	after, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	assert.Equal(t, validCondition(), after.Policy.Release, "the refused update leaves the stored condition")
}


// A record stored with a release condition that no longer validates can
// still be revoked or disabled: a write that keeps the stored condition
// unchanged is not refused for it, while a write that changes it still is.
func TestStoreKeepsUnchangedStoredReleaseCondition(t *testing.T) {
	ctx := context.Background()
	s, raw := newTestStore(t)

	bad := validCondition()
	bad.MinRootClass = claims.RootVirtual // no boundary named
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: bad}
	name, err := recordName("acme", rec.Backend, rec.KeyID)
	require.NoError(t, err)
	require.NoError(t, raw.Save(ctx, &Entity{Name: name, Record: *rec}))

	stored, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)

	disabled := stored.Clone()
	disabled.Status = StatusDisabled
	swapped, err := s.CompareAndPut(ctx, "acme", stored, disabled)
	require.NoError(t, err, "disabling keeps the stored condition")
	require.True(t, swapped)

	revoked := disabled.Clone()
	revoked.Status = StatusRevoked
	require.NoError(t, s.Put(ctx, "acme", revoked), "revoking keeps the stored condition")
	after, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	assert.Equal(t, StatusRevoked, after.Status)

	changed := after.Clone()
	changed.Policy.Release.VTPMBoundaries = []string{"svsm"}
	var invalid *InvalidReleaseConditionError
	require.ErrorAs(t, s.Put(ctx, "acme", changed), &invalid)
	swapped, err = s.CompareAndPut(ctx, "acme", after, changed)
	require.ErrorAs(t, err, &invalid)
	assert.False(t, swapped)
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

func requireInvalidCondition(t *testing.T, c *ReleaseCondition) {
	t.Helper()
	var invalid *InvalidReleaseConditionError
	require.True(t, errors.As(c.Validate(), &invalid), "condition %+v must be refused", c)
	assert.NotEmpty(t, invalid.Reason)
}

// A condition that names no root class accepts platform-rooted or better,
// never a virtual TPM.
func TestReleaseCondition_EmptyMinimumIsPlatformRooted(t *testing.T) {
	c := validCondition()
	require.NoError(t, c.Validate())
	assert.Equal(t, claims.RootPlatformRooted, c.EffectiveMinRootClass())
	assert.NotEqual(t, claims.RootVirtual, c.EffectiveMinRootClass())

	for _, class := range []claims.RootClass{claims.RootHardwareRooted, claims.RootPlatformRooted} {
		c.MinRootClass = class
		require.NoError(t, c.Validate(), class)
		assert.Equal(t, class, c.EffectiveMinRootClass())
	}
}

// Accepting a virtual result needs at least one accepted boundary.
func TestReleaseCondition_VirtualNeedsABoundary(t *testing.T) {
	c := validCondition()
	c.MinRootClass = claims.RootVirtual
	requireInvalidCondition(t, c)

	c.VTPMBoundaries = []string{}
	requireInvalidCondition(t, c)

	for _, b := range []string{claims.BoundaryHypervisor, claims.BoundaryInGuestSVSM, claims.BoundaryInGuestSoftware, "paravisor:openhcl"} {
		c.VTPMBoundaries = []string{b}
		require.NoError(t, c.Validate(), b)
	}
	c.VTPMBoundaries = []string{claims.BoundaryHypervisor, "paravisor:openhcl"}
	require.NoError(t, c.Validate())
}

// A boundary is named only when a virtual result is accepted.
func TestReleaseCondition_BoundaryNeedsVirtual(t *testing.T) {
	for _, class := range []claims.RootClass{"", claims.RootPlatformRooted, claims.RootHardwareRooted} {
		c := validCondition()
		c.MinRootClass = class
		c.VTPMBoundaries = []string{claims.BoundaryHypervisor}
		requireInvalidCondition(t, c)
	}
}

func TestReleaseCondition_UnknownNamesRefused(t *testing.T) {
	for _, class := range []claims.RootClass{"hardware", "Virtual", "firmware-rooted", " "} {
		c := validCondition()
		c.MinRootClass = class
		requireInvalidCondition(t, c)
	}
	for _, b := range []string{"", "paravisor:", "paravisor", "hypervisor ", "in-guest", "svsm"} {
		c := validCondition()
		c.MinRootClass = claims.RootVirtual
		c.VTPMBoundaries = []string{b}
		requireInvalidCondition(t, c)

		c.VTPMBoundaries = []string{claims.BoundaryHypervisor, b}
		requireInvalidCondition(t, c)
	}
}

// A condition stored before the root class fields existed still reads,
// validates and means platform-rooted or better; written back, it carries
// no new field.
func TestReleaseCondition_OldRecordReads(t *testing.T) {
	stored := []byte(`{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":60}`)
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal(stored, &c))
	require.NoError(t, c.Validate())
	assert.Empty(t, c.MinRootClass)
	assert.Empty(t, c.VTPMBoundaries)
	assert.Equal(t, claims.RootPlatformRooted, c.EffectiveMinRootClass())

	out, err := json.Marshal(&c)
	require.NoError(t, err)
	assert.JSONEq(t, string(stored), string(out))

	withFields := []byte(`{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":60,` +
		`"min_root_class":"virtual","vtpm_boundaries":["in-guest-svsm"]}`)
	var v ReleaseCondition
	require.NoError(t, json.Unmarshal(withFields, &v))
	require.NoError(t, v.Validate())
	assert.Equal(t, claims.RootVirtual, v.MinRootClass)
	assert.Equal(t, []string{claims.BoundaryInGuestSVSM}, v.VTPMBoundaries)
}
