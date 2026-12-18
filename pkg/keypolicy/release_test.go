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

// virtualCondition is a valid condition that releases to a virtual TPM
// behind any of boundaries.
func virtualCondition(boundaries ...string) *ReleaseCondition {
	c := validCondition()
	c.MinRootClass = claims.RootVirtual
	c.VTPMBoundaries = boundaries
	return c
}

// A valid condition naming a root class and accepted boundaries keeps both
// through the store: when created by Put and by CompareAndPut, and when
// updated by CompareAndPut.
func TestReleaseConditionClassAndBoundariesRoundTripThroughStore(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)

	load := func(keyID string) *ReleaseCondition {
		t.Helper()
		got, found, err := s.Load(ctx, "acme", "software", keyID)
		require.NoError(t, err)
		require.True(t, found)
		require.NotNil(t, got.Policy)
		require.NotNil(t, got.Policy.Release)
		return got.Policy.Release
	}

	put := Implicit("put", "software")
	put.Policy = &Policy{Version: 1, Release: virtualCondition(claims.BoundaryInGuestSVSM, claims.BoundaryHypervisor)}
	require.NoError(t, s.Put(ctx, "acme", put))
	got := load("put")
	assert.Equal(t, claims.RootVirtual, got.MinRootClass)
	assert.Equal(t, []string{claims.BoundaryInGuestSVSM, claims.BoundaryHypervisor}, got.VTPMBoundaries)
	assert.Equal(t, virtualCondition(claims.BoundaryInGuestSVSM, claims.BoundaryHypervisor), got)

	created := Implicit("cas", "software")
	created.Policy = &Policy{Version: 1, Release: virtualCondition(claims.BoundaryInGuestSVSM)}
	swapped, err := s.CompareAndPut(ctx, "acme", nil, created)
	require.NoError(t, err)
	require.True(t, swapped)
	got = load("cas")
	assert.Equal(t, claims.RootVirtual, got.MinRootClass)
	assert.Equal(t, []string{claims.BoundaryInGuestSVSM}, got.VTPMBoundaries)

	stored, found, err := s.Load(ctx, "acme", "software", "cas")
	require.NoError(t, err)
	require.True(t, found)
	updated := *stored
	updated.Policy = &Policy{Version: 2, Release: virtualCondition(claims.BoundaryHypervisor, claims.BoundaryInGuestSVSM)}
	swapped, err = s.CompareAndPut(ctx, "acme", stored, &updated)
	require.NoError(t, err)
	require.True(t, swapped)
	got = load("cas")
	assert.Equal(t, claims.RootVirtual, got.MinRootClass)
	assert.Equal(t, []string{claims.BoundaryHypervisor, claims.BoundaryInGuestSVSM}, got.VTPMBoundaries)

	stored, _, err = s.Load(ctx, "acme", "software", "cas")
	require.NoError(t, err)
	hardware := *stored
	hc := validCondition()
	hc.MinRootClass = claims.RootHardwareRooted
	hardware.Policy = &Policy{Version: 3, Release: hc}
	swapped, err = s.CompareAndPut(ctx, "acme", stored, &hardware)
	require.NoError(t, err)
	require.True(t, swapped)
	got = load("cas")
	assert.Equal(t, claims.RootHardwareRooted, got.MinRootClass)
	assert.Empty(t, got.VTPMBoundaries, "an update that drops the boundaries drops them")
}

// An invalid release condition is refused when written, by Put and by
// CompareAndPut alike, and the working policy it would replace stays.
func TestStoreRefusesInvalidReleaseCondition(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)

	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: validCondition()}
	require.NoError(t, s.Put(ctx, "acme", rec))

	invalid := Implicit("k", "software")
	bad := validCondition()
	bad.MinRootClass = claims.RootVirtual // a virtual minimum with no boundary
	invalid.Policy = &Policy{Version: 2, Release: bad}

	var refused *InvalidReleaseConditionError
	require.True(t, errors.As(s.Put(ctx, "acme", invalid), &refused), "Put must refuse the condition")

	stored, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	swapped, err := s.CompareAndPut(ctx, "acme", stored, invalid)
	require.True(t, errors.As(err, &refused), "CompareAndPut must refuse the condition: %v", err)
	assert.False(t, swapped)

	_, err = s.CompareAndPut(ctx, "acme", nil, func() *Record { r := *invalid; r.KeyID = "fresh"; return &r }())
	require.True(t, errors.As(err, &refused), "CompareAndPut of a new record must refuse the condition: %v", err)

	got, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	require.NotNil(t, got.Policy)
	assert.Equal(t, uint64(1), got.Policy.Version)
	assert.Equal(t, validCondition(), got.Policy.Release, "the working policy stays")
	_, found, err = s.Load(ctx, "acme", "software", "fresh")
	require.NoError(t, err)
	assert.False(t, found)

	// A write that leaves the stored condition as it was (a usage count)
	// is not judged on it.
	swapped, err = s.CompareAndPut(ctx, "acme", got, func() *Record { r := *got; r.Usage.Uses++; return &r }())
	require.NoError(t, err)
	assert.True(t, swapped)
}

// TestStoreCountsUsesUnderAStoredInvalidCondition: a record stored before
// Put refused invalid release conditions still has its uses counted, so its
// usage-count limit still refuses the use past it.
func TestStoreCountsUsesUnderAStoredInvalidCondition(t *testing.T) {
	ctx := context.Background()
	s, raw := newTestStore(t)
	now := time.Unix(1_700_000_000, 0)

	bad := validCondition()
	bad.MinRootClass = claims.RootVirtual // a virtual minimum with no boundary
	require.Error(t, bad.Validate())
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, MaxUsageCount: 1, Release: bad}
	name, err := recordName("acme", rec.Backend, rec.KeyID)
	require.NoError(t, err)
	require.NoError(t, raw.Save(ctx, &Entity{Name: name, Record: *rec}))

	stored, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	require.NoError(t, stored.Check("", OpSign, 0, now), "the first use is within the limit")
	next := stored.Clone()
	next.Use(OpSign, 0, now)
	swapped, err := s.CompareAndPut(ctx, "acme", stored, next)
	require.NoError(t, err, "a usage count write is not judged on the stored condition")
	require.True(t, swapped)

	got, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, uint64(1), got.Usage.Uses, "the use is counted")
	var denied *PolicyDeniedError
	assert.True(t, errors.As(got.Check("", OpSign, 0, now), &denied), "the use past the limit is refused")
	assert.Equal(t, bad, got.Policy.Release, "the stored condition is left as it was")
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
	assert.Equal(t, claims.RootPlatformRooted, c.effectiveMinRootClass())
	assert.NotEqual(t, claims.RootVirtual, c.effectiveMinRootClass())

	for _, class := range []claims.RootClass{claims.RootHardwareRooted, claims.RootPlatformRooted} {
		c.MinRootClass = class
		require.NoError(t, c.Validate(), class)
		assert.Equal(t, class, c.effectiveMinRootClass())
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
	assert.Equal(t, claims.RootPlatformRooted, c.effectiveMinRootClass())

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

// A record stored with a release condition that no longer validates can
// still be revoked or disabled: a write that keeps the stored condition
// unchanged is not refused for it, while one that re-enables the key or
// changes the condition still is.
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

	// Re-enabling the key under the stored condition is refused: it would
	// make the key releasable under a condition the store would not take.
	var invalid *InvalidReleaseConditionError
	reenabled := disabled.Clone()
	reenabled.Status = StatusEnabled
	swapped, err = s.CompareAndPut(ctx, "acme", disabled, reenabled)
	require.ErrorAs(t, err, &invalid, "re-enabling under an invalid condition")
	assert.False(t, swapped)
	require.ErrorAs(t, s.Put(ctx, "acme", reenabled), &invalid)
	still, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	assert.Equal(t, StatusDisabled, still.Status, "the refused re-enable leaves the key disabled")

	revoked := disabled.Clone()
	revoked.Status = StatusRevoked
	require.NoError(t, s.Put(ctx, "acme", revoked), "revoking keeps the stored condition")
	after, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	assert.Equal(t, StatusRevoked, after.Status)

	changed := after.Clone()
	changed.Policy.Release.VTPMBoundaries = []string{"svsm"}
	require.ErrorAs(t, s.Put(ctx, "acme", changed), &invalid)
	swapped, err = s.CompareAndPut(ctx, "acme", after, changed)
	require.ErrorAs(t, err, &invalid)
	assert.False(t, swapped)
}
