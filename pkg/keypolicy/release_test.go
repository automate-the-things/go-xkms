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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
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

// The root class fields are stored with the condition: an explicit
// hardware-rooted minimum, and a virtual minimum with its boundaries, read
// back as written, so a reload never lowers the effective minimum.
func TestReleaseCondition_RootClassFieldsRoundTripThroughStore(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)

	hardware := validCondition()
	hardware.MinRootClass = claims.RootHardwareRooted
	virtual := validCondition()
	virtual.MinRootClass = claims.RootVirtual
	virtual.VTPMBoundaries = []string{claims.BoundaryInGuestSVSM, "paravisor:openhcl"}

	for keyID, cond := range map[string]*ReleaseCondition{"hw": hardware, "vtpm": virtual} {
		rec := Implicit(keyID, "software")
		rec.Policy = &Policy{Version: 1, Release: cond}
		require.NoError(t, s.Put(ctx, "acme", rec), keyID)

		got, found, err := s.Load(ctx, "acme", "software", keyID)
		require.NoError(t, err)
		require.True(t, found)
		require.NotNil(t, got.Policy)
		require.NotNil(t, got.Policy.Release)
		assert.Equal(t, cond.MinRootClass, got.Policy.Release.MinRootClass, keyID)
		assert.Equal(t, cond.VTPMBoundaries, got.Policy.Release.VTPMBoundaries, keyID)
		assert.Equal(t, cond.EffectiveMinRootClass(), got.Policy.Release.EffectiveMinRootClass(), keyID)
	}
}

// A policy write refuses a release condition the release path would refuse,
// so a stored policy never leaves its key unavailable; a refused
// replacement leaves the stored record as it was.
func TestReleaseCondition_InvalidConditionRefusedAtWrite(t *testing.T) {
	invalid := map[string]func(c *ReleaseCondition){
		"virtual without boundary": func(c *ReleaseCondition) { c.MinRootClass = claims.RootVirtual },
		"virtual with repeated boundary": func(c *ReleaseCondition) {
			c.MinRootClass = claims.RootVirtual
			c.VTPMBoundaries = []string{claims.BoundaryHypervisor, claims.BoundaryHypervisor}
		},
		"max age overflows a duration": func(c *ReleaseCondition) { c.MaxEvidenceAgeSeconds = maxEvidenceAgeSeconds + 1 },
	}
	for name, mutate := range invalid {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, raw := newTestStore(t)

			bad := validCondition()
			mutate(bad)
			badRec := Implicit("k", "software")
			badRec.Policy = &Policy{Version: 2, Release: bad}

			// No record yet: neither write stores the invalid one.
			requireInvalidWrite(t, s.Put(ctx, "acme", badRec))
			swapped, err := s.CompareAndPut(ctx, "acme", nil, badRec)
			requireInvalidWrite(t, err)
			assert.False(t, swapped)
			count, err := raw.Count(ctx)
			require.NoError(t, err)
			assert.Zero(t, count, "a refused write stores nothing")

			// A stored record survives a refused replacement by either write.
			good := Implicit("k", "software")
			good.Policy = &Policy{Version: 1, Release: validCondition()}
			require.NoError(t, s.Put(ctx, "acme", good))

			requireInvalidWrite(t, s.Put(ctx, "acme", badRec))
			swapped, err = s.CompareAndPut(ctx, "acme", good, badRec)
			requireInvalidWrite(t, err)
			assert.False(t, swapped)

			got, found, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			require.True(t, found)
			assert.Equal(t, good.Policy, got.Policy, "the previous record is kept")
		})
	}
}

// A policy write refuses a condition that omits the maximum evidence age, as
// the release refuses it: neither write path stores it, and a working
// condition is never replaced by it, so a write never leaves the key
// releasing nothing. A server-configured default age is #3447.
func TestReleaseCondition_OmittedAgeRefusedAtWrite(t *testing.T) {
	ctx := context.Background()
	s, raw := newTestStore(t)
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"]}`), &c))
	require.Zero(t, c.MaxEvidenceAgeSeconds)
	requireInvalidCondition(t, &c)

	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: &c}
	requireInvalidWrite(t, s.Put(ctx, "acme", rec))
	swapped, err := s.CompareAndPut(ctx, "acme", nil, rec)
	requireInvalidWrite(t, err)
	assert.False(t, swapped)
	count, err := raw.Count(ctx)
	require.NoError(t, err)
	assert.Zero(t, count, "a refused write stores nothing")

	// A working condition is never replaced by one that omits the age.
	good := Implicit("k", "software")
	good.Policy = &Policy{Version: 1, Release: validCondition()}
	require.NoError(t, s.Put(ctx, "acme", good))
	requireInvalidWrite(t, s.Put(ctx, "acme", rec))
	swapped, err = s.CompareAndPut(ctx, "acme", good, rec)
	requireInvalidWrite(t, err)
	assert.False(t, swapped)
	got, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, good.Policy, got.Policy, "the working condition is kept")
	require.NoError(t, got.Policy.Release.Validate())
}

// A paravisor boundary must name its provider: a virtual condition whose
// only boundary is the prefix with a blank or whitespace provider is refused
// by both write paths and by Validate, and stores nothing.
func TestReleaseCondition_BlankParavisorProviderRefusedAtWrite(t *testing.T) {
	for _, b := range []string{"paravisor:", "paravisor: ", "paravisor:\t", "paravisor:  \n"} {
		t.Run(b, func(t *testing.T) {
			ctx := context.Background()
			s, raw := newTestStore(t)

			c := validCondition()
			c.MinRootClass = claims.RootVirtual
			c.VTPMBoundaries = []string{b}
			requireInvalidCondition(t, c)

			rec := Implicit("k", "software")
			rec.Policy = &Policy{Version: 1, Release: c}
			requireInvalidWrite(t, s.Put(ctx, "acme", rec))
			swapped, err := s.CompareAndPut(ctx, "acme", nil, rec)
			requireInvalidWrite(t, err)
			assert.False(t, swapped)
			count, err := raw.Count(ctx)
			require.NoError(t, err)
			assert.Zero(t, count, "a refused write stores nothing")
		})
	}
}

// A policy with no release condition is still written: it releases nothing.
func TestReleaseCondition_NilConditionWrites(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1}
	require.NoError(t, s.Put(ctx, "acme", rec))
	swapped, err := s.CompareAndPut(ctx, "acme", nil, Implicit("k2", "software"))
	require.NoError(t, err)
	assert.True(t, swapped)
}

// A record stored before conditions were checked at write can still be
// swapped by a write that leaves its condition as it is (a claim, a
// revocation), but not by one that keeps it invalid while changing it.
func TestReleaseCondition_UnchangedConditionSwaps(t *testing.T) {
	ctx := context.Background()
	s, raw := newTestStore(t)

	bad := validCondition()
	bad.MinRootClass = claims.RootVirtual
	old := Implicit("k", "software")
	old.Policy = &Policy{Version: 1, Release: bad}
	name, err := recordName("acme", "software", "k")
	require.NoError(t, err)
	require.NoError(t, raw.Save(ctx, &Entity{Name: name, Record: *old}))

	next := old.Clone()
	next.Status = StatusDisabled
	swapped, err := s.CompareAndPut(ctx, "acme", old, next)
	require.NoError(t, err)
	assert.True(t, swapped, "a write that keeps the condition reaches the old record")

	changed := next.Clone()
	changed.Policy.Release.VTPMBoundaries = []string{claims.BoundaryHypervisor, claims.BoundaryHypervisor}
	swapped, err = s.CompareAndPut(ctx, "acme", next, changed)
	requireInvalidWrite(t, err)
	assert.False(t, swapped)
}

func requireInvalidWrite(t *testing.T, err error) {
	t.Helper()
	var invalid *InvalidReleaseConditionError
	require.True(t, errors.As(err, &invalid), "got %v", err)
	assert.NotEmpty(t, invalid.Reason)
}

func TestReleaseConditionMaxEvidenceAge(t *testing.T) {
	assert.Equal(t, 5*time.Minute, validCondition().MaxEvidenceAge())
}

// A maximum evidence age too large to be a time.Duration is refused by
// Validate and by both write paths, which store nothing; the largest
// whole-second age that fits is accepted and stays a positive duration.
func TestReleaseCondition_AgeOverflowRefused(t *testing.T) {
	const largest = int64(9223372036)
	require.Equal(t, int64(math.MaxInt64/time.Second), largest)

	fits := validCondition()
	fits.MaxEvidenceAgeSeconds = largest
	require.NoError(t, fits.Validate())
	assert.Positive(t, fits.MaxEvidenceAge())

	ctx := context.Background()
	s, raw := newTestStore(t)
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: fits}
	require.NoError(t, s.Put(ctx, "acme", rec))

	over := validCondition()
	over.MaxEvidenceAgeSeconds = largest + 1
	requireInvalidCondition(t, over)
	overRec := Implicit("k2", "software")
	overRec.Policy = &Policy{Version: 1, Release: over}
	requireInvalidWrite(t, s.Put(ctx, "acme", overRec))
	swapped, err := s.CompareAndPut(ctx, "acme", nil, overRec)
	requireInvalidWrite(t, err)
	assert.False(t, swapped)
	count, err := raw.Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, int(count), "the overflowing condition is not stored")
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

func TestReleaseCondition_RepeatedBoundaryRefused(t *testing.T) {
	for _, b := range []string{claims.BoundaryHypervisor, claims.BoundaryInGuestSVSM, "paravisor:openhcl"} {
		t.Run(b, func(t *testing.T) {
			ctx := context.Background()
			s, raw := newTestStore(t)
			c := validCondition()
			c.MinRootClass = claims.RootVirtual
			c.VTPMBoundaries = []string{b, claims.BoundaryInGuestSoftware, b}

			rec := Implicit("k", "software")
			rec.Policy = &Policy{Version: 1, Release: c}
			requireInvalidWrite(t, s.Put(ctx, "acme", rec))
			swapped, err := s.CompareAndPut(ctx, "acme", nil, rec)
			requireInvalidWrite(t, err)
			assert.False(t, swapped)
			count, err := raw.Count(ctx)
			require.NoError(t, err)
			assert.Zero(t, count, "a refused write stores nothing")

			c.VTPMBoundaries = []string{b, claims.BoundaryInGuestSoftware}
			require.NoError(t, s.Put(ctx, "acme", rec))
		})
	}
}


// A condition stored with a repeated vTPM boundary before writes refused one
// still validates, so the release still judges it, and a write that leaves
// it as it was (a usage count) still lands.
func TestReleaseCondition_StoredRepeatedBoundaryStillReleases(t *testing.T) {
	ctx := context.Background()
	s, raw := newTestStore(t)
	c := validCondition()
	c.MinRootClass = claims.RootVirtual
	c.VTPMBoundaries = []string{claims.BoundaryHypervisor, claims.BoundaryHypervisor}
	require.NoError(t, c.Validate(), "the release judges a stored repeat as before")

	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: c}
	name, err := recordName("acme", rec.Backend, rec.KeyID)
	require.NoError(t, err)
	require.NoError(t, raw.Save(ctx, &Entity{Name: name, Record: *rec}))

	stored, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	next := stored.Clone()
	next.Usage.Uses++
	swapped, err := s.CompareAndPut(ctx, "acme", stored, next)
	require.NoError(t, err)
	assert.True(t, swapped)
	require.NoError(t, s.Put(ctx, "acme", next), "a Put that keeps the stored condition lands")
}

// A condition that names a member twice is refused, whatever case either
// name is in and whichever value is null: a null after an explicit minimum
// root class never keeps the lower stored one.
func TestReleaseCondition_RepeatedMemberRefused(t *testing.T) {
	stored := validCondition()
	for _, body := range []string{
		`{"min_root_class":"hardware-rooted","MIN_ROOT_CLASS":null}`,
		`{"MIN_ROOT_CLASS":null,"min_root_class":"hardware-rooted"}`,
		`{"min_root_class":"hardware-rooted","min_root_class":null}`,
		`{"min_root_class":"hardware-rooted","min_root_class":"platform-rooted"}`,
		`{"launch_measurements":[],"Launch_Measurements":null}`,
	} {
		t.Run(body, func(t *testing.T) {
			update := *stored
			assert.Error(t, json.Unmarshal([]byte(body), &update))
			assert.Equal(t, *stored, update, "a refused update leaves the condition as it was")
		})
	}
	update := *stored
	require.NoError(t, json.Unmarshal([]byte(`{"min_root_class":"hardware-rooted"}`), &update))
	assert.Equal(t, claims.RootHardwareRooted, update.EffectiveMinRootClass())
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

// A condition an earlier version stored reads back through the Store: it
// means platform-rooted or better, a stored zero age still releases nothing,
// and a swap that keeps the condition succeeds against the stored bytes and
// writes it back unchanged, with no new field.
func TestReleaseCondition_OldRecordReads(t *testing.T) {
	ctx := context.Background()
	// A record written before the root class fields existed.
	release := `{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":60}`
	s, kv := storeWithStoredRelease(t, json.RawMessage(release))

	got, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	c := got.Policy.Release
	require.NotNil(t, c)
	assert.Empty(t, c.MinRootClass)
	assert.Empty(t, c.VTPMBoundaries)
	assert.Equal(t, claims.RootPlatformRooted, c.EffectiveMinRootClass())
	require.NoError(t, c.Validate())

	// A swap that leaves the condition unchanged writes it back as it was
	// stored.
	next := got.Clone()
	next.Policy.Version++
	swapped, err := s.CompareAndPut(ctx, "acme", got, next)
	require.NoError(t, err)
	require.True(t, swapped)
	assert.JSONEq(t, release, string(storedRelease(t, kv)))

	// The root class fields read back through the store too.
	withFields := `{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":60,` +
		`"min_root_class":"virtual","vtpm_boundaries":["in-guest-svsm"]}`
	s, _ = storeWithStoredRelease(t, json.RawMessage(withFields))
	got, found, err = s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	require.NoError(t, got.Policy.Release.Validate())
	assert.Equal(t, claims.RootVirtual, got.Policy.Release.MinRootClass)
	assert.Equal(t, []string{claims.BoundaryInGuestSVSM}, got.Policy.Release.VTPMBoundaries)
}

// A loaded record whose earlier version stored a zero age is repaired by
// setting a positive age: the clone validates and CompareAndPut stores it,
// with the age written as set. Setting the age back to zero is refused again.
// storeWithStoredRelease returns a store holding the record of key k whose
// stored release condition is exactly release, as an earlier version wrote
// it, and the key-value store under it.
func storeWithStoredRelease(t *testing.T, release json.RawMessage) (*Store, qrdbsdk.KVStore) {
	t.Helper()
	ctx := context.Background()
	kv := qrdbsdk.NewMemoryKVStore()
	s, err := NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: validCondition()}
	require.NoError(t, s.Put(ctx, "acme", rec))

	// The condition is replaced in the stored bytes themselves, so the
	// record is laid out as the store wrote it and only the condition is
	// the earlier version's.
	key, _ := storedEntity(t, kv)
	stored, err := kv.Get(ctx, key)
	require.NoError(t, err)
	current, err := json.Marshal(validCondition())
	require.NoError(t, err)
	require.Equal(t, 1, bytes.Count(stored, current), "the stored record holds the condition once")
	require.NoError(t, kv.Put(ctx, key, bytes.Replace(stored, current, release, 1)))
	return s, kv
}

// storedEntity returns the key and decoded value of the one stored policy
// record in kv.
func storedEntity(t *testing.T, kv qrdbsdk.KVStore) (string, map[string]any) {
	t.Helper()
	var key string
	var entity map[string]any
	require.NoError(t, kv.Scan(context.Background(), "", func(k string, v []byte) error {
		var m map[string]any
		if json.Unmarshal(v, &m) != nil {
			return nil
		}
		if p, ok := m["policy"].(map[string]any); ok && p["release"] != nil {
			require.Empty(t, key, "one stored record")
			key, entity = k, m
		}
		return nil
	}))
	require.NotEmpty(t, key, "the record is stored")
	return key, entity
}

// storedRelease returns the release condition as stored in kv.
func storedRelease(t *testing.T, kv qrdbsdk.KVStore) []byte {
	t.Helper()
	_, entity := storedEntity(t, kv)
	out, err := json.Marshal(entity["policy"].(map[string]any)["release"])
	require.NoError(t, err)
	return out
}

func TestReleaseCondition_RefusedUpdateKeepsLaunchDigest(t *testing.T) {
	stored := validCondition()
	stored.MinRootClass = claims.RootVirtual
	stored.VTPMBoundaries = []string{claims.BoundaryInGuestSVSM}
	want := slices.Clone(stored.LaunchMeasurements[0].Digest)
	name := stored.LaunchMeasurements[0].Name

	// The update is decoded onto a copy that shares the stored condition's
	// lists, then refused.
	update := *stored
	body := fmt.Sprintf(`{"platform_classes":["confidential-vm"],"reference_values":["payments-cvm-2026-12"],`+
		`"launch_measurements":[{"name":%q,"digest":[9,9,9]}],"max_evidence_age_seconds":-1}`, name)
	require.NoError(t, json.Unmarshal([]byte(body), &update))
	requireInvalidCondition(t, &update)
	assert.Equal(t, []byte{9, 9, 9}, update.LaunchMeasurements[0].Digest)
	assert.Equal(t, want, stored.LaunchMeasurements[0].Digest, "the refused update changed the stored digest")

	// A field the update omits is kept from the condition it decoded onto.
	assert.Equal(t, claims.RootVirtual, update.MinRootClass)
	assert.Equal(t, []string{claims.BoundaryInGuestSVSM}, update.VTPMBoundaries)
	assert.Equal(t, claims.RootVirtual, stored.MinRootClass)
	assert.Equal(t, []string{claims.BoundaryInGuestSVSM}, stored.VTPMBoundaries)
}

// Decoding onto a populated condition keeps every restriction the input
// omits: an update naming the classes, reference values and age keeps the
// required launch measurement, so it never releases without it. A whole
// replacement decodes into a fresh condition and keeps nothing.
func TestReleaseCondition_PartialUpdateKeepsOmittedRestrictions(t *testing.T) {
	stored := validCondition()
	want := slices.Clone(stored.LaunchMeasurements)
	body := `{"PLATFORM_CLASSES":["tpm"],"reference_values":["golden-2"],"max_evidence_age_seconds":120}`

	update := *stored
	require.NoError(t, json.Unmarshal([]byte(body), &update))
	require.NoError(t, update.Validate())
	assert.Equal(t, []string{"tpm"}, update.PlatformClasses, "the case-insensitive name is given")
	assert.Equal(t, []string{"golden-2"}, update.ReferenceValues)
	assert.Equal(t, int64(120), update.MaxEvidenceAgeSeconds)
	assert.Equal(t, want, update.LaunchMeasurements, "the omitted launch measurement is kept")

	var fresh ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(body), &fresh))
	assert.Empty(t, fresh.LaunchMeasurements, "a fresh decode replaces the whole condition")

	// A given list replaces the stored one in fresh storage: [null] is a
	// zero entry, refused, and the stored entry is untouched.
	update = *stored
	require.NoError(t, json.Unmarshal([]byte(`{"launch_measurements":[null]}`), &update))
	requireInvalidCondition(t, &update)
	assert.Equal(t, want, stored.LaunchMeasurements)

	// A null condition leaves the populated one as it was.
	update = *stored
	require.NoError(t, json.Unmarshal([]byte(`null`), &update))
	assert.Equal(t, *stored, update)
}

// A member given as null keeps the stored field, as the decoder keeps a
// string given null: an update naming the minimum root class null never
// lowers a hardware-rooted condition to platform-rooted, a null list never
// drops the launch measurements it would replace, and a null age never
// zeroes a working age.
func TestReleaseCondition_NullMemberKeepsStoredField(t *testing.T) {
	stored := validCondition()
	stored.MinRootClass = claims.RootHardwareRooted
	for _, body := range []string{
		`{"min_root_class":null}`,
		`{"MIN_ROOT_CLASS":null,"reference_values":["payments-cvm-2026-12"]}`,
		`{"launch_measurements":null}`,
		`{"max_evidence_age_seconds":null}`,
		`{"platform_classes":null,"vtpm_boundaries":null}`,
	} {
		t.Run(body, func(t *testing.T) {
			update := *stored
			require.NoError(t, json.Unmarshal([]byte(body), &update))
			assert.Equal(t, *stored, update)
			assert.Equal(t, claims.RootHardwareRooted, update.EffectiveMinRootClass())
			require.NoError(t, update.Validate())
		})
	}
}

func TestReleaseCondition_UnknownFieldRefused(t *testing.T) {
	for name, body := range map[string]string{
		"unknown restriction":       `{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":60,"min_tcb_version":7}`,
		"misspelled restriction":    `{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age":60}`,
		"unknown measurement field": `{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":60,"launch_measurements":[{"name":"m","digest":"AQI=","pcr":7}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			var c ReleaseCondition
			assert.Error(t, json.Unmarshal([]byte(body), &c), "json.Unmarshal")

			var rec Record
			assert.Error(t, json.Unmarshal([]byte(`{"key_id":"k","policy":{"release":`+body+`}}`), &rec), "record")

			strict := json.NewDecoder(strings.NewReader(`{"key_id":"k","policy":{"release":` + body + `}}`))
			strict.DisallowUnknownFields()
			assert.Error(t, strict.Decode(&rec), "strict decoder")
		})
	}

	// Every known field still decodes.
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"],`+
		`"launch_measurements":[{"name":"m","digest":"AQI="}],"max_evidence_age_seconds":60,`+
		`"min_root_class":"virtual","vtpm_boundaries":["in-guest-svsm"]}`), &c))
	require.NoError(t, c.Validate())
	assert.Equal(t, []byte{1, 2}, c.LaunchMeasurements[0].Digest)
}

// A stored record keeps whether its maximum evidence age was given: an
// omitted age reads back as omitted and is written back without the field,
// while an explicit zero, which a store could hold before the field became
// optional, reads back as zero and is still invalid, so it releases nothing.
// An explicit null maximum evidence age is given and empty: it is refused
// by Validate and at write, never read as an omitted age that the server's
// configured maximum would then judge.
// The decoder matches the age's name case-insensitively, as it matches
// every field's: a zero or null age under any capitalisation is given and
// empty, refused by Validate and at write, never read as an omitted age.
// Decoding onto a populated condition keeps every field the input omits, as
// the decoder does for any struct: an update naming only the platform
// classes and reference values keeps the launch measurements and the short
// age, and decoding never writes into the slices of the condition it read.
// An update decoded onto a copy of a condition, then refused, leaves the
// condition it copied as it was: decoding a launch digest given as a list of
// numbers never writes into the digest the copy shares with it.
// A partial update that gives a list decodes it into fresh storage: [null]
// never keeps the stored entry it would overwrite, and is refused as it is
// on a fresh condition. An omitted list keeps the stored one (#3434).
// cloneCondition copies c with its lists, as a stored condition is copied
// before an update is decoded onto it.
// Release restrictions decode strictly: a field the condition or a launch
// measurement does not define is refused, whether or not the caller's
// decoder refuses unknown fields, so no restriction is silently dropped.
// A maximum evidence age too large to be a time.Duration is refused by
// Validate and at write with an *InvalidReleaseConditionError; the largest
// age that fits is accepted.
// The maximum evidence age keeps the Go types existing callers compile
// against: an int64 field of seconds and a method returning the duration,
// zero when the condition omits the age.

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
