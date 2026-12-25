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
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

func validCondition() *ReleaseCondition {
	return &ReleaseCondition{
		PlatformClasses:       []string{"confidential-vm"},
		ReferenceValues:       []string{"payments-cvm-2026-12"},
		LaunchMeasurements:    [][]byte{{0x01, 0x02, 0x03}},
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

	load := func(keyID string) *ReleaseCondition {
		t.Helper()
		got, found, err := s.Load(ctx, "acme", "software", keyID)
		require.NoError(t, err)
		require.True(t, found)
		require.NotNil(t, got.Policy)
		require.NotNil(t, got.Policy.Release)
		return got.Policy.Release
	}

	for keyID, cond := range map[string]*ReleaseCondition{"hw": hardware, "vtpm": virtual} {
		rec := Implicit(keyID, "software")
		rec.Policy = &Policy{Version: 1, Release: cond}
		require.NoError(t, s.Put(ctx, "acme", rec), keyID)

		got := load(keyID)
		assert.Equal(t, cond.MinRootClass, got.MinRootClass, keyID)
		assert.Equal(t, cond.VTPMBoundaries, got.VTPMBoundaries, keyID)
		assert.Equal(t, cond.EffectiveMinRootClass(), got.EffectiveMinRootClass(), keyID)
	}

	// CompareAndPut creates a record with its class and boundaries, changes
	// the boundaries and their order, and drops them for a hardware minimum.
	virtualWith := func(boundaries ...string) *ReleaseCondition {
		c := validCondition()
		c.MinRootClass = claims.RootVirtual
		c.VTPMBoundaries = boundaries
		return c
	}
	created := Implicit("cas", "software")
	created.Policy = &Policy{Version: 1, Release: virtualWith(claims.BoundaryInGuestSVSM)}
	swapped, err := s.CompareAndPut(ctx, "acme", nil, created)
	require.NoError(t, err)
	require.True(t, swapped)
	got := load("cas")
	assert.Equal(t, claims.RootVirtual, got.MinRootClass)
	assert.Equal(t, []string{claims.BoundaryInGuestSVSM}, got.VTPMBoundaries)

	for version, next := range []*ReleaseCondition{
		virtualWith(claims.BoundaryHypervisor, claims.BoundaryInGuestSVSM),
		hardware,
	} {
		stored, found, err := s.Load(ctx, "acme", "software", "cas")
		require.NoError(t, err)
		require.True(t, found)
		updated := *stored
		updated.Policy = &Policy{Version: uint64(version) + 2, Release: next}
		swapped, err := s.CompareAndPut(ctx, "acme", stored, &updated)
		require.NoError(t, err)
		require.True(t, swapped)
		got := load("cas")
		assert.Equal(t, next.MinRootClass, got.MinRootClass)
		assert.Equal(t, next.VTPMBoundaries, got.VTPMBoundaries, "an update replaces the boundaries, or drops them")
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

			// Beside a stored record, creating a fresh key with the
			// invalid condition is refused too and stores nothing.
			fresh := Implicit("fresh", "software")
			fresh.Policy = &Policy{Version: 1, Release: bad}
			swapped, err = s.CompareAndPut(ctx, "acme", nil, fresh)
			requireInvalidWrite(t, err)
			assert.False(t, swapped)
			_, found, err := s.Load(ctx, "acme", "software", "fresh")
			require.NoError(t, err)
			assert.False(t, found, "the refused fresh key is not stored")
			count, err = raw.Count(ctx)
			require.NoError(t, err)
			assert.Equal(t, 1, count, "only the good record is stored")

			got, found, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			require.True(t, found)
			assert.Equal(t, good.Policy, got.Policy, "the previous record is kept")
		})
	}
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

// Joining two encoded objects gives valid JSON whichever of them is empty.
func TestJoinObjects(t *testing.T) {
	for _, tc := range []struct{ a, b, want string }{
		{`{"a":1}`, `{"b":2,"c":3}`, `{"a":1,"b":2,"c":3}`},
		{`{}`, `{"b":2}`, `{"b":2}`},
		{`{"a":1}`, `{}`, `{"a":1}`},
		{`{}`, `{}`, `{}`},
	} {
		got := joinObjects([]byte(tc.a), []byte(tc.b))
		assert.Equal(t, tc.want, string(got))
		assert.True(t, json.Valid(got), "%s", got)
	}
}

// CompareAndPut is the atomic compare-and-swap of the whole record a
// key's usage limit rests on: of writers that read one record together
// exactly one stores its change, and a record that differs from the stored
// one in any field swaps nothing.
func TestStoreCompareAndPutSwapsTheWholeRecordOnce(t *testing.T) {
	ctx := context.Background()
	s, err := NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	load := func() *Record {
		rec, found, err := s.Load(ctx, "acme", "software", "k")
		require.NoError(t, err)
		require.True(t, found)
		return rec
	}
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, MaxUsageCount: 1, Release: validCondition()}
	require.NoError(t, s.Put(ctx, "acme", rec))

	const writers = 8
	read := load()
	var wg sync.WaitGroup
	start := make(chan struct{})
	swaps, errs := make([]bool, writers), make([]error, writers)
	for i := range writers {
		wg.Go(func() {
			next := read.Clone()
			next.Usage.Uses++
			next.LastUsedAt = int64(i + 1)
			<-start
			swaps[i], errs[i] = s.CompareAndPut(ctx, "acme", read, next)
		})
	}
	close(start)
	wg.Wait()
	winner := int64(0)
	for i := range writers {
		require.NoError(t, errs[i])
		if swaps[i] {
			require.Zero(t, winner, "two writers swapped one record")
			winner = int64(i + 1)
		}
	}
	require.NotZero(t, winner, "no writer swapped the record")
	stored := load()
	assert.Equal(t, uint64(1), stored.Usage.Uses)
	assert.Equal(t, winner, stored.LastUsedAt, "the stored record is the winner's")

	for name, change := range map[string]func(*Record){
		"uses":             func(r *Record) { r.Usage.Uses-- },
		"operation counts": func(r *Record) { r.OperationCounts = map[Operation]uint64{OpReleaseKey: 7} },
		"last used":        func(r *Record) { r.LastUsedAt++ },
		"status":           func(r *Record) { r.Status = StatusDisabled },
		"tags":             func(r *Record) { r.Tags = map[string]string{"team": "a"} },
		"usage limit":      func(r *Record) { r.Policy.MaxUsageCount++ },
		"condition":        func(r *Record) { r.Policy.Release.MaxEvidenceAgeSeconds++ },
	} {
		stale := stored.Clone()
		change(stale)
		next := stored.Clone()
		next.Usage.Uses++
		swapped, err := s.CompareAndPut(ctx, "acme", stale, next)
		require.NoError(t, err, name)
		assert.False(t, swapped, "%s differs from the stored record", name)
	}
	assert.Equal(t, stored, load(), "a refused swap stores nothing")
}

func requireInvalidWrite(t *testing.T, err error) {
	t.Helper()
	var invalid *InvalidReleaseConditionError
	require.True(t, errors.As(err, &invalid), "got %v", err)
	assert.NotEmpty(t, invalid.Reason)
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

func TestReleaseCondition_Validate(t *testing.T) {
	require.NoError(t, validCondition().Validate())

	valid := map[string]func(c *ReleaseCondition){
		"zero max age is the server maximum": func(c *ReleaseCondition) { c.MaxEvidenceAgeSeconds = 0 },
		"no launch condition":                func(c *ReleaseCondition) { c.LaunchMeasurements = nil },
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

// A release condition decodes as any struct does: a stored record whose
// condition carries a member a later version adds still loads, and an
// omitted, null or repeated member is decoded as the decoder decodes it for
// a struct without methods. The later member is kept, and the condition
// releases nothing.
func TestReleaseCondition_DecodesAsAnyStruct(t *testing.T) {
	type plain ReleaseCondition
	populated := func() *ReleaseCondition {
		c := validCondition()
		c.MinRootClass = claims.RootVirtual
		c.VTPMBoundaries = []string{claims.BoundaryHypervisor}
		return c
	}
	// The fields a body leaves out keep their value, as for any struct,
	// except launch_measurements and max_evidence_age_seconds: the decode
	// takes both from the body alone, so a body without them leaves them
	// zero.
	fromBody := func() *ReleaseCondition {
		c := populated()
		c.LaunchMeasurements, c.MaxEvidenceAgeSeconds = nil, 0
		return c
	}
	for _, body := range []string{
		`{"platform_classes":["confidential-vm"]}`,
		`{"vtpm_boundaries":null,"min_root_class":null}`,
		`{"launch_measurements":null}`,
		`{"a_later_field":true,"platform_classes":["tpm"]}`,
		`{"min_root_class":"hardware-rooted","MIN_ROOT_CLASS":"virtual"}`,
	} {
		t.Run(body, func(t *testing.T) {
			got := populated()
			want := plain(*fromBody())
			require.NoError(t, json.Unmarshal([]byte(body), &want))
			require.NoError(t, json.Unmarshal([]byte(body), got))
			if strings.Contains(body, "a_later_field") {
				want.unknown = map[string]json.RawMessage{"a_later_field": json.RawMessage("true")}
				requireInvalidCondition(t, got)
			}
			assert.Equal(t, ReleaseCondition(want), *got)
		})
	}

	// The old {name, digest} form decodes to its digests; a field it does
	// not know is ignored and the other fields keep their value.
	legacyBody := `{"launch_measurements":[{"name":"kernel","digest":"AQI=","later":1}]}`
	t.Run(legacyBody, func(t *testing.T) {
		got := populated()
		require.NoError(t, json.Unmarshal([]byte(legacyBody), got))
		want := fromBody()
		want.LaunchMeasurements = [][]byte{{0x01, 0x02}}
		assert.Equal(t, want.PlatformClasses, got.PlatformClasses)
		assert.Equal(t, want.ReferenceValues, got.ReferenceValues)
		assert.Equal(t, want.MinTCB, got.MinTCB)
		assert.Equal(t, want.MinRootClass, got.MinRootClass)
		assert.Equal(t, want.VTPMBoundaries, got.VTPMBoundaries)
		assert.Equal(t, want.LaunchMeasurements, got.LaunchMeasurements)
		assert.Zero(t, got.MaxEvidenceAgeSeconds)
	})

	later, err := json.Marshal(validCondition())
	require.NoError(t, err)
	later = append(later[:len(later)-1], []byte(`,"a_later_field":true}`)...)
	s, _ := storeWithStoredRelease(t, later)
	got, found, err := s.Load(context.Background(), "acme", "software", "k")
	require.NoError(t, err, "a record a later version wrote still loads")
	require.True(t, found)
	want := validCondition()
	want.unknown = map[string]json.RawMessage{"a_later_field": json.RawMessage("true")}
	assert.True(t, want.equal(got.Policy.Release), "the condition loaded is the one stored: %+v", got.Policy.Release)
	requireInvalidCondition(t, got.Policy.Release)
}

// legacyEntity writes a key-policy record as the store wrote it before
// launch measurements became bare digests: the same bytes, with the
// condition's launch measurements as {name, digest} objects.
type legacyEntity struct {
	ID     uint64
	Name   string
	Record Record
	Launch string // the stored launch_measurements array
	// ZeroAge writes max_evidence_age_seconds as 0 after the launch
	// measurements, as the store did while the field had no omitempty.
	ZeroAge bool
}

func (e *legacyEntity) EntityID() uint64      { return e.ID }
func (e *legacyEntity) SetEntityID(id uint64) { e.ID = id }

func (e *legacyEntity) MarshalJSON() ([]byte, error) {
	enc, err := json.Marshal(&Entity{ID: e.ID, Name: e.Name, Record: e.Record})
	if err != nil {
		return nil, err
	}
	current, err := json.Marshal(e.Record.Policy.Release.LaunchMeasurements)
	if err != nil {
		return nil, err
	}
	key := `"launch_measurements":`
	launch := e.Launch
	if e.ZeroAge {
		launch += `,"max_evidence_age_seconds":0`
	}
	old := bytes.Replace(enc, []byte(key+string(current)), []byte(key+launch), 1)
	if bytes.Equal(old, enc) {
		return nil, errors.New("no launch measurements to write in the old form")
	}
	return old, nil
}

func (e *legacyEntity) UnmarshalJSON(data []byte) error {
	var cur Entity
	if err := json.Unmarshal(data, &cur); err != nil {
		return err
	}
	e.ID, e.Name, e.Record = cur.ID, cur.Name, cur.Record
	return nil
}

// A record stored with launch measurements in the old {name, digest} form
// loads, and a guarded write of it succeeds: a usage count leaves the
// stored form as it was, a changed condition replaces it, and a write from
// a stale read is still refused.
func TestStoreUpdatesALegacyLaunchMeasurementRecord(t *testing.T) {
	ctx := context.Background()
	daos := testutil.NewMemoryDAOFactory()
	s, err := NewStore(daos)
	require.NoError(t, err)
	legacy, err := dao.New(daos, DatabaseName, entityType, func() *legacyEntity { return &legacyEntity{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
	require.NoError(t, err)
	now := time.Unix(1_700_000_000, 0)

	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, MaxUsageCount: 5, Release: &ReleaseCondition{
		PlatformClasses:    []string{"tpm"},
		ReferenceValues:    []string{"golden"},
		LaunchMeasurements: [][]byte{{1, 2, 3}, {0xaa, 0xbb, 0xcc}},
	}}
	name, err := recordName("acme", rec.Backend, rec.KeyID)
	require.NoError(t, err)
	require.NoError(t, legacy.Save(ctx, &legacyEntity{Name: name, Record: *rec,
		Launch: `[{"name":"kernel","digest":"AQID"},{"name":"initrd","digest":"qrvM"}]`}))

	stored, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	require.NotNil(t, stored.Policy)
	require.NotNil(t, stored.Policy.Release)
	assert.Equal(t, [][]byte{{1, 2, 3}, {0xaa, 0xbb, 0xcc}}, stored.Policy.Release.LaunchMeasurements)

	counted := stored.Clone()
	counted.Use(OpSign, 0, now)
	swapped, err := s.CompareAndPut(ctx, "acme", stored, counted)
	require.NoError(t, err)
	require.True(t, swapped, "a usage count of a legacy record is written")

	got, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	assert.Equal(t, uint64(1), got.Usage.Uses)
	assert.Equal(t, [][]byte{{1, 2, 3}, {0xaa, 0xbb, 0xcc}}, got.Policy.Release.LaunchMeasurements)

	swapped, err = s.CompareAndPut(ctx, "acme", stored, counted)
	require.NoError(t, err)
	assert.False(t, swapped, "a write from a stale read is refused")

	changed := got.Clone()
	changed.Policy.Version = 2
	changed.Policy.Release.LaunchMeasurements = [][]byte{{4, 5, 6}}
	swapped, err = s.CompareAndPut(ctx, "acme", got, changed)
	require.NoError(t, err)
	require.True(t, swapped, "a changed condition replaces the legacy one")

	got, _, err = s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	assert.Equal(t, [][]byte{{4, 5, 6}}, got.Policy.Release.LaunchMeasurements)
	again := got.Clone()
	again.Use(OpSign, 0, now)
	swapped, err = s.CompareAndPut(ctx, "acme", got, again)
	require.NoError(t, err)
	assert.True(t, swapped, "the record written in the current form updates too")
}

// A record stored while max_evidence_age_seconds had no omitempty carries
// an explicit zero. It re-encodes to its stored bytes, so a guarded write
// of it succeeds, and a changed age is written in the current form.
func TestStoreUpdatesALegacyZeroEvidenceAgeRecord(t *testing.T) {
	ctx := context.Background()
	daos := testutil.NewMemoryDAOFactory()
	s, err := NewStore(daos)
	require.NoError(t, err)
	legacy, err := dao.New(daos, DatabaseName, entityType, func() *legacyEntity { return &legacyEntity{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
	require.NoError(t, err)
	now := time.Unix(1_700_000_000, 0)

	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, MaxUsageCount: 5, Release: &ReleaseCondition{
		PlatformClasses:    []string{"tpm"},
		ReferenceValues:    []string{"golden"},
		LaunchMeasurements: [][]byte{{1, 2, 3}},
	}}
	name, err := recordName("acme", rec.Backend, rec.KeyID)
	require.NoError(t, err)
	require.NoError(t, legacy.Save(ctx, &legacyEntity{Name: name, Record: *rec,
		Launch: `[{"name":"kernel","digest":"AQID"}]`, ZeroAge: true}))

	stored, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	requireInvalidCondition(t, stored.Policy.Release)

	counted := stored.Clone()
	counted.Use(OpSign, 0, now)
	swapped, err := s.CompareAndPut(ctx, "acme", stored, counted)
	require.NoError(t, err)
	require.True(t, swapped, "a usage count of a record with a stored zero age is written")

	got, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	assert.Equal(t, uint64(1), got.Usage.Uses)

	changed := got.Clone()
	changed.Policy.Release = &ReleaseCondition{
		PlatformClasses:       []string{"tpm"},
		ReferenceValues:       []string{"golden"},
		LaunchMeasurements:    [][]byte{{1, 2, 3}},
		MaxEvidenceAgeSeconds: 60,
	}
	swapped, err = s.CompareAndPut(ctx, "acme", got, changed)
	require.NoError(t, err)
	require.True(t, swapped, "a rewritten condition replaces the stored one")
	got, _, err = s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	assert.Equal(t, int64(60), got.Policy.Release.MaxEvidenceAgeSeconds)
	require.NoError(t, got.Policy.Release.Validate())
}

// A condition stored with an explicit zero evidence age, which released
// nothing then, stays invalid until the age is changed; an age never
// stored means the server's maximum.
func TestReleaseCondition_StoredZeroEvidenceAgeIsInvalid(t *testing.T) {
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"],`+
		`"max_evidence_age_seconds":0}`), &c))
	requireInvalidCondition(t, &c)
	c.MaxEvidenceAgeSeconds = 60
	require.NoError(t, c.Validate(), "a changed age validates")

	var unset ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"]}`), &unset))
	require.NoError(t, unset.Validate(), "an age never stored means the server's maximum")
}

// A stored zero evidence age encodes back beside a TCB component that has
// the field's name.
func TestReleaseCondition_ZeroAgeLeavesATCBComponentOfItsName(t *testing.T) {
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"],`+
		`"min_tcb":{"tpm":{"max_evidence_age_seconds":1}},"max_evidence_age_seconds":0,"min_root_class":"virtual"}`), &c))
	enc, err := json.Marshal(c)
	require.NoError(t, err)
	assert.Contains(t, string(enc), `"min_tcb":{"tpm":{"max_evidence_age_seconds":1}}`)
	assert.Contains(t, string(enc), `,"max_evidence_age_seconds":0`)
}

// A condition stored with an explicit zero age, with or without launch
// measurements, encodes back to the bytes it was read from; one read
// without the field, or whose age changed, does not carry it.
func TestReleaseCondition_LegacyZeroAgeEncodesAsRead(t *testing.T) {
	for _, stored := range []string{
		`{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":0}`,
		`{"platform_classes":["tpm"],"reference_values":["golden"],"launch_measurements":[{"name":"kernel","digest":"AQID"}],"max_evidence_age_seconds":0,"min_root_class":"platform-rooted"}`,
		`{"platform_classes":["tpm"],"reference_values":["golden"],"min_tcb":{"tpm":{"max_evidence_age_seconds":1}},"max_evidence_age_seconds":0}`,
	} {
		var c ReleaseCondition
		require.NoError(t, json.Unmarshal([]byte(stored), &c))
		out, err := json.Marshal(&c)
		require.NoError(t, err)
		assert.Equal(t, stored, string(out))

		c.MaxEvidenceAgeSeconds = 30
		out, err = json.Marshal(&c)
		require.NoError(t, err)
		assert.Contains(t, string(out), `"max_evidence_age_seconds":30`)
		assert.NotContains(t, string(out), `"max_evidence_age_seconds":0`)
	}

	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"]}`), &c))
	out, err := json.Marshal(&c)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "max_evidence_age_seconds")
}

// A condition stored in an old form keeps the bytes it was read from, so
// a guarded write of its record compares equal whatever member order the
// stored bytes have: such a key can still be disabled, and a write from a
// stale read is still refused. A member this version does not know is
// kept, and the condition that has it releases nothing.
func TestStoreUpdatesAnOldFormRecordInAnyMemberOrder(t *testing.T) {
	ctx := context.Background()
	for _, stored := range []string{
		`{"reference_values":["golden"],"platform_classes":["tpm"],"launch_measurements":[{"name":"kernel","digest":"AQID"}]}`,
		`{"max_evidence_age_seconds":0,"platform_classes":["tpm"],"reference_values":["golden"]}`,
	} {
		t.Run(stored, func(t *testing.T) {
			s, _ := storeWithStoredRelease(t, json.RawMessage(stored))
			got, found, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			require.True(t, found)
			requireInvalidCondition(t, got.Policy.Release)
			out, err := json.Marshal(got.Policy.Release)
			require.NoError(t, err)
			assert.Equal(t, stored, string(out), "an unchanged condition encodes as it was stored")

			disabled := got.Clone()
			disabled.Status = StatusDisabled
			swapped, err := s.CompareAndPut(ctx, "acme", got, disabled)
			require.NoError(t, err)
			require.True(t, swapped, "a key stored in an old form can be disabled")

			after, _, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			assert.Equal(t, StatusDisabled, after.Status)
			out, err = json.Marshal(after.Policy.Release)
			require.NoError(t, err)
			assert.Equal(t, stored, string(out), "the stored condition is left as it was")

			swapped, err = s.CompareAndPut(ctx, "acme", got, disabled)
			require.NoError(t, err)
			assert.False(t, swapped, "a write from a stale read is refused")
		})
	}

	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"allow_exceptions":true,"platform_classes":["tpm"],`+
		`"reference_values":["golden"],"launch_measurements":[{"name":"kernel","digest":"AQID"}]}`), &c))
	out, err := json.Marshal(&c)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"allow_exceptions":true`, "an old form keeps a member this build does not know")
	require.Error(t, c.Validate(), "and releases nothing for it")
}

// A condition stored in the old form could name one digest twice, under
// two names; the old validator required only unique names. It loads with
// the digest once and still validates.
func TestReleaseCondition_LegacyRepeatedDigestDecodesOnce(t *testing.T) {
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"],`+
		`"launch_measurements":[{"name":"kernel","digest":"AQID"},{"name":"kernel-again","digest":"AQID"},{"name":"initrd","digest":"qrvM"}]}`), &c))
	assert.Equal(t, [][]byte{{1, 2, 3}, {0xaa, 0xbb, 0xcc}}, c.LaunchMeasurements)
	requireInvalidCondition(t, &c) // stored by name: rewritten as digests first

	var current ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"],`+
		`"launch_measurements":["AQID","AQID"]}`), &current))
	requireInvalidCondition(t, &current)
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
