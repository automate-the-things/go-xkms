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
	"reflect"
	"strings"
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
		"exceptions allowed":                 func(c *ReleaseCondition) { c.AllowExceptions = true },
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


// MarshalJSON writes a stored zero evidence age back by patching the last
// "max_evidence_age_seconds":1 in the encoding. That holds while every
// field encoded after it is text, which JSON escapes so it cannot hold the
// key, and every object field that could hold it as a key comes before it.
// A field added or moved against that order fails here.
func TestReleaseCondition_FieldOrderKeepsTheZeroAgePatchSound(t *testing.T) {
	typ := reflect.TypeFor[ReleaseCondition]()
	after := false
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "max_evidence_age_seconds" {
			after = true
			continue
		}
		if !after {
			continue
		}
		kind := f.Type.Kind()
		if kind == reflect.Slice {
			kind = f.Type.Elem().Kind()
		}
		assert.Equal(t, reflect.String, kind, "field %s after max_evidence_age_seconds must encode as text", f.Name)
	}
	require.True(t, after, "the condition encodes max_evidence_age_seconds")

	// A TCB component named as the key, encoded before the field, is left.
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
