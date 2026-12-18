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
		"negative max age": func(c *ReleaseCondition) { c.MaxEvidenceAgeSeconds = -1 },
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

// An omitted maximum evidence age is the server's configured maximum
// (attested-key-release contract §5), so a policy that leaves it out is
// written by both write paths and reads back without one. Validate accepts
// it: the release path applies the configured maximum.
func TestReleaseCondition_OmittedMaxAgeWrites(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)

	cond := validCondition()
	cond.MaxEvidenceAgeSeconds = 0
	require.NoError(t, cond.Validate())

	put := Implicit("put", "software")
	put.Policy = &Policy{Version: 1, Release: cond}
	require.NoError(t, s.Put(ctx, "acme", put))

	cas := Implicit("cas", "software")
	cas.Policy = &Policy{Version: 1, Release: cond}
	swapped, err := s.CompareAndPut(ctx, "acme", nil, cas)
	require.NoError(t, err)
	assert.True(t, swapped)

	for _, keyID := range []string{"put", "cas"} {
		got, found, err := s.Load(ctx, "acme", "software", keyID)
		require.NoError(t, err)
		require.True(t, found, keyID)
		require.NotNil(t, got.Policy.Release, keyID)
		assert.Zero(t, got.Policy.Release.MaxEvidenceAgeSeconds, keyID)
		require.NoError(t, got.Policy.Release.Validate(), keyID)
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

func requireInvalidWrite(t *testing.T, err error) {
	t.Helper()
	var invalid *InvalidReleaseConditionError
	require.True(t, errors.As(err, &invalid), "got %v", err)
	assert.NotEmpty(t, invalid.Reason)
}

func TestReleaseConditionMaxEvidenceAge(t *testing.T) {
	assert.Equal(t, 5*time.Minute, validCondition().MaxEvidenceAge())

	omitted := validCondition()
	omitted.MaxEvidenceAgeSeconds = 0
	assert.Zero(t, omitted.MaxEvidenceAge())
	require.NoError(t, omitted.Validate(), "an age a Go caller leaves zero is not given")
}

func TestReleaseConditionValidate(t *testing.T) {
	require.NoError(t, validCondition().Validate())

	cases := map[string]func(c *ReleaseCondition){
		"no platform class":      func(c *ReleaseCondition) { c.PlatformClasses = nil },
		"blank platform class":   func(c *ReleaseCondition) { c.PlatformClasses = []string{""} },
		"no reference values":    func(c *ReleaseCondition) { c.ReferenceValues = nil },
		"blank reference values": func(c *ReleaseCondition) { c.ReferenceValues = []string{" "} },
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
		c := validCondition()
		c.MinRootClass = claims.RootVirtual
		c.VTPMBoundaries = []string{b, claims.BoundaryInGuestSoftware, b}
		requireInvalidCondition(t, c)

		c.VTPMBoundaries = []string{b, claims.BoundaryInGuestSoftware}
		require.NoError(t, c.Validate())
	}
}

// A condition an earlier version stored reads back through the Store: it
// means platform-rooted or better, a stored zero age still releases nothing,
// and a swap that keeps the condition succeeds against the stored bytes and
// writes it back unchanged, with no new field.
func TestReleaseCondition_OldRecordReads(t *testing.T) {
	for name, tc := range map[string]struct {
		release string
		valid   bool
		seconds int64
	}{
		// A record written before the root class fields existed, with an age.
		"age given": {
			release: `{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":60}`,
			valid:   true, seconds: 60,
		},
		// Before the age could be omitted, a condition that set none was
		// stored with a zero age and released nothing; it still does not.
		"age stored as zero": {
			release: `{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":0}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, kv := storeWithStoredRelease(t, json.RawMessage(tc.release))

			got, found, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			require.True(t, found)
			c := got.Policy.Release
			require.NotNil(t, c)
			assert.Empty(t, c.MinRootClass)
			assert.Empty(t, c.VTPMBoundaries)
			assert.Equal(t, claims.RootPlatformRooted, c.EffectiveMinRootClass())
			assert.Equal(t, tc.seconds, c.MaxEvidenceAgeSeconds)
			if !tc.valid {
				requireInvalidCondition(t, c)
			} else {
				require.NoError(t, c.Validate())
			}

			// A swap that leaves the condition unchanged writes it back as
			// it was stored.
			next := got.Clone()
			next.Policy.Version++
			swapped, err := s.CompareAndPut(ctx, "acme", got, next)
			require.NoError(t, err)
			require.True(t, swapped)
			assert.JSONEq(t, tc.release, string(storedRelease(t, kv)))
		})
	}

	// The root class fields read back through the store too.
	withFields := `{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":60,` +
		`"min_root_class":"virtual","vtpm_boundaries":["in-guest-svsm"]}`
	s, _ := storeWithStoredRelease(t, json.RawMessage(withFields))
	got, found, err := s.Load(context.Background(), "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	require.NoError(t, got.Policy.Release.Validate())
	assert.Equal(t, claims.RootVirtual, got.Policy.Release.MinRootClass)
	assert.Equal(t, []string{claims.BoundaryInGuestSVSM}, got.Policy.Release.VTPMBoundaries)
}

// A loaded record whose earlier version stored a zero age is repaired by
// setting a positive age: the clone validates and CompareAndPut stores it,
// with the age written as set. Setting the age back to zero is refused again.
func TestReleaseCondition_LegacyZeroAgeRepaired(t *testing.T) {
	ctx := context.Background()
	s, kv := storeWithStoredRelease(t, json.RawMessage(`{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":0}`))
	got, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	requireInvalidCondition(t, got.Policy.Release)

	next := got.Clone()
	next.Policy.Version++
	next.Policy.Release.MaxEvidenceAgeSeconds = 120
	require.NoError(t, next.Policy.Release.Validate())
	swapped, err := s.CompareAndPut(ctx, "acme", got, next)
	require.NoError(t, err)
	require.True(t, swapped)
	assert.JSONEq(t, `{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":120}`, string(storedRelease(t, kv)))

	repaired, found, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	require.NoError(t, repaired.Policy.Release.Validate())
	assert.Equal(t, 2*time.Minute, repaired.Policy.Release.MaxEvidenceAge())

	// The flag is consulted only while the age is zero: zeroing the age on
	// the loaded legacy clone refuses it again.
	again := got.Clone()
	again.Policy.Release.MaxEvidenceAgeSeconds = 0
	requireInvalidCondition(t, again.Policy.Release)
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

// A stored record keeps whether its maximum evidence age was given: an
// omitted age reads back as omitted and is written back without the field,
// while an explicit zero, which a store could hold before the field became
// optional, reads back as zero and is still invalid, so it releases nothing.
func TestReleaseCondition_MaxAgePresenceKept(t *testing.T) {
	omitted := []byte(`{"key_id":"k","policy":{"release":{"platform_classes":["tpm"],"reference_values":["golden"]}}}`)
	var o Record
	require.NoError(t, json.Unmarshal(omitted, &o))
	assert.Zero(t, o.Policy.Release.MaxEvidenceAgeSeconds)
	require.NoError(t, o.Policy.Release.Validate())
	out, err := json.Marshal(o.Policy.Release)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "max_evidence_age_seconds")

	zero := []byte(`{"key_id":"k","policy":{"release":{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":0}}}`)
	var z Record
	require.NoError(t, json.Unmarshal(zero, &z))
	assert.Zero(t, z.Policy.Release.MaxEvidenceAge())
	requireInvalidCondition(t, z.Policy.Release)
	out, err = json.Marshal(z.Policy.Release)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"max_evidence_age_seconds":0`)
}

// An explicit null maximum evidence age is given and empty: it is refused
// by Validate and at write, never read as an omitted age that the server's
// configured maximum would then judge.
func TestReleaseCondition_NullMaxAgeRefused(t *testing.T) {
	stored := []byte(`{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":null}`)
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal(stored, &c))
	requireInvalidCondition(t, &c)

	s, _ := newTestStore(t)
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: &c}
	requireInvalidWrite(t, s.Put(context.Background(), "acme", rec))

	out, err := json.Marshal(&c)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"max_evidence_age_seconds":0`, "a given empty age stays given when written back")
}

// The decoder matches the age's name case-insensitively, as it matches
// every field's: a zero or null age under any capitalisation is given and
// empty, refused by Validate and at write, never read as an omitted age.
func TestReleaseCondition_MixedCaseEmptyAgeRefused(t *testing.T) {
	for _, name := range []string{"Max_Evidence_Age_Seconds", "MAX_EVIDENCE_AGE_SECONDS", "max_Evidence_age_seconds"} {
		for _, value := range []string{"0", "null"} {
			t.Run(name+"="+value, func(t *testing.T) {
				stored := fmt.Sprintf(`{"platform_classes":["tpm"],"reference_values":["golden"],%q:%s}`, name, value)
				var c ReleaseCondition
				require.NoError(t, json.Unmarshal([]byte(stored), &c))
				assert.Zero(t, c.MaxEvidenceAgeSeconds)
				requireInvalidCondition(t, &c)

				s, _ := newTestStore(t)
				rec := Implicit("k", "software")
				rec.Policy = &Policy{Version: 1, Release: &c}
				requireInvalidWrite(t, s.Put(context.Background(), "acme", rec))
			})
		}
	}

	// A mixed-case positive age is read as given.
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"],"Max_Evidence_Age_Seconds":60}`), &c))
	assert.Equal(t, int64(60), c.MaxEvidenceAgeSeconds)
	require.NoError(t, c.Validate())
}

// Decoding onto a populated condition keeps every field the input omits, as
// the decoder does for any struct: an update naming only the platform
// classes and reference values keeps the launch measurements and the short
// age, and decoding never writes into the slices of the condition it read.
func TestReleaseCondition_PartialDecodeKeepsOmittedFields(t *testing.T) {
	c := validCondition()
	c.MaxEvidenceAgeSeconds = 30
	original := validCondition()
	original.MaxEvidenceAgeSeconds = 30
	before := *c

	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden-2027"]}`), c))
	assert.Equal(t, []string{"tpm"}, c.PlatformClasses)
	assert.Equal(t, []string{"golden-2027"}, c.ReferenceValues)
	assert.Equal(t, original.LaunchMeasurements, c.LaunchMeasurements)
	assert.Equal(t, int64(30), c.MaxEvidenceAgeSeconds)
	assert.Equal(t, 30*time.Second, c.MaxEvidenceAge())
	require.NoError(t, c.Validate())
	assert.Equal(t, original.PlatformClasses, before.PlatformClasses, "the decode wrote into a shared slice")
	assert.Equal(t, original.ReferenceValues, before.ReferenceValues, "the decode wrote into a shared slice")

	// The same update through a stored record's policy.
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: original}
	require.NoError(t, json.Unmarshal([]byte(`{"policy":{"release":{"platform_classes":["tpm"]}}}`), rec))
	assert.Equal(t, []string{"tpm"}, rec.Policy.Release.PlatformClasses)
	assert.Equal(t, validCondition().LaunchMeasurements, rec.Policy.Release.LaunchMeasurements)
	assert.Equal(t, int64(30), rec.Policy.Release.MaxEvidenceAgeSeconds)

	// A given age replaces the kept one; a given empty age is refused.
	require.NoError(t, json.Unmarshal([]byte(`{"max_evidence_age_seconds":90}`), c))
	assert.Equal(t, int64(90), c.MaxEvidenceAgeSeconds)
	require.NoError(t, c.Validate())
	require.NoError(t, json.Unmarshal([]byte(`{"max_evidence_age_seconds":null}`), c))
	requireInvalidCondition(t, c)
}

// An update decoded onto a copy of a condition, then refused, leaves the
// condition it copied as it was: decoding a launch digest given as a list of
// numbers never writes into the digest the copy shares with it.
func TestReleaseCondition_RefusedUpdateKeepsLaunchDigest(t *testing.T) {
	stored := validCondition()
	want := slices.Clone(stored.LaunchMeasurements[0].Digest)
	name := stored.LaunchMeasurements[0].Name

	update := *stored
	body := fmt.Sprintf(`{"launch_measurements":[{"name":%q,"digest":[9,9,9]}],"max_evidence_age_seconds":-1}`, name)
	require.NoError(t, json.Unmarshal([]byte(body), &update))
	requireInvalidCondition(t, &update)
	assert.Equal(t, []byte{9, 9, 9}, update.LaunchMeasurements[0].Digest)
	assert.Equal(t, want, stored.LaunchMeasurements[0].Digest, "the refused update changed the stored digest")
}

// A partial update that gives a list decodes it into fresh storage: [null]
// never keeps the stored entry it would overwrite, and is refused as it is
// on a fresh condition. An omitted list keeps the stored one (#3434).
func TestReleaseCondition_PartialUpdateNullListEntryRefused(t *testing.T) {
	stored := validCondition()
	stored.MinRootClass = claims.RootVirtual
	stored.VTPMBoundaries = []string{claims.BoundaryInGuestSVSM}
	require.NoError(t, stored.Validate())

	for field, body := range map[string]string{
		"vtpm_boundaries":     `{"vtpm_boundaries":[null]}`,
		"platform_classes":    `{"platform_classes":[null]}`,
		"reference_values":    `{"reference_values":[null]}`,
		"launch_measurements": `{"launch_measurements":[{"name":null,"digest":null}]}`,
	} {
		t.Run(field, func(t *testing.T) {
			fresh := &ReleaseCondition{}
			require.NoError(t, json.Unmarshal([]byte(body), fresh))
			requireInvalidCondition(t, fresh)
			update := cloneCondition(stored)
			require.NoError(t, json.Unmarshal([]byte(body), update))
			switch field {
			case "vtpm_boundaries":
				assert.Equal(t, []string{""}, update.VTPMBoundaries)
			case "platform_classes":
				assert.Equal(t, []string{""}, update.PlatformClasses)
			case "reference_values":
				assert.Equal(t, []string{""}, update.ReferenceValues)
			case "launch_measurements":
				assert.Equal(t, []LaunchMeasurement{{}}, update.LaunchMeasurements)
			}
			requireInvalidCondition(t, update)
			assert.Equal(t, []string{claims.BoundaryInGuestSVSM}, stored.VTPMBoundaries, "the update changed the stored condition")
		})
	}

	t.Run("omitted list kept", func(t *testing.T) {
		update := cloneCondition(stored)
		require.NoError(t, json.Unmarshal([]byte(`{"max_evidence_age_seconds":60}`), update))
		assert.Equal(t, []string{claims.BoundaryInGuestSVSM}, update.VTPMBoundaries)
		require.NoError(t, update.Validate())
	})
}

// cloneCondition copies c with its lists, as a stored condition is copied
// before an update is decoded onto it.
func cloneCondition(c *ReleaseCondition) *ReleaseCondition {
	out := *c
	out.PlatformClasses = slices.Clone(c.PlatformClasses)
	out.ReferenceValues = slices.Clone(c.ReferenceValues)
	out.LaunchMeasurements = cloneLaunchMeasurements(c.LaunchMeasurements)
	out.VTPMBoundaries = slices.Clone(c.VTPMBoundaries)
	return &out
}

// Release restrictions decode strictly: a field the condition or a launch
// measurement does not define is refused, whether or not the caller's
// decoder refuses unknown fields, so no restriction is silently dropped.
func TestReleaseCondition_UnknownFieldRefused(t *testing.T) {
	for name, body := range map[string]string{
		"unknown restriction":         `{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":60,"min_tcb_version":7}`,
		"misspelled restriction":      `{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age":60}`,
		"unknown measurement field":   `{"platform_classes":["tpm"],"reference_values":["golden"],"launch_measurements":[{"name":"m","digest":"AQI=","pcr":7}]}`,
		"unexported field name given": `{"platform_classes":["tpm"],"reference_values":["golden"],"emptyAgeGiven":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			var c ReleaseCondition
			assert.Error(t, json.Unmarshal([]byte(body), &c), "json.Unmarshal")

			var rec Record
			dec := json.NewDecoder(strings.NewReader(`{"key_id":"k","policy":{"release":` + body + `}}`))
			dec.DisallowUnknownFields()
			assert.Error(t, dec.Decode(&rec), "strict decoder")
		})
	}

	// Every known field still decodes.
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"],`+
		`"launch_measurements":[{"name":"m","digest":"AQI="}],"max_evidence_age_seconds":60,`+
		`"min_root_class":"virtual","vtpm_boundaries":["in-guest-svsm"]}`), &c))
	require.NoError(t, c.Validate())
}

// A maximum evidence age too large to be a time.Duration is refused by
// Validate and at write with an *InvalidReleaseConditionError; the largest
// age that fits is accepted.
func TestReleaseCondition_OverflowingMaxAgeRefused(t *testing.T) {
	largest := int64(math.MaxInt64 / int64(time.Second))
	for name, tc := range map[string]struct {
		seconds int64
		valid   bool
	}{
		"largest that fits": {seconds: largest, valid: true},
		"one beyond":        {seconds: largest + 1},
		"int64 maximum":     {seconds: math.MaxInt64},
	} {
		t.Run(name, func(t *testing.T) {
			var c ReleaseCondition
			stored := fmt.Sprintf(`{"platform_classes":["tpm"],"reference_values":["golden"],"max_evidence_age_seconds":%d}`, tc.seconds)
			require.NoError(t, json.Unmarshal([]byte(stored), &c))
			s, _ := newTestStore(t)
			rec := Implicit("k", "software")
			rec.Policy = &Policy{Version: 1, Release: &c}
			err := s.Put(context.Background(), "acme", rec)
			if tc.valid {
				require.NoError(t, c.Validate())
				require.NoError(t, err)
				return
			}
			requireInvalidCondition(t, &c)
			requireInvalidWrite(t, err)
		})
	}
}

// The maximum evidence age keeps the Go types existing callers compile
// against: an int64 field of seconds and a method returning the duration,
// zero when the condition omits the age.
func TestReleaseCondition_MaxAgeGoTypesKept(t *testing.T) {
	c := ReleaseCondition{MaxEvidenceAgeSeconds: 300}
	// Typed parameters, so the test compiles only with the callers' types.
	check := func(seconds int64, age time.Duration) {
		assert.Equal(t, int64(300), seconds)
		assert.Equal(t, 5*time.Minute, age)
	}
	check(c.MaxEvidenceAgeSeconds, c.MaxEvidenceAge())
	assert.Zero(t, (&ReleaseCondition{}).MaxEvidenceAge())
}
