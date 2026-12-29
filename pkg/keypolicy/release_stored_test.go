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
	"strings"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// storedConditions are release conditions in bytes this build does not
// write, but another build may have stored.
var storedConditions = map[string]string{
	"unknown field": `{"platform_classes":["tpm"],"reference_values":["golden"],"min_firmware":"7"}`,
	"field order":   `{"reference_values":["golden"],"platform_classes":["tpm"]}`,
	"empty list":    `{"platform_classes":["tpm"],"reference_values":["golden"],"launch_measurements":[]}`,
	"escaped text":  `{"platform_classes":["\u0074pm"],"reference_values":["golden"]}`,
	"old forms and an unknown field": `{"platform_classes":["tpm"],"reference_values":["golden"],` +
		`"launch_measurements":[{"name":"kernel","digest":"AQID"},{"name":"copy","digest":"AQID"}],` +
		`"min_firmware":"7","max_evidence_age_seconds":0}`,
}

// rawConditionEntity is a stored record whose release condition is read and
// written as the bytes in Condition.
type rawConditionEntity struct {
	Entity
	Condition string
}

func (e *rawConditionEntity) MarshalJSON() ([]byte, error) {
	enc, err := json.Marshal(&e.Entity)
	if err != nil {
		return nil, err
	}
	cur, err := json.Marshal(e.Policy.Release)
	if err != nil {
		return nil, err
	}
	return []byte(strings.Replace(string(enc), string(cur), e.Condition, 1)), nil
}

func (e *rawConditionEntity) UnmarshalJSON(data []byte) error {
	var doc struct {
		Policy struct {
			Release json.RawMessage `json:"release"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	e.Condition = string(doc.Policy.Release)
	return json.Unmarshal(data, &e.Entity)
}

// newRawConditionStore returns a Store holding key k of tenant acme with its
// release condition stored as condition, and a read of the stored bytes.
func newRawConditionStore(t *testing.T, condition string) (s *Store, storedCondition func() string) {
	t.Helper()
	ctx := context.Background()
	daos := testutil.NewMemoryDAOFactory()
	s, err := NewStore(daos)
	require.NoError(t, err)
	raw, err := dao.New(daos, DatabaseName, entityType, func() *rawConditionEntity { return &rawConditionEntity{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
	require.NoError(t, err)
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, MaxUsageCount: 5, Release: validCondition()}
	name, err := recordName("acme", rec.Backend, rec.KeyID)
	require.NoError(t, err)
	require.NoError(t, raw.Save(ctx, &rawConditionEntity{Entity: Entity{Name: name, Record: *rec}, Condition: condition}))
	read := func() string {
		t.Helper()
		e, err := raw.GetByNaturalKey(ctx, name)
		require.NoError(t, err)
		return e.Condition
	}
	require.Equal(t, condition, read(), "the condition is stored in the bytes given")
	return s, read
}

// A guarded write of a loaded record compares equal to the stored record
// whatever bytes its release condition is stored in, and a write that
// leaves the condition as it was stores those bytes again, so the record
// written can be the expected one of the next write.
func TestStoreWritesAnUnchangedConditionInItsStoredBytes(t *testing.T) {
	ctx := context.Background()
	for name, condition := range storedConditions {
		t.Run(name, func(t *testing.T) {
			s, storedCondition := newRawConditionStore(t, condition)
			loaded, found, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			require.True(t, found)

			counted := loaded.Clone()
			counted.Use(OpSign, 0, time.Unix(1_700_000_000, 0))
			swapped, err := s.CompareAndPut(ctx, "acme", loaded, counted)
			require.NoError(t, err)
			require.True(t, swapped, "a usage count of the record as loaded is written")
			assert.Equal(t, condition, storedCondition())

			swapped, err = s.CompareAndPut(ctx, "acme", loaded, counted)
			require.NoError(t, err)
			assert.False(t, swapped, "a write from a stale read is refused")

			disabled := counted.Clone()
			disabled.Status = StatusDisabled
			swapped, err = s.CompareAndPut(ctx, "acme", counted, disabled)
			require.NoError(t, err)
			require.True(t, swapped, "the record written is the one stored")

			disabled.Status = StatusRevoked
			require.NoError(t, s.Put(ctx, "acme", disabled))
			assert.Equal(t, condition, storedCondition())
		})
	}
}

// A changed condition replaces the stored bytes with the current form. One
// with a field this build does not know is refused instead, and the stored
// bytes stay: the change would leave a restriction nobody checks.
func TestStoreWritesAChangedConditionInTheCurrentForm(t *testing.T) {
	ctx := context.Background()
	for name, condition := range storedConditions {
		t.Run(name, func(t *testing.T) {
			s, storedCondition := newRawConditionStore(t, condition)
			loaded, _, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			changed := loaded.Clone()
			changed.Policy.Release.LaunchMeasurements = [][]byte{{4, 5, 6}}
			changed.Policy.Release.MaxEvidenceAgeSeconds = 60
			swapped, err := s.CompareAndPut(ctx, "acme", loaded, changed)
			if strings.Contains(condition, "min_firmware") {
				var invalid *InvalidReleaseConditionError
				require.ErrorAs(t, err, &invalid)
				assert.False(t, swapped)
				require.ErrorAs(t, s.Put(ctx, "acme", changed), &invalid)
				assert.Equal(t, condition, storedCondition())
				return
			}
			require.NoError(t, err)
			require.True(t, swapped)
			assert.Equal(t, `{"platform_classes":["tpm"],"reference_values":["golden"],`+
				`"launch_measurements":["BAUG"],"max_evidence_age_seconds":60}`, storedCondition())
		})
	}
}

// The stored bytes belong to the store: a condition decoded from anywhere
// else is stored in the current form, so a caller's document is not.
func TestStoreKeepsNoBytesOfACallersCondition(t *testing.T) {
	ctx := context.Background()
	s, storedCondition := newRawConditionStore(t, `{"platform_classes":["tpm"],"reference_values":["golden"]}`)
	loaded, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	next := loaded.Clone()
	next.Policy.Release = &ReleaseCondition{}
	require.NoError(t, json.Unmarshal([]byte(storedConditions["field order"]), next.Policy.Release))
	require.NoError(t, s.Put(ctx, "acme", next))
	assert.Equal(t, `{"platform_classes":["tpm"],"reference_values":["golden"]}`, storedCondition())

	// A caller's condition with a field this build does not know is refused.
	require.NoError(t, json.Unmarshal([]byte(storedConditions["unknown field"]), next.Policy.Release))
	var invalid *InvalidReleaseConditionError
	require.ErrorAs(t, s.Put(ctx, "acme", next), &invalid)
	assert.Equal(t, `{"platform_classes":["tpm"],"reference_values":["golden"]}`, storedCondition())
}

// A caller cannot change or drop a stored field this build does not know:
// another value of it is another condition, and the same one keeps it. A
// new condition without the field replaces it.
func TestStoreKeepsAnUnknownFieldOfTheStoredCondition(t *testing.T) {
	ctx := context.Background()
	condition := storedConditions["unknown field"]
	s, storedCondition := newRawConditionStore(t, condition)
	loaded, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	next := loaded.Clone()

	next.Policy.Release = &ReleaseCondition{}
	require.NoError(t, json.Unmarshal([]byte(strings.Replace(condition, `"7"`, `"6"`, 1)), next.Policy.Release))
	var invalid *InvalidReleaseConditionError
	require.ErrorAs(t, s.Put(ctx, "acme", next), &invalid)
	assert.Equal(t, condition, storedCondition())

	next.Policy.Release = &ReleaseCondition{}
	require.NoError(t, json.Unmarshal([]byte(condition), next.Policy.Release))
	require.NoError(t, s.Put(ctx, "acme", next))
	assert.Equal(t, condition, storedCondition())

	next.Policy.Release = &ReleaseCondition{PlatformClasses: []string{"tpm"}, ReferenceValues: []string{"golden"}}
	require.NoError(t, s.Put(ctx, "acme", next))
	assert.Equal(t, `{"platform_classes":["tpm"],"reference_values":["golden"]}`, storedCondition())
}

// newRawRecordStore returns a Store holding key k of tenant acme as a
// document json.Marshal does not write: with whitespace, an unescaped < and
// a release condition field this build does not know. edit changes the
// document before it is stored. stored reads the raw bytes.
func newRawRecordStore(t *testing.T, edit func(string) string) (s *Store, stored func() string) {
	t.Helper()
	ctx := context.Background()
	daos := testutil.NewMemoryDAOFactory()
	s, err := NewStore(daos)
	require.NoError(t, err)
	rec := Implicit("k", "software")
	rec.CreatedAt = 1
	rec.Description = "limit < 5"
	rec.Policy = &Policy{Version: 1, MaxUsageCount: 5, AllowedPrincipals: []string{"alice"}, Release: validCondition()}
	require.NoError(t, s.Put(ctx, "acme", rec))
	kv := daos.KVStoreForPartition(DatabaseName, 0)
	keys, err := kv.List(ctx, entityType+"/")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	enc, err := kv.Get(ctx, keys[0])
	require.NoError(t, err)
	var doc bytes.Buffer
	require.NoError(t, json.Indent(&doc, enc, "", "  "))
	raw := strings.Replace(doc.String(), `\u003c`, "<", 1)
	raw = strings.Replace(raw, `"release": {`, `"release": { "min_firmware": "<7",`, 1)
	require.Contains(t, raw, "limit < 5")
	require.Contains(t, raw, `"<7"`)
	if edit != nil {
		raw = edit(raw)
	}
	require.NoError(t, kv.Put(ctx, keys[0], []byte(raw)))
	return s, func() string {
		t.Helper()
		got, err := kv.Get(ctx, keys[0])
		require.NoError(t, err)
		return string(got)
	}
}

// A guarded write compares the bytes a record is stored in, so a record in
// another spelling is disabled and revoked at once, and a write that lands
// after the read still conflicts.
func TestStoreWritesARecordStoredInAnotherSpelling(t *testing.T) {
	retire := func(rec *Record, status Status) *Record {
		next := rec.Clone()
		next.Status = status
		return next
	}
	load := func(t *testing.T, s *Store) *Record {
		t.Helper()
		rec, found, err := s.Load(context.Background(), "acme", "software", "k")
		require.NoError(t, err)
		require.True(t, found)
		return rec
	}
	for _, status := range []Status{StatusDisabled, StatusRevoked} {
		t.Run("put "+string(status), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			s, stored := newRawRecordStore(t, nil)
			require.NoError(t, s.Put(ctx, "acme", retire(load(t, s), status)))
			assert.Equal(t, status, load(t, s).Status)
			assert.Contains(t, stored(), "min_firmware")
		})
		t.Run("compare and put "+string(status), func(t *testing.T) {
			ctx := context.Background()
			s, stored := newRawRecordStore(t, nil)
			read := load(t, s)
			swapped, err := s.CompareAndPut(ctx, "acme", read, retire(read, status))
			require.NoError(t, err)
			require.True(t, swapped)
			assert.Equal(t, status, load(t, s).Status)
			assert.Contains(t, stored(), "min_firmware")
		})
	}
	t.Run("competing write conflicts", func(t *testing.T) {
		ctx := context.Background()
		s, stored := newRawRecordStore(t, nil)
		read := load(t, s)
		counted := read.Clone()
		counted.Use(OpSign, 0, time.Unix(1_700_000_000, 0))
		swapped, err := s.CompareAndPut(ctx, "acme", read, counted)
		require.NoError(t, err)
		require.True(t, swapped)
		before := stored()
		swapped, err = s.CompareAndPut(ctx, "acme", read, retire(read, StatusDisabled))
		require.NoError(t, err)
		assert.False(t, swapped)
		assert.Equal(t, before, stored())
	})
	t.Run("write between the read and the swap conflicts", func(t *testing.T) {
		ctx := context.Background()
		_, stored := newRawRecordStore(t, nil)
		kv := &racedStore{AtomicKVStore: qrdbsdk.NewMemoryKVStore()}
		require.NoError(t, kv.Put(ctx, "k", []byte(stored())))
		enc, err := json.Marshal(json.RawMessage(stored()))
		require.NoError(t, err)
		swapped, err := storedBytesStore{kv}.CompareAndSwap(ctx, "k", enc, enc)
		require.NoError(t, err)
		assert.False(t, swapped)
		got, err := kv.Get(ctx, "k")
		require.NoError(t, err)
		assert.Equal(t, "raced", string(got))
	})
	t.Run("unknown member of the record is not dropped", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		s, stored := newRawRecordStore(t, func(raw string) string {
			return strings.Replace(raw, `"policy": {`, `"policy": { "min_approvals": 2,`, 1)
		})
		before := stored()
		require.Contains(t, before, "min_approvals")
		read := load(t, s)
		require.ErrorContains(t, s.Put(ctx, "acme", retire(read, StatusDisabled)), "min_approvals")
		swapped, err := s.CompareAndPut(ctx, "acme", read, retire(read, StatusDisabled))
		require.ErrorContains(t, err, "min_approvals")
		assert.False(t, swapped)
		assert.Equal(t, before, stored())
	})
}

// A caller that writes the record it loaded twice, without loading it again,
// holds a condition with the bytes that were stored: the first write must
// store the same ones, or the second is refused as a change of a condition
// this build cannot check.
func TestStoreDisablesThenRevokesWithoutReloading(t *testing.T) {
	const condition = `{ "min_firmware": "<7", "limits": { "n": 1.10e2, "n": 12345678901234567890 },`
	for _, first := range []string{"put", "compare and put"} {
		for _, second := range []string{"put", "compare and put"} {
			t.Run(first+" then "+second, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				s, stored := newRawRecordStore(t, func(raw string) string {
					return strings.Replace(raw, `{ "min_firmware": "<7",`, condition, 1)
				})
				require.Contains(t, stored(), condition)
				rec, found, err := s.Load(ctx, "acme", "software", "k")
				require.NoError(t, err)
				require.True(t, found)
				write := func(how string, status Status) {
					t.Helper()
					read := rec.Clone()
					rec.Status = status
					if how == "put" {
						require.NoError(t, s.Put(ctx, "acme", rec))
						return
					}
					swapped, err := s.CompareAndPut(ctx, "acme", read, rec)
					require.NoError(t, err)
					require.True(t, swapped)
				}
				write(first, StatusDisabled)
				assert.Contains(t, stored(), condition)
				write(second, StatusRevoked)
				assert.Contains(t, stored(), condition)

				got, _, err := s.Load(ctx, "acme", "software", "k")
				require.NoError(t, err)
				assert.Equal(t, rec, got)
			})
		}
	}
}

// A record deleted between the first swap and the read that follows it is a
// lost swap, not a storage failure, on a store that answers an absent key
// with an error as on one that answers with no value. Any other read error is
// returned.
func TestStoredBytesStoreRecordDeletedBeforeTheRead(t *testing.T) {
	ctx := context.Background()
	backend, err := storage.NewFile(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, backend.Close()) })
	file, err := kvadapter.New(backend)
	require.NoError(t, err)
	unreadable := errors.New("disk failure")
	for name, tc := range map[string]struct {
		kv      qrdbsdk.KVStore
		readErr error
	}{
		"absent key is an error":  {file, nil},
		"absent key has no value": {qrdbsdk.NewMemoryKVStore(), nil},
		"read fails":              {qrdbsdk.NewMemoryKVStore(), unreadable},
	} {
		t.Run(name, func(t *testing.T) {
			atomic, ok := tc.kv.(qrdbsdk.AtomicKVStore)
			require.True(t, ok)
			require.NoError(t, atomic.Put(ctx, "k", []byte(`{ "name": "other" }`)))
			swapped, err := storedBytesStore{&deletedStore{AtomicKVStore: atomic, readErr: tc.readErr}}.
				CompareAndSwap(ctx, "k", []byte("expected"), []byte("next"))
			assert.False(t, swapped)
			require.ErrorIs(t, err, tc.readErr)
			got, err := atomic.Exists(ctx, "k")
			require.NoError(t, err)
			assert.False(t, got)
		})
	}
}

// deletedStore deletes a key right after a swap of it fails, and answers a
// read with readErr when it is set.
type deletedStore struct {
	qrdbsdk.AtomicKVStore
	readErr error
}

func (d *deletedStore) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	swapped, err := d.AtomicKVStore.CompareAndSwap(ctx, key, expected, next)
	if err == nil && !swapped {
		err = d.Delete(ctx, key)
	}
	return swapped, err
}

func (d *deletedStore) Get(ctx context.Context, key string) ([]byte, error) {
	if d.readErr != nil {
		return nil, d.readErr
	}
	return d.AtomicKVStore.Get(ctx, key)
}

// racedStore stores another value right after the first read of a key.
type racedStore struct {
	qrdbsdk.AtomicKVStore
	raced bool
}

func (r *racedStore) Get(ctx context.Context, key string) ([]byte, error) {
	got, err := r.AtomicKVStore.Get(ctx, key)
	if err == nil && !r.raced {
		r.raced = true
		err = r.Put(ctx, key, []byte("raced"))
	}
	return got, err
}

// Under a release condition this build does not know, only usage
// accounting, a deletion's claim and retiring the key are written; an edit
// of anything else is refused by both writes.
func TestStoreLimitsWritesUnderAnUnknownCondition(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	const due = 1_800_000_000
	for name, tc := range map[string]struct {
		edit    func(*Record)
		allowed bool
	}{
		"allowed principals":  {func(r *Record) { r.Policy.AllowedPrincipals = []string{"alice", "mallory"} }, false},
		"maximum usage count": {func(r *Record) { r.Policy.MaxUsageCount = 500 }, false},
		"raised usage base":   {func(r *Record) { r.Policy.UsesBase += 5 }, false},
		"policy expiry":       {func(r *Record) { r.Policy.ExpiresAt = due }, false},
		"tags":                {func(r *Record) { r.Tags = map[string]string{"a": "b"} }, false},
		"owner":               {func(r *Record) { r.Owner = "mallory" }, false},
		"safety limits":       {func(r *Record) { r.Safety = nil }, false},
		"rotation interval":   {func(r *Record) { r.Rotation.IntervalSeconds++ }, false},
		"postponed rotation":  {func(r *Record) { r.Rotation.NextRotation = due + 1 }, false},
		"dropped rotation":    {func(r *Record) { r.Rotation = nil }, false},
		"disable with an edit": {func(r *Record) {
			r.Status = StatusDisabled
			r.Policy.MaxUsageCount = 500
		}, false},
		"revocation reason alone": {func(r *Record) { r.RevokeReason = "x" }, false},
		"use":                     {func(r *Record) { r.Use(OpSign, 0, now) }, true},
		"use that marks the rotation due": {func(r *Record) {
			before := r.Usage
			for range 10 {
				r.Use(OpEncrypt, 1, now)
			}
			if !r.Crossed(before, now).RotationDue {
				panic("the uses do not mark the key due")
			}
		}, true},
		"rotation to a new version": {func(r *Record) {
			r.Material(2)
			r.Rotation.NextRotation, r.Rotation.ScheduledVersion = due+3600, 2
		}, true},
		"disable": {func(r *Record) { r.Status = StatusDisabled }, true},
		"revoke":  {func(r *Record) { r.Status, r.RevokeReason = StatusRevoked, "lost" }, true},
		"schedule deletion": {func(r *Record) {
			if err := r.ScheduleDeletion(0, now); err != nil {
				panic(err)
			}
		}, true},
		"deletion claim": {func(r *Record) { r.Deleting, r.DeletingOwner, r.DeletingSince = true, "o", 1 }, true},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			for _, write := range []string{"put", "compare and put"} {
				daos := testutil.NewMemoryDAOFactory()
				s, err := NewStore(daos)
				require.NoError(t, err)
				rec := Implicit("k", "software")
				rec.CreatedAt = 1
				rec.Policy = &Policy{Version: 1, MaxUsageCount: 50, AllowedPrincipals: []string{"alice"}, Release: &ReleaseCondition{}}
				require.NoError(t, json.Unmarshal([]byte(storedConditions["unknown field"]), rec.Policy.Release))
				rec.Safety = &Safety{MaxOperations: 10}
				rec.Rotation = &Rotation{Enabled: true, AutoRotate: true, IntervalSeconds: 3600, NextRotation: due, ScheduledVersion: 1}
				name, err := recordName("acme", rec.Backend, rec.KeyID)
				require.NoError(t, err)
				require.NoError(t, s.records.Save(ctx, &Entity{Name: name, Record: *rec}))

				read, _, err := s.Load(ctx, "acme", "software", "k")
				require.NoError(t, err)
				next := read.Clone()
				tc.edit(next)
				if write == "put" {
					err = s.Put(ctx, "acme", next)
				} else {
					var swapped bool
					swapped, err = s.CompareAndPut(ctx, "acme", read, next)
					assert.Equal(t, tc.allowed, swapped, write)
				}
				got, _, loadErr := s.Load(ctx, "acme", "software", "k")
				require.NoError(t, loadErr)
				if tc.allowed {
					require.NoError(t, err, write)
					assert.Equal(t, next, got, write)
					continue
				}
				var invalid *InvalidReleaseConditionError
				require.ErrorAs(t, err, &invalid, write)
				assert.Equal(t, read, got, write)
			}
		})
	}
}

// Under a release condition this build does not know, the counters move only
// as uses, a given-back release and a new key version move them, so a key at
// its limit stays there: setting the limits it already has is refused.
func TestStoreLimitsCountersUnderAnUnknownCondition(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	giveBack := func(r *Record) {
		r.Usage.Uses--
		r.OperationCounts[OpReleaseKey]--
	}
	for name, tc := range map[string]struct {
		edit    func(*Record)
		allowed bool
	}{
		"identical limits set again": {func(r *Record) {
			r.Safety = &Safety{MaxOperations: 10, MaxBytes: 100}
			r.Usage.RestartSafety()
		}, false},
		"limits set again after a use": {func(r *Record) { r.Use(OpEncrypt, 1, now); r.Usage.RestartSafety() }, false},
		"disable that restarts the limits": {func(r *Record) {
			r.Status = StatusDisabled
			r.Usage.RestartSafety()
		}, false},
		"raised operations base":            {func(r *Record) { r.Usage.OperationsBase++ }, false},
		"raised bytes base":                 {func(r *Record) { r.Usage.BytesBase++ }, false},
		"fewer operations":                  {func(r *Record) { r.Usage.Operations-- }, false},
		"fewer bytes":                       {func(r *Record) { r.Usage.Bytes-- }, false},
		"cleared counters":                  {func(r *Record) { r.Usage, r.OperationCounts = Usage{Version: 2}, nil }, false},
		"older version":                     {func(r *Record) { r.Usage.Version = 1 }, false},
		"use taken off alone":               {func(r *Record) { r.Usage.Uses-- }, false},
		"operation counted for no use":      {func(r *Record) { r.OperationCounts[OpEncrypt]++ }, false},
		"operation count moved":             {func(r *Record) { r.OperationCounts[OpEncrypt]--; r.OperationCounts[OpSign]++ }, false},
		"two releases given back":           {func(r *Record) { giveBack(r); giveBack(r) }, false},
		"release given back and fewer uses": {func(r *Record) { giveBack(r); r.Usage.Operations-- }, false},
		"encryption given back": {func(r *Record) {
			r.Usage.Uses--
			r.OperationCounts[OpEncrypt]--
		}, false},
		"new version that raises its base": {func(r *Record) { r.Material(3); r.Usage.OperationsBase = 5 }, false},
		"new version that drops uses":      {func(r *Record) { r.Material(3); r.Usage.Uses -= 5 }, false},
		"bytes charged for no operation":   {func(r *Record) { r.Usage.Bytes += 7 }, false},
		"use with bytes and no operation": {func(r *Record) {
			r.UseMetered(OpEncrypt, false, 0, now)
			r.Usage.Bytes += 7
		}, false},
		"new version with bytes and no operation": {func(r *Record) { r.Material(3); r.Usage.Bytes = 7 }, false},

		"charge":                         {func(r *Record) { r.Use(OpEncrypt, 7, now) }, true},
		"use that is not metered":        {func(r *Record) { r.UseMetered(OpEncrypt, false, 0, now) }, true},
		"charge of a counted use":        {func(r *Record) { r.ChargeSafety(7) }, true},
		"charges of several operations":  {func(r *Record) { r.Use(OpEncrypt, 7, now); r.Use(OpSign, 0, now); r.Use(OpSign, 0, now) }, true},
		"release":                        {func(r *Record) { r.UseMetered(OpReleaseKey, false, 0, now) }, true},
		"release given back":             {giveBack, true}, // by a Put, which expects no record, refused
		"new version":                    {func(r *Record) { r.Material(3) }, true},
		"charge of a new version":        {func(r *Record) { r.Material(3); r.Use(OpEncrypt, 7, now) }, true},
		"disable that changes no number": {func(r *Record) { r.Status = StatusDisabled }, true},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			for _, write := range []string{"put", "compare and put"} {
				s, err := NewStore(testutil.NewMemoryDAOFactory())
				require.NoError(t, err)
				rec := Implicit("k", "software")
				rec.CreatedAt = 1
				rec.Policy = &Policy{Version: 1, Release: &ReleaseCondition{}}
				require.NoError(t, json.Unmarshal([]byte(storedConditions["unknown field"]), rec.Policy.Release))
				rec.Safety = &Safety{MaxOperations: 10, MaxBytes: 100}
				rec.Usage = Usage{Uses: 14, Operations: 12, Bytes: 120, Version: 2, OperationsBase: 2, BytesBase: 20}
				rec.OperationCounts = map[Operation]uint64{OpEncrypt: 12, OpReleaseKey: 2}
				recName, err := recordName("acme", rec.Backend, rec.KeyID)
				require.NoError(t, err)
				require.NoError(t, s.records.Save(ctx, &Entity{Name: recName, Record: *rec}))

				read, _, err := s.Load(ctx, "acme", "software", "k")
				require.NoError(t, err)
				next := read.Clone()
				tc.edit(next)
				if write == "put" {
					err = s.Put(ctx, "acme", next)
				} else {
					var swapped bool
					swapped, err = s.CompareAndPut(ctx, "acme", read, next)
					assert.Equal(t, tc.allowed, swapped, write)
				}
				got, _, loadErr := s.Load(ctx, "acme", "software", "k")
				require.NoError(t, loadErr)
				if tc.allowed && (name != "release given back" || write != "put") {
					require.NoError(t, err, write)
					assert.Equal(t, next, got, write)
					continue
				}
				var invalid *InvalidReleaseConditionError
				require.ErrorAs(t, err, &invalid, write)
				assert.Equal(t, read, got, write)
			}
		})
	}
}

// A release is given back only over the record it was counted in. A Put names
// no such record, so one of a copy read before the release was counted would
// take the count off again: it is refused, and both counters stay.
func TestStoreGivesAReleaseBackOnlyOverTheExpectedRecord(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	s, _ := newRawConditionStore(t, storedConditions["unknown field"])
	load := func() *Record {
		t.Helper()
		rec, found, err := s.Load(ctx, "acme", "software", "k")
		require.NoError(t, err)
		require.True(t, found)
		return rec
	}
	first := load()
	first.UseMetered(OpReleaseKey, false, 0, now)
	require.NoError(t, s.Put(ctx, "acme", first), "a Put that counts a release is written")

	stale := load()
	counted := stale.Clone()
	counted.UseMetered(OpReleaseKey, false, 0, now)
	swapped, err := s.CompareAndPut(ctx, "acme", stale, counted)
	require.NoError(t, err)
	require.True(t, swapped)

	disabled := stale.Clone()
	disabled.Status = StatusDisabled
	for name, rec := range map[string]*Record{"as read": stale, "disabled": disabled} {
		var invalid *InvalidReleaseConditionError
		require.ErrorAs(t, s.Put(ctx, "acme", rec), &invalid, name)
		got := load()
		assert.Equal(t, uint64(2), got.Usage.Uses, name)
		assert.Equal(t, uint64(2), got.OperationCounts[OpReleaseKey], name)
		assert.Equal(t, stale.Status, got.Status, name)
	}

	swapped, err = s.CompareAndPut(ctx, "acme", counted, stale)
	require.NoError(t, err)
	require.True(t, swapped, "the record it was counted in is expected")
	assert.Equal(t, stale, load())
}

// A document that names release twice decodes to one condition of both, and
// the bytes kept are only the last one's. A write of such a record stores the
// whole condition: a restriction only an earlier member states stays.
func TestStoreWritesTheWholeConditionOfARepeatedMember(t *testing.T) {
	ctx := context.Background()
	for _, how := range []string{"put", "compare and put"} {
		t.Run(how, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			s, stored := newRawRecordStore(t, func(raw string) string {
				return strings.Replace(raw, `"release": {`, `"release": { "min_root_class": "platform-rooted" }, "release": {`, 1)
			})
			require.Equal(t, 2, strings.Count(stored(), `"release": {`))
			read, found, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, claims.RootPlatformRooted, read.Policy.Release.MinRootClass)

			counted := read.Clone()
			counted.Use(OpSign, 0, time.Unix(1_700_000_000, 0))
			if how == "put" {
				require.NoError(t, s.Put(ctx, "acme", counted))
			} else {
				swapped, err := s.CompareAndPut(ctx, "acme", read, counted)
				require.NoError(t, err)
				require.True(t, swapped)
			}
			got, _, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			assert.Equal(t, uint64(1), got.Usage.Uses)
			assert.Equal(t, claims.RootPlatformRooted, got.Policy.Release.MinRootClass)
			assert.Contains(t, stored(), "min_firmware")
			require.Error(t, got.Policy.Release.Validate(), "the member this build does not know stays too")
		})
	}
}

// The last counted release given back leaves no count of it behind.
func TestAccountsUseGivesBackTheLastRelease(t *testing.T) {
	before := Implicit("k", "software")
	counted := before.Clone()
	counted.UseMetered(OpReleaseKey, false, 0, time.Unix(1_700_000_000, 0))
	assert.True(t, accountsUse(before, counted))
	assert.True(t, accountsUse(counted, before))
	assert.False(t, accountsUse(before, &Record{OperationCounts: map[Operation]uint64{OpReleaseKey: 1}}))
}

// Field names compare without regard to case, as encoding/json compares
// them, so a known field in another case is not an unknown one.
func TestReleaseCondition_KnownFieldInAnotherCaseIsKnown(t *testing.T) {
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"PLATFORM_CLASSES":["tpm"],"Reference_Values":["golden"]}`), &c))
	require.NoError(t, c.Validate())
}

// A condition in an old form with another field changed still encodes the
// old launch measurements and the zero age, and one with an unknown field
// that field, so it never reads back as one that releases.
func TestReleaseCondition_PartlyChangedOldFormStaysInvalid(t *testing.T) {
	for name, change := range map[string]struct {
		stored string
		edit   func(*ReleaseCondition)
	}{
		"named launch measurements": {
			`{"platform_classes":["tpm"],"reference_values":["golden"],"launch_measurements":[{"name":"kernel","digest":"AQID"}],"max_evidence_age_seconds":60}`,
			func(c *ReleaseCondition) { c.ReferenceValues = []string{"other"} },
		},
		"zero age": {
			`{"platform_classes":["tpm"],"reference_values":["golden"],"launch_measurements":["AQID"],"max_evidence_age_seconds":0}`,
			func(c *ReleaseCondition) { c.LaunchMeasurements = [][]byte{{4, 5, 6}} },
		},
		"unknown field": {
			`{"platform_classes":["tpm"],"min_firmware":"7","reference_values":["golden"]}`,
			func(c *ReleaseCondition) { c.ReferenceValues = []string{"other"} },
		},
	} {
		t.Run(name, func(t *testing.T) {
			var c, back ReleaseCondition
			require.NoError(t, json.Unmarshal([]byte(change.stored), &c))
			change.edit(&c)
			requireInvalidCondition(t, &c)
			enc, err := json.Marshal(c)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(enc, &back))
			requireInvalidCondition(t, &back)
			assert.Equal(t, c.ReferenceValues, back.ReferenceValues)
			assert.Equal(t, c.LaunchMeasurements, back.LaunchMeasurements)
		})
	}
}
