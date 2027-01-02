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
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// afterReadDAO runs onRead once, right after the first natural-key read it
// serves, so a test can place another writer between a read and the write
// that follows it.
type afterReadDAO struct {
	qrdbsdk.GenericDAO[*Entity]
	onRead func()
}

func (d *afterReadDAO) GetByNaturalKey(ctx context.Context, name string) (*Entity, error) {
	e, err := d.GenericDAO.GetByNaturalKey(ctx, name)
	if hook := d.onRead; hook != nil {
		d.onRead = nil
		hook()
	}
	return e, err
}

// A Put that keeps a stored condition which does not validate never
// writes it back over a valid condition another writer stored after Put
// read the record: the kept condition is the one stored when the write
// lands, or the write is refused.
func TestStorePutKeepsNoConditionReplacedMeanwhile(t *testing.T) {
	ctx := context.Background()
	s, raw := newTestStore(t)

	bad := validCondition()
	bad.MinRootClass = claims.RootVirtual // no boundary named
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: bad}
	name, err := recordName("acme", rec.Backend, rec.KeyID)
	require.NoError(t, err)
	require.NoError(t, raw.Save(ctx, &Entity{Name: name, Record: *rec}))

	stored, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	revoked := stored.Clone()
	revoked.Status = StatusRevoked

	corrected := stored.Clone()
	corrected.Policy.Release = validCondition()
	s.records = &afterReadDAO{GenericDAO: s.records, onRead: func() {
		require.NoError(t, raw.Save(ctx, &Entity{Name: name, Record: *corrected}))
	}}

	var invalid *InvalidReleaseConditionError
	require.ErrorAs(t, s.Put(ctx, "acme", revoked), &invalid,
		"the kept condition is no longer the stored one")

	after, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	assert.Equal(t, validCondition(), after.Policy.Release, "the corrected condition stays")
}

// A Put of a copy read before a release was counted never takes the count off
// again, whichever of the two records has the condition: the refusal is an
// error, and the caller that expects the counted record still gives it back.
func TestStorePutTakesNoCountedReleaseOff(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	for name, edit := range map[string]func(*Record){
		"as read":             func(*Record) {},
		"disabled":            func(r *Record) { r.Status = StatusDisabled },
		"another condition":   func(r *Record) { r.Policy.Release.MaxEvidenceAgeSeconds = 60 },
		"without a condition": func(r *Record) { r.Policy.Release = nil },
		"without a policy":    func(r *Record) { r.Policy = nil },
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newTestStore(t)
			rec := Implicit("k", "software")
			rec.Policy = &Policy{Version: 1, MaxUsageCount: 1, Release: validCondition()}
			require.NoError(t, s.Put(ctx, "acme", rec), "the first write of an absent record lands")
			counted, stale := loadKey(t, s), loadKey(t, s)
			before := counted.Clone()
			counted.UseMetered(OpReleaseKey, false, 0, now)
			swapped, err := s.CompareAndPut(ctx, "acme", before, counted)
			require.NoError(t, err)
			require.True(t, swapped)

			edit(stale)
			var refused *StoreError
			require.ErrorAs(t, s.Put(ctx, "acme", stale), &refused)
			assert.Equal(t, "put", refused.Op)
			assert.Equal(t, counted, loadKey(t, s))

			fresh := loadKey(t, s)
			edit(fresh)
			require.NoError(t, s.Put(ctx, "acme", fresh), "the same edit of the counted record lands")
			assert.Equal(t, uint64(1), loadKey(t, s).Usage.Uses)
			swapped, err = s.CompareAndPut(ctx, "acme", fresh, before)
			require.NoError(t, err)
			assert.True(t, swapped, "a release is given back over the record it was counted in")
		})
	}

	t.Run("a condition the stored record has not", func(t *testing.T) {
		s, _ := newTestStore(t)
		rec := Implicit("k", "software")
		rec.Usage.Uses = 2
		require.NoError(t, s.Put(ctx, "acme", rec))
		rec.Policy = &Policy{Version: 1, Release: validCondition()}
		rec.Usage.Uses = 1
		var refused *StoreError
		require.ErrorAs(t, s.Put(ctx, "acme", rec), &refused)
		assert.Equal(t, uint64(2), loadKey(t, s).Usage.Uses)
	})
	t.Run("no condition on either side", func(t *testing.T) {
		s, _ := newTestStore(t)
		rec := Implicit("k", "software")
		rec.Usage.Uses = 2
		require.NoError(t, s.Put(ctx, "acme", rec))
		rec.Usage.Uses = 1
		require.NoError(t, s.Put(ctx, "acme", rec))
		assert.Equal(t, uint64(1), loadKey(t, s).Usage.Uses)
	})
}

// A Put is judged against the record it lands over: a release counted, or a
// first record stored, between its read and its write is not overwritten.
// A Put that read no condition, and states none, does not erase one installed
// after its read: it is judged again against the record that has it.
func TestStorePutErasesNoConditionInstalledMeanwhile(t *testing.T) {
	ctx := context.Background()
	s, raw := newTestStore(t)
	rec := Implicit("k", "software")
	require.NoError(t, s.Put(ctx, "acme", rec))

	installed := loadKey(t, s)
	installed.Policy = &Policy{Version: 1, MaxUsageCount: 1, Release: validCondition()}
	installed.UseMetered(OpReleaseKey, false, 0, time.Unix(1_700_000_000, 0))
	s.records = &afterReadDAO{GenericDAO: s.records, onRead: func() {
		require.NoError(t, raw.Save(ctx, &Entity{Name: "acme/software/k", Record: *installed}))
	}}
	rec.Description = "edited"
	var refused *StoreError
	require.ErrorAs(t, s.Put(ctx, "acme", rec), &refused)
	assert.Equal(t, installed, loadKey(t, s))

	// Without a condition on either side the write lands on its second try.
	s, raw = newTestStore(t)
	require.NoError(t, s.Put(ctx, "acme", rec))
	s.records = &afterReadDAO{GenericDAO: s.records, onRead: func() {
		require.NoError(t, raw.Save(ctx, &Entity{Name: "acme/software/k", Record: *Implicit("k", "software")}))
	}}
	require.NoError(t, s.Put(ctx, "acme", rec))
	assert.Equal(t, "edited", loadKey(t, s).Description)
}

// Of two first writers with different policies and equal counts, the one that
// loses the insert gets a conflict it can recognise, and the winner's policy
// stays, whether or not either has a release condition.
func TestStorePutLosingTheFirstInsertIsAConflict(t *testing.T) {
	ctx := context.Background()
	for name, release := range map[string]*ReleaseCondition{"no condition": nil, "a condition": validCondition()} {
		t.Run(name, func(t *testing.T) {
			s, raw := newTestStore(t)
			won := Implicit("k", "software")
			won.Policy = &Policy{Version: 1, DeniedPrincipals: []string{"mallory"}, Release: release}
			lost := Implicit("k", "software")
			lost.Policy = &Policy{Version: 1, AllowedPrincipals: []string{"mallory"}, Release: release}
			s.records = &afterReadDAO{GenericDAO: s.records, onRead: func() {
				require.NoError(t, raw.Save(ctx, &Entity{Name: "acme/software/k", Record: *won}))
			}}
			err := s.Put(ctx, "acme", lost)
			var refused *StoreError
			require.ErrorAs(t, err, &refused)
			assert.True(t, qrdbsdk.IsDatabaseErrorCode(err, qrdbsdk.ErrAlreadyExists), "got %v", err)
			assert.Equal(t, won, loadKey(t, s))

			require.NoError(t, s.Put(ctx, "acme", lost), "a Put that read the stored record replaces it")
		})
	}
}

func TestStorePutOverwritesNoRecordStoredMeanwhile(t *testing.T) {
	ctx := context.Background()
	for _, first := range []bool{true, false} {
		s, raw := newTestStore(t)
		rec := Implicit("k", "software")
		rec.Policy = &Policy{Version: 1, Release: validCondition()}
		if !first {
			require.NoError(t, s.Put(ctx, "acme", rec))
		}
		counted := rec.Clone()
		counted.UseMetered(OpReleaseKey, false, 0, time.Unix(1_700_000_000, 0))
		s.records = &afterReadDAO{GenericDAO: s.records, onRead: func() {
			require.NoError(t, raw.Save(ctx, &Entity{Name: "acme/software/k", Record: *counted}))
		}}
		var refused *StoreError
		require.ErrorAs(t, s.Put(ctx, "acme", rec), &refused, "first write %t", first)
		assert.Equal(t, uint64(1), loadKey(t, s).Usage.Uses, "first write %t", first)
	}
}
