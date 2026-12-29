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

package migration_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms/migration"
)

func newStore(t *testing.T) *migration.Store {
	t.Helper()
	store, err := migration.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	return store
}

// create stores a record of tenant made at the given time.
func create(t *testing.T, store *migration.Store, tenant string, at time.Time) *migration.Record {
	t.Helper()
	id, err := migration.NewID()
	require.NoError(t, err)
	rec := &migration.Record{ID: id, CreatedAt: at, Request: migration.Request{Destination: "b"}}
	require.NoError(t, store.Create(context.Background(), tenant, rec))
	return rec
}

func TestNewStore_Refusals(t *testing.T) {
	_, err := migration.NewStore(nil)
	require.ErrorIs(t, err, migration.ErrNilDAOFactory)

	_, err = migration.NewStore(dao.NewStoreFactory(nil))
	var storeErr *migration.StoreError
	require.ErrorAs(t, err, &storeErr)
	var unavailable *dao.DatabaseUnavailableError
	require.ErrorAs(t, err, &unavailable)
}

// TestStore_CreateNeverReplaces proves a second record under one ID is
// refused and the first one stays.
func TestStore_CreateNeverReplaces(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	first := create(t, store, "acme", now)
	assert.Equal(t, "acme", first.TenantID)

	err := store.Create(ctx, "acme", &migration.Record{ID: first.ID, Request: migration.Request{Destination: "other"}})
	var storeErr *migration.StoreError
	require.ErrorAs(t, err, &storeErr)
	got, err := store.Load(ctx, "acme", first.ID)
	require.NoError(t, err)
	assert.Equal(t, "b", got.Destination)
}

func TestStore_RefusesBadNames(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	require.ErrorIs(t, store.Create(ctx, "acme", nil), migration.ErrNilRecord)

	var invalid *migration.InvalidRecordKeyError
	require.ErrorAs(t, store.Create(ctx, "acme", &migration.Record{ID: "x"}), &invalid)
	id, err := migration.NewID()
	require.NoError(t, err)
	require.ErrorAs(t, store.Create(ctx, "a/b", &migration.Record{ID: id}), &invalid)
	_, err = store.List(ctx, "a/b")
	require.ErrorAs(t, err, &invalid)
	_, err = store.Load(ctx, "a/b", id)
	require.ErrorAs(t, err, &invalid)
}

func TestStore_LoadNotFound(t *testing.T) {
	store := newStore(t)
	stored := create(t, store, "acme", now)
	absent, err := migration.NewID()
	require.NoError(t, err)
	for _, id := range []string{absent, "", "../" + stored.ID, strings.ToUpper("ab" + stored.ID[2:])} {
		_, err := store.Load(context.Background(), "acme", id)
		require.ErrorIs(t, err, migration.ErrNotFound, "ID %q", id)
	}
	_, err = store.Load(context.Background(), "", stored.ID)
	require.ErrorIs(t, err, migration.ErrNotFound, "the system tenant does not read a tenant's plan")
}

// TestStore_ListsOneTenantNewestFirst lists more records than one page
// holds, with a tenant whose name starts with the listed one's.
func TestStore_ListsOneTenantNewestFirst(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	var want []string
	for i := range 120 {
		rec := create(t, store, "acme", now.Add(-time.Duration(i)*time.Minute))
		want = append(want, rec.ID)
	}
	create(t, store, "acme-2", now)
	system := create(t, store, "", now)

	listed, err := store.List(ctx, "acme")
	require.NoError(t, err)
	got := make([]string, len(listed))
	for i, rec := range listed {
		got[i] = rec.ID
	}
	assert.Equal(t, want, got)

	listed, err = store.List(ctx, "")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, system.ID, listed[0].ID)

	listed, err = store.List(ctx, "nobody")
	require.NoError(t, err)
	assert.Empty(t, listed)
}

func TestErrors_NameWhatFailed(t *testing.T) {
	cause := fmt.Errorf("disk gone")
	for want, err := range map[string]error{
		`migration: key migration "x" not found`: &migration.NotFoundError{ID: "x"},
		`migration: invalid tenant "a/b"`:        &migration.InvalidRecordKeyError{Field: "tenant", Value: "a/b"},
		`migration: get "k": disk gone`:          &migration.StoreError{Op: "get", Key: "k", Err: cause},
	} {
		assert.EqualError(t, err, want)
	}
	assert.Contains(t, (&migration.TooManyKeysError{Limit: 7}).Error(), "more than 7 keys")
}
