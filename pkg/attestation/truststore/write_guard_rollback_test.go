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

package truststore

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// seededRecord stores a config root record as SeedConfig creates it and
// returns it.
func seededRecord(t *testing.T, store *DAOStore, name string) *TrustCertEntity {
	t.Helper()
	entity := newTrustCertEntity(generateTestCert(t, name), PurposeTPMManufacturer, SourceConfig)
	entity.ConfigSeeded = true
	entity.SetEntityID(store.computeID(entity.Fingerprint))
	stored, err := store.dao.SaveIfAbsent(context.Background(), entity)
	require.NoError(t, err)
	require.True(t, stored)
	return entity
}

// A seed whose lease has passed rolls nothing back: another writer may
// have taken the guard over and judged by the records the seed created, so
// deleting them now would be a write outside the guard.
func TestSeedRollback_AfterTheLeaseWritesNothing(t *testing.T) {
	store := newTestDAOTrustStore(t)
	entity := seededRecord(t, store, "Seeded")

	expired := context.WithValue(context.Background(), guardLeaseKey{}, time.Now().Add(-time.Second))
	store.rollbackSeed(expired, []*TrustCertEntity{entity})

	_, err := store.dao.Get(context.Background(), entity.EntityID())
	require.NoError(t, err, "a holder past its lease deleted a seeded record")
}

// A seed whose caller gave up while the lease still runs rolls back what it
// created: the rollback outlives the caller's cancellation, not the lease.
func TestSeedRollback_WithinTheLeaseOutlivesTheCaller(t *testing.T) {
	store := newTestDAOTrustStore(t)
	entity := seededRecord(t, store, "Seeded")

	caller, cancel := context.WithCancel(context.Background())
	cancel()
	held := context.WithValue(caller, guardLeaseKey{}, time.Now().Add(time.Minute))
	store.rollbackSeed(held, []*TrustCertEntity{entity})

	_, err := store.dao.Get(context.Background(), entity.EntityID())
	require.Error(t, err, "the rollback left a record the failed seed created")
}

// The guarded writes carry the lease end the rollback is bound to.
func TestLockWrites_GuardedContextCarriesTheLeaseEnd(t *testing.T) {
	store := newTestDAOTrustStore(t)
	guarded, unlock, err := store.lockWrites(context.Background())
	require.NoError(t, err)
	defer unlock()
	deadline, ok := guarded.Deadline()
	require.True(t, ok)
	require.Equal(t, deadline, guardLeaseEnd(guarded))
	require.True(t, guardLeaseEnd(context.Background()).IsZero())
}
