// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"
)

// A holder whose lease passed and whose guard another writer took over
// commits nothing: its delayed write is refused by the storage, whatever
// its context allows.
func TestLockWrites_DelayedWriteAfterTakeoverCommitsNothing(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	cert := generateTestCert(t, "Delayed CA")
	fp := Fingerprint(cert)
	require.NoError(t, store.Add(ctx, cert, purposeOpts(PurposeIDevIDIssuer)))
	require.NoError(t, store.Delete(ctx, fp))
	tombstone, err := store.dao.Get(ctx, store.computeID(fp))
	require.NoError(t, err)

	guarded, unlock, err := store.lockWrites(ctx)
	require.NoError(t, err)
	defer unlock()

	// The lease passes and another writer takes the guard over.
	held, err := store.guard.Get(ctx, store.guardIDGen.NextID(&writeGuardEntity{Name: writeGuardName}))
	require.NoError(t, err)
	expired := *held
	expired.Expires = time.Now().Add(-time.Second)
	swapped, err := store.guard.CompareAndSwap(ctx, held, &expired)
	require.NoError(t, err)
	require.True(t, swapped)
	_, release, err := store.lockWrites(ctx)
	require.NoError(t, err)
	defer release()

	// The first holder's delayed restore clears the tombstone only if the
	// storage ignores the guard.
	restored := *tombstone
	restored.Removed = false
	judged, err := expectStored(store.dao, tombstone)
	require.NoError(t, err)
	applied, err := saveGuarded(context.WithoutCancel(guarded), store, store.dao, []qrdbsdk.KVGuard{judged}, &restored)
	require.ErrorIs(t, err, ErrStoreConflict)
	require.False(t, applied)

	record, err := store.dao.Get(ctx, store.computeID(fp))
	require.NoError(t, err)
	require.True(t, isTombstone(record), "a holder past its lease cleared a tombstone")
}
