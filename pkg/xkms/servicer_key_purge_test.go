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

package xkms

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPurgeAllDueKeysCoversEveryTenant proves the host-wide purge removes a
// due key and drops a due record whose key is already gone, so a purge run
// on every node is idempotent.
func TestPurgeAllDueKeysCoversEveryTenant(t *testing.T) {
	svc := keyManagementService(t)
	ctx := systemCtx()
	now := time.Now()

	_, err := svc.ScheduleKeyDeletionFor(ctx, "software", "signer", keypolicy.MinDeletionWindow)
	require.NoError(t, err)

	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	ghost := keypolicy.Implicit("ghost", "software")
	require.NoError(t, ghost.ScheduleDeletion(keypolicy.MinDeletionWindow, now))
	require.NoError(t, store.Put(ctx, "acme", ghost))

	purged, err := svc.PurgeAllDueKeys(ctx, now)
	require.NoError(t, err)
	assert.Zero(t, purged, "nothing is purged inside the window")

	due := now.Add(keypolicy.MinDeletionWindow + time.Minute)
	purged, err = svc.PurgeAllDueKeys(ctx, due)
	require.NoError(t, err)
	assert.Equal(t, 2, purged)
	_, err = svc.GetKey(ctx, "software", "signer")
	assert.True(t, errors.Is(err, ErrKeyNotFound), "purged key: err = %v", err)
	_, found, err := store.Load(ctx, "acme", "software", "ghost")
	require.NoError(t, err)
	assert.False(t, found, "a due record whose key is gone is dropped")

	purged, err = svc.PurgeAllDueKeys(ctx, due)
	require.NoError(t, err)
	assert.Zero(t, purged, "a second run finds nothing to purge")
}

func TestPurgeDueKeys_CancelAfterListKeepsTheKey(t *testing.T) {
	svc := keyManagementService(t)
	ctx := systemCtx()

	require.NoError(t, svc.DeleteKey(ctx, "software", "signer"))
	cancelled := false
	svc.purgeListedHook = func(keyID string) {
		if keyID != "signer" || cancelled {
			return
		}
		cancelled = true
		_, err := svc.CancelKeyDeletionFor(ctx, "software", "signer")
		require.NoError(t, err)
	}

	purged, err := svc.PurgeDueKeys(ctx, "", time.Now().Add(keypolicy.DefaultDeletionWindow+time.Minute))
	require.NoError(t, err)
	assert.True(t, cancelled, "the hook ran between List and the purge")
	assert.Empty(t, purged)
	_, err = svc.GetKey(ctx, "software", "signer")
	require.NoError(t, err, "a key whose deletion was cancelled is kept")
}

// TestRunKeyPurgePurgesOnEachTick proves the purge loop purges at the time
// each tick carries and returns when its context ends.
func TestRunKeyPurgePurgesOnEachTick(t *testing.T) {
	svc := keyManagementService(t)
	ctx, cancel := context.WithCancel(systemCtx())
	defer cancel()

	_, err := svc.ScheduleKeyDeletionFor(ctx, "software", "signer", keypolicy.MinDeletionWindow)
	require.NoError(t, err)

	ticks := make(chan time.Time)
	done := make(chan struct{})
	// The scheduler's context carries no identity: the sweep binds its own.
	sched, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		svc.RunKeyPurge(sched, ticks)
		close(done)
	}()

	ticks <- time.Now()
	ticks <- time.Now()
	_, err = svc.GetKey(ctx, "software", "signer")
	require.NoError(t, err, "a tick inside the window keeps the key")

	ticks <- time.Now().Add(keypolicy.MinDeletionWindow + time.Minute)
	ticks <- time.Now()
	_, err = svc.GetKey(ctx, "software", "signer")
	assert.True(t, errors.Is(err, ErrKeyNotFound), "a due tick purges the key: err = %v", err)

	stop()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RunKeyPurge did not return after its context ended")
	}
}
