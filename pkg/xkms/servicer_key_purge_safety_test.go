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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// dueAfter returns a purge time past a minimum deletion window scheduled at now.
func dueAfter(now time.Time) time.Time {
	return now.Add(keypolicy.MinDeletionWindow + time.Minute)
}

func TestPurgeDueKeys_SystemRecordSparesAnotherTenantsKey(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()
	now := time.Now()
	genKey(t, svc, "acme", "shared", "ecdsa", 0)

	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	gone := keypolicy.Implicit("shared", "software")
	require.NoError(t, gone.ScheduleDeletion(keypolicy.MinDeletionWindow, now))
	require.NoError(t, store.Put(ctx, "", gone))

	_, err = svc.PurgeDueKeys(ctx, "", dueAfter(now))
	require.NoError(t, err)
	_, err = svc.GetKey(ctxFor("acme"), "software", "shared")
	require.NoError(t, err, "a system record never purges another tenant's key")
	_, found, err := store.Load(ctx, "", "software", "shared")
	require.NoError(t, err)
	assert.False(t, found, "the system record whose key is gone is dropped")
}

func TestPurgeDueKeys_DuplicateKeyIDAcrossTenants(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()
	now := time.Now()

	_, err := svc.ScheduleKeyDeletionFor(ctx, "software", "signer", keypolicy.MinDeletionWindow)
	require.NoError(t, err)
	genKey(t, svc, "acme", "signer", "ecdsa", 0)

	purged, err := svc.PurgeDueKeys(ctx, "", dueAfter(now))
	require.NoError(t, err)
	assert.Equal(t, []string{"signer"}, purged)
	_, err = svc.GetKey(ctxFor("acme"), "software", "signer")
	require.NoError(t, err, "the other tenant's key of the same ID is kept")

	purged, err = svc.PurgeDueKeys(ctx, "acme", dueAfter(now))
	require.NoError(t, err)
	assert.Empty(t, purged, "the other tenant has no due record")
}

func TestPurgeDueKeys_CancelOnAnotherNodeDuringPurge(t *testing.T) {
	svc := setupDeriveService(t)
	daos := testutil.NewMemoryDAOFactory()
	nodeA, err := keypolicy.NewStore(daos)
	require.NoError(t, err)
	nodeB, err := keypolicy.NewStore(daos)
	require.NoError(t, err)
	svc.SetKeyPolicyStore(nodeA)
	genKey(t, svc, "", "signer", "ecdsa", 0)
	ctx := context.Background()
	now := time.Now()

	_, err = svc.ScheduleKeyDeletionFor(ctx, "software", "signer", keypolicy.MinDeletionWindow)
	require.NoError(t, err)
	_, found, err := nodeB.Load(ctx, "", "software", "signer")
	require.NoError(t, err)
	require.True(t, found, "both stores share one datastore")

	var cancelErr error
	ran := false
	svc.purgeDueHook = func(string) {
		ran = true
		svc.SetKeyPolicyStore(nodeB)
		defer svc.SetKeyPolicyStore(nodeA)
		done := make(chan error, 1)
		go func() {
			_, err := svc.CancelKeyDeletionFor(ctx, "software", "signer")
			done <- err
		}()
		select {
		case cancelErr = <-done:
		case <-time.After(10 * time.Second):
			t.Error("the cancellation on the other node never returned")
		}
	}

	purged, err := svc.PurgeDueKeys(ctx, "", dueAfter(now))
	require.NoError(t, err)
	require.True(t, ran)
	require.ErrorIs(t, cancelErr, keypolicy.ErrDeletionInProgress, "a cancel during a purge is refused")
	assert.Equal(t, []string{"signer"}, purged)
	_, err = svc.GetKey(ctx, "software", "signer")
	assert.ErrorIs(t, err, ErrKeyNotFound)
}

func TestPurgeDueKeys_RotationOverlappingPurge(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()
	now := time.Now()

	_, err := svc.ScheduleKeyDeletionFor(ctx, "software", "signer", keypolicy.MinDeletionWindow)
	require.NoError(t, err)
	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	rec, found, err := store.Load(ctx, "", "software", "signer")
	require.NoError(t, err)
	require.True(t, found)
	rec.Rotation = &keypolicy.Rotation{Enabled: true, IntervalSeconds: 3600}
	require.NoError(t, store.Put(ctx, "", rec))

	rotated := make(chan error, 1)
	svc.purgeDueHook = func(string) {
		go func() {
			_, err := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "signer"})
			rotated <- err
		}()
		time.Sleep(300 * time.Millisecond)
	}

	done := make(chan error, 1)
	go func() {
		_, err := svc.PurgeDueKeys(ctx, "", dueAfter(now))
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(15 * time.Second):
		t.Fatal("the purge deadlocked with an overlapping rotation")
	}
	select {
	case <-rotated:
	case <-time.After(15 * time.Second):
		t.Fatal("the rotation never returned")
	}
	_, err = svc.GetKey(ctx, "software", "signer")
	assert.ErrorIs(t, err, ErrKeyNotFound)
}

func TestPurgeDueKeys_ContinuesPastAFailingKey(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()
	now := time.Now()

	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	broken := keypolicy.Implicit("broken", "absent")
	require.NoError(t, broken.ScheduleDeletion(keypolicy.MinDeletionWindow, now))
	require.NoError(t, store.Put(ctx, "", broken))
	_, err = svc.ScheduleKeyDeletionFor(ctx, "software", "signer", keypolicy.MinDeletionWindow)
	require.NoError(t, err)

	purged, err := svc.PurgeDueKeys(ctx, "", dueAfter(now))
	require.Error(t, err, "the failing key is reported")
	assert.Equal(t, []string{"signer"}, purged, "keys after a failing one are still purged")
	_, found, err := store.Load(ctx, "", "absent", "broken")
	require.NoError(t, err)
	assert.True(t, found, "the failing record is kept for the next run")
}
