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
	"crypto"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/claimclock"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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
	// Two services on one datastore and one backend: node B rotates the
	// key, node A purges it while B's rotation is generating the next
	// version.
	shared, err := setupDeriveService(t).LookupBackend("software")
	require.NoError(t, err)
	kv := qrdbsdk.NewMemoryKVStore()
	policies := testutil.NewMemoryDAOFactory()
	newNode := func(b Backend) *XKMSService {
		svc, err := NewService(&ServiceConfig{Backends: map[string]Backend{"software": b}, DefaultBackend: "software"})
		require.NoError(t, err)
		versions, err := keyversion.NewStore(dao.NewStoreFactory(kv))
		require.NoError(t, err)
		svc.SetKeyVersionStore(versions)
		store, err := keypolicy.NewStore(policies)
		require.NoError(t, err)
		svc.SetKeyPolicyStore(store)
		return svc
	}
	generating, proceed := make(chan struct{}), make(chan struct{})
	nodeA := newNode(shared)
	nodeB := newNode(&blockingGenerateBackend{Backend: shared, generating: generating, proceed: proceed})
	genKey(t, nodeA, "", "signer", "ecdsa", 0)
	ctx := context.Background()
	now := time.Now()

	rotated := make(chan error, 1)
	go func() {
		_, err := nodeB.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "signer"})
		rotated <- err
	}()
	select {
	case <-generating:
	case <-time.After(15 * time.Second):
		t.Fatal("node B's rotation never reached key generation")
	}

	// B holds the rotation claim and has passed its status check; A
	// schedules the deletion and purges while B generates.
	_, err = nodeA.ScheduleKeyDeletionFor(ctx, "software", "signer", keypolicy.MinDeletionWindow)
	require.NoError(t, err)
	_, firstErr := nodeA.PurgeDueKeys(ctx, "", dueAfter(now))
	close(proceed)
	select {
	case <-rotated:
	case <-time.After(15 * time.Second):
		t.Fatal("node B's rotation never returned")
	}
	if firstErr != nil {
		// The purge yielded to the rotation in flight; the next run purges.
		var conflict *keyversion.VersionConflictError
		require.ErrorAs(t, firstErr, &conflict)
		_, err = nodeA.PurgeDueKeys(ctx, "", dueAfter(now))
		require.NoError(t, err)
	}

	_, err = nodeA.GetKey(ctx, "software", "signer")
	assert.ErrorIs(t, err, ErrKeyNotFound)
	for _, name := range []string{"signer", keyversion.Name("signer", 2)} {
		_, err := findKeyAttrs(ctx, shared, name)
		assert.Error(t, err, "no backend key %s outlives the purge", name)
	}
}

func TestPurgeDueKeys_RotationOutlivingItsClaimLeavesNoOrphan(t *testing.T) {
	// Two services on one datastore and one backend: node B's rotation
	// stalls in key generation past the rotation claim's lifetime; node A
	// takes the expired claim over, purges the key, and B then creates the
	// next version's backend key after A listed the versions.
	shared, err := setupDeriveService(t).LookupBackend("software")
	require.NoError(t, err)
	kv := qrdbsdk.NewMemoryKVStore()
	policies := testutil.NewMemoryDAOFactory()
	newNode := func(b Backend) *XKMSService {
		svc, err := NewService(&ServiceConfig{Backends: map[string]Backend{"software": b}, DefaultBackend: "software"})
		require.NoError(t, err)
		versions, err := keyversion.NewStore(dao.NewStoreFactory(kv))
		require.NoError(t, err)
		svc.SetKeyVersionStore(versions)
		store, err := keypolicy.NewStore(policies)
		require.NoError(t, err)
		svc.SetKeyPolicyStore(store)
		return svc
	}
	generating, proceed := make(chan struct{}), make(chan struct{})
	nodeA := newNode(shared)
	nodeB := newNode(&blockingGenerateBackend{Backend: shared, generating: generating, proceed: proceed})
	genKey(t, nodeA, "", "signer", "ecdsa", 0)
	ctx := context.Background()
	now := time.Now()
	t.Cleanup(func() { claimclock.Now = time.Now })

	rotated := make(chan error, 1)
	go func() {
		_, err := nodeB.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "signer"})
		rotated <- err
	}()
	select {
	case <-generating:
	case <-time.After(15 * time.Second):
		t.Fatal("node B's rotation never reached key generation")
	}

	// B's claim expires while it generates; A purges under the claim it
	// takes over.
	_, err = nodeA.ScheduleKeyDeletionFor(ctx, "software", "signer", keypolicy.MinDeletionWindow)
	require.NoError(t, err)
	claimclock.Now = func() time.Time { return time.Now().Add(keyversion.ClaimTTL + time.Minute) }
	purged, err := nodeA.PurgeDueKeys(ctx, "", dueAfter(now))
	claimclock.Now = time.Now
	require.NoError(t, err)
	require.Len(t, purged, 1, "A purges the key under the claim it took over")

	// B resumes and creates the next version after the purge.
	close(proceed)
	select {
	case err := <-rotated:
		require.Error(t, err, "B's rotation of a purged key fails")
	case <-time.After(15 * time.Second):
		t.Fatal("node B's rotation never returned")
	}

	_, err = nodeA.GetKey(ctx, "software", "signer")
	assert.ErrorIs(t, err, ErrKeyNotFound)
	for _, name := range []string{"signer", keyversion.Name("signer", 2)} {
		_, err := findKeyAttrs(ctx, shared, name)
		assert.Error(t, err, "no backend key %s outlives the purge", name)
	}
	versions, err := nodeA.requireVersionStore()
	require.NoError(t, err)
	_, found, err := versions.Load(ctx, "", "software", "signer")
	require.NoError(t, err)
	assert.False(t, found, "no version record outlives the purge")
}

// blockingGenerateBackend signals generating when an ECDSA key is generated
// and waits for proceed before it generates the key.
type blockingGenerateBackend struct {
	Backend
	generating chan<- struct{}
	proceed    <-chan struct{}
}

func (b *blockingGenerateBackend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.generating <- struct{}{}
	<-b.proceed
	return b.Backend.GenerateECDSA(ctx, attrs)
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
