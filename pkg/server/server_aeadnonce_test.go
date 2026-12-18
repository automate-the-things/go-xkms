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

package server

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aead"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// ============================================================================
// Tests — initializeAEADNonceStore / detachAEADNonceStore
// ============================================================================

// newAEADNonceTestServer returns a server over a real embedded datastore,
// closed when the test ends.
func newAEADNonceTestServer(t *testing.T) *Server {
	t.Helper()
	s := newQRDBTestServer(t)
	s.ctx = context.Background()
	t.Cleanup(func() { _ = s.closeQRDBStorage() })
	return s
}

// TestInitializeAEADNonceStore_Success proves the happy path: the store is
// built and attached to the process-wide guard, so a claim the guard's
// in-memory tracker has forgotten is still refused through it. detach is
// deferred unconditionally so this test cannot leave the shared guard
// pointed at a backend a later test in this binary never built.
func TestInitializeAEADNonceStore_Success(t *testing.T) {
	s := newAEADNonceTestServer(t)

	require.NoError(t, s.initializeAEADNonceStore())
	t.Cleanup(s.detachAEADNonceStore)
	assert.True(t, s.aeadNonceStoreAttached)

	guard, err := aead.SharedAEADNonceGuard()
	require.NoError(t, err)

	key := []byte("aeadnonce-init-success-key")
	nonce := []byte("aeadnonce-init-nonce")
	require.NoError(t, guard.UseContext(context.Background(), key, nonce),
		"the first claim on a fresh pair must be accepted")

	// Forget the in-memory record (what a restart does) without touching the
	// store this test just attached; the persisted claim must still refuse.
	guard.Reset()
	err = guard.UseContext(context.Background(), key, nonce)
	require.Error(t, err, "the attached store must still refuse the pair after the tracker forgets it")
	assert.True(t, errors.Is(err, aead.ErrNonceReuse), "got %v", err)
}

// TestInitializeAEADNonceStore_StorageCreateFails proves that when the
// datastore cannot open the aeadnonce database (here, a transport with no
// database plane) initialization fails with a typed *ErrStorageCreate and
// attaches nothing to the shared guard.
func TestInitializeAEADNonceStore_StorageCreateFails(t *testing.T) {
	client, _, err := testutil.NewQRDBFakeClient()
	require.NoError(t, err)
	ds, err := datastore.New(client, config.DatastoreConfig{})
	require.NoError(t, err)
	s := newMinimalServer(t, &config.Config{})
	s.ctx = context.Background()
	s.datastore.Store(ds)

	err = s.initializeAEADNonceStore()
	require.Error(t, err)
	assert.False(t, s.aeadNonceStoreAttached)

	var storageErr *ErrStorageCreate
	require.ErrorAs(t, err, &storageErr)
	var scopeErr *datastore.ErrDatabaseScope
	assert.ErrorAs(t, err, &scopeErr)
}

// TestDetachAEADNonceStore_RemovesTheAttachedStore proves detach really
// detaches: after it runs, a pair the store held is reachable again, because
// nothing is left consulting it.
func TestDetachAEADNonceStore_RemovesTheAttachedStore(t *testing.T) {
	s := newAEADNonceTestServer(t)
	require.NoError(t, s.initializeAEADNonceStore())

	guard, err := aead.SharedAEADNonceGuard()
	require.NoError(t, err)

	key := []byte("aeadnonce-detach-key")
	nonce := []byte("aeadnonce-detach-nonce")
	require.NoError(t, guard.UseContext(context.Background(), key, nonce))

	s.detachAEADNonceStore()
	assert.False(t, s.aeadNonceStoreAttached)

	// The in-memory tracker still holds the pair from the claim above, so it
	// alone would still refuse; clear it to isolate what detach changed.
	guard.Reset()
	require.NoError(t, guard.UseContext(context.Background(), key, nonce),
		"once detached, a pair the removed store held must no longer be consulted")
}

// TestDetachAEADNonceStore_IsIdempotent proves a second detach (the shape
// shutdown()'s any-error-path callers produce) is a no-op rather than a
// panic or a redundant guard mutation.
func TestDetachAEADNonceStore_IsIdempotent(t *testing.T) {
	s := newAEADNonceTestServer(t)
	require.NoError(t, s.initializeAEADNonceStore())

	s.detachAEADNonceStore()
	assert.False(t, s.aeadNonceStoreAttached)
	assert.NotPanics(t, s.detachAEADNonceStore)
	assert.False(t, s.aeadNonceStoreAttached)
}

// TestDetachAEADNonceStore_NoopWhenNeverAttached proves a server that never
// successfully attached a store (initializeAEADNonceStore was never called,
// or it failed) can still call detach safely -- shutdown() calls it
// unconditionally on every path.
func TestDetachAEADNonceStore_NoopWhenNeverAttached(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	assert.NotPanics(t, s.detachAEADNonceStore)
	assert.False(t, s.aeadNonceStoreAttached)
}

// TestDetachAEADNonceStore_FailedStartKeepsRunningServersStore proves a
// second server whose construction fails after attaching its own store
// leaves the store of a server still running attached: a pair that store
// holds is still refused once the in-memory tracker forgets it.
func TestDetachAEADNonceStore_FailedStartKeepsRunningServersStore(t *testing.T) {
	running := newAEADNonceTestServer(t)
	require.NoError(t, running.initializeAEADNonceStore())
	t.Cleanup(running.detachAEADNonceStore)

	failed := newAEADNonceTestServer(t)
	require.NoError(t, failed.initializeAEADNonceStore())
	failed.closeBackends()
	assert.False(t, failed.aeadNonceStoreAttached)

	guard, err := aead.SharedAEADNonceGuard()
	require.NoError(t, err)
	key := []byte("aeadnonce-failed-start-key")
	nonce := []byte("aeadnonce-failed-start-nonce")
	require.NoError(t, guard.UseContext(context.Background(), key, nonce))
	guard.Reset()
	err = guard.UseContext(context.Background(), key, nonce)
	require.Error(t, err, "the running server's store must still refuse the pair")
	assert.ErrorIs(t, err, aead.ErrNonceReuse)
}

// TestDetachAEADNonceStore_LaterDetachLeavesActiveStore proves detaching a
// server that attached before the one now active leaves the active store
// in place.
func TestDetachAEADNonceStore_LaterDetachLeavesActiveStore(t *testing.T) {
	first := newAEADNonceTestServer(t)
	require.NoError(t, first.initializeAEADNonceStore())
	t.Cleanup(first.detachAEADNonceStore)
	second := newAEADNonceTestServer(t)
	require.NoError(t, second.initializeAEADNonceStore())
	t.Cleanup(second.detachAEADNonceStore)

	first.detachAEADNonceStore()

	guard, err := aead.SharedAEADNonceGuard()
	require.NoError(t, err)
	key := []byte("aeadnonce-later-detach-key")
	nonce := []byte("aeadnonce-later-detach-nonce")
	require.NoError(t, guard.UseContext(context.Background(), key, nonce))
	guard.Reset()
	assert.ErrorIs(t, guard.UseContext(context.Background(), key, nonce), aead.ErrNonceReuse,
		"the second server's store must stay attached")
}


// TestAEADNonceGuard_OverlapClaimsReachEveryAttachedStore proves a claim
// made while two servers are attached is recorded in both datastores: once
// the second server detaches, the first server's store alone still refuses
// a pair claimed during the overlap.
func TestAEADNonceGuard_OverlapClaimsReachEveryAttachedStore(t *testing.T) {
	first := newAEADNonceTestServer(t)
	require.NoError(t, first.initializeAEADNonceStore())
	t.Cleanup(first.detachAEADNonceStore)
	second := newAEADNonceTestServer(t)
	require.NoError(t, second.initializeAEADNonceStore())
	t.Cleanup(second.detachAEADNonceStore)

	guard, err := aead.SharedAEADNonceGuard()
	require.NoError(t, err)
	key := []byte("aeadnonce-overlap-key")
	nonce := []byte("aeadnonce-overlap-nonce")
	require.NoError(t, guard.UseContext(context.Background(), key, nonce))

	second.detachAEADNonceStore()
	guard.Reset()
	assert.ErrorIs(t, guard.UseContext(context.Background(), key, nonce), aead.ErrNonceReuse,
		"the first server's store must hold the claim made while the second was attached")
}

// fakeNonceStore is a PersistentNonceStore answering a fixed claim result.
type fakeNonceStore struct {
	claimed bool
	err     error
	calls   int
}

func (f *fakeNonceStore) ClaimNonce(context.Context, []byte) (bool, error) {
	f.calls++
	return f.claimed, f.err
}

// TestAEADNonceStores_ClaimRefusesUnlessEveryStoreClaims proves the set of
// attached stores claims a pair only when each store claims it: one store
// holding the pair refuses it (and every store is still asked), and one
// store failing fails the claim.
func TestAEADNonceStores_ClaimRefusesUnlessEveryStoreClaims(t *testing.T) {
	ctx := context.Background()
	fresh, held, other := &fakeNonceStore{claimed: true}, &fakeNonceStore{}, &fakeNonceStore{claimed: true}
	claimed, err := aeadNonceStores{fresh, held, other}.ClaimNonce(ctx, []byte("entry"))
	require.NoError(t, err)
	assert.False(t, claimed, "a pair one store already holds is refused")
	assert.Equal(t, 1, other.calls, "every store records the attempt")

	claimed, err = aeadNonceStores{&fakeNonceStore{claimed: true}, &fakeNonceStore{claimed: true}}.ClaimNonce(ctx, []byte("entry"))
	require.NoError(t, err)
	assert.True(t, claimed)

	broken := errors.New("store unavailable")
	claimed, err = aeadNonceStores{&fakeNonceStore{claimed: true}, &fakeNonceStore{err: broken}}.ClaimNonce(ctx, []byte("entry"))
	require.ErrorIs(t, err, broken)
	assert.False(t, claimed)
}

// TestDetachAEADNonceStore_ClearsTheVacatedSlot proves detaching the server
// attached last leaves no reference to it in the attachment list's backing
// array, so a long-lived process does not retain a shut-down server.
func TestDetachAEADNonceStore_ClearsTheVacatedSlot(t *testing.T) {
	first := newAEADNonceTestServer(t)
	require.NoError(t, first.initializeAEADNonceStore())
	t.Cleanup(first.detachAEADNonceStore)
	second := newAEADNonceTestServer(t)
	require.NoError(t, second.initializeAEADNonceStore())
	t.Cleanup(second.detachAEADNonceStore)

	aeadNonceAttachments.mu.Lock()
	backing := aeadNonceAttachments.entries[:cap(aeadNonceAttachments.entries)]
	aeadNonceAttachments.mu.Unlock()
	last := slices.IndexFunc(backing, func(entry aeadNonceAttachment) bool { return entry.owner == second })
	require.GreaterOrEqual(t, last, 0)

	second.detachAEADNonceStore()

	aeadNonceAttachments.mu.Lock()
	defer aeadNonceAttachments.mu.Unlock()
	assert.Nil(t, backing[last].owner, "the backing array still references a detached server")
	assert.Nil(t, backing[last].store)
	assert.False(t, slices.ContainsFunc(aeadNonceAttachments.entries, func(entry aeadNonceAttachment) bool { return entry.owner == second }))
}

// drainProbeBackend is a storage backend whose Close records whether the
// server still had its nonce store attached while its storage drained.
type drainProbeBackend struct {
	storage.Backend
	srv             *Server
	attachedAtClose bool
	closed          bool
}

func (b *drainProbeBackend) Close() error {
	b.closed = true
	b.attachedAtClose = b.srv.aeadNonceStoreAttached
	return b.Backend.Close()
}

// TestCloseBackends_DetachesNonceStoreAfterStorageDrains proves a failed
// start keeps the nonce store attached until the storage, and the requests
// in flight on it, have closed.
func TestCloseBackends_DetachesNonceStoreAfterStorageDrains(t *testing.T) {
	s := newAEADNonceTestServer(t)
	require.NoError(t, s.initializeAEADNonceStore())
	t.Cleanup(s.detachAEADNonceStore)

	probe := &drainProbeBackend{Backend: *s.qrdbStorage.Load(), srv: s}
	var backend storage.Backend = probe
	s.qrdbStorage.Store(&backend)

	s.closeBackends()
	require.True(t, probe.closed)
	assert.True(t, probe.attachedAtClose, "the nonce store must stay attached while storage drains")
	assert.False(t, s.aeadNonceStoreAttached)
}
