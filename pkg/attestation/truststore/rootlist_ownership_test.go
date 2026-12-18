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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Quarantining a root by its fingerprint while a held list of another
// purpose carries the same certificate would leave the list's grant in
// place: the root would keep anchoring chains after a reported success, so
// the quarantine is refused and nothing changes.
func TestSetPurpose_QuarantineOfAListCarriedRootIsRefused(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Root")
	require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeImageSigner)))
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, root))
	require.NoError(t, err)

	_, err = store.SetPurpose(ctx, Fingerprint(root), PurposeSynced)
	require.ErrorIs(t, err, ErrRootListManaged)

	anchors, err := store.Anchors(ctx, PurposeImageSigner)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(root)}, fingerprints(anchors), "a refused quarantine changed the record")
}

// A config root a held list already carries is held: startup seeding
// leaves it to the list and never adds a record that grants the same
// certificate a second purpose.
func TestSeedConfig_ListCarriedRootIsNotSeeded(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Root")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, root))
	require.NoError(t, err)

	require.NoError(t, store.SeedConfig(ctx, []ConfigRoot{{Cert: root, Purpose: PurposeImageSigner}}))

	anchors, err := store.Anchors(ctx, PurposeImageSigner)
	require.NoError(t, err)
	assert.Empty(t, anchors, "the seed gave a list-held root a second purpose")
	_, metas, err := store.List(ctx)
	require.NoError(t, err)
	require.Len(t, metas, 1)
	assert.Equal(t, string(PurposeTPMManufacturer), string(metas[0].Purpose))
}

// The snapshot an attestation-key appraisal judges by names only the lists
// it judged by: the quarantine list and the attestation-key root list. A
// list of another purpose binds nothing in it and is not reported.
func TestPlatformRootSnapshot_PositionsNameOnlyTheListsJudgedBy(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	tpm, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, generateTestCert(t, "TPM")))
	require.NoError(t, err)
	_, err = store.ApplyRootList(ctx, auth.authority(PurposeImageSigner), auth.signedList(t, PurposeImageSigner, 1, generateTestCert(t, "Image")))
	require.NoError(t, err)

	snap, err := store.PlatformRootSnapshot(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []RootListPosition{tpm}, snap.Positions)
}

// List reads the held lists and the records as of one state of the lists:
// a list applied, and a root imported on the strength of it, between the
// two reads never yields a root listed both by the replaced list and by the
// new record.
func TestList_ReadsListsAndRecordsTogether(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	a := auth.authority(PurposeTPMManufacturer)
	root := generateTestCert(t, "Root")
	kept := generateTestCert(t, "Kept")
	_, err := store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 1, root, kept))
	require.NoError(t, err)

	store.snapshotRead = func() {
		store.snapshotRead = nil
		_, err := other.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 2, kept))
		require.NoError(t, err)
		require.NoError(t, other.Add(ctx, root, purposeOpts(PurposeImageSigner)))
	}
	_, metas, err := store.List(ctx)
	require.NoError(t, err)
	purposes := map[string]string{}
	for _, meta := range metas {
		_, dup := purposes[meta.Fingerprint]
		require.False(t, dup, "%s listed twice", meta.Fingerprint)
		purposes[meta.Fingerprint] = string(meta.Purpose)
	}
	assert.Equal(t, map[string]string{
		Fingerprint(root): string(PurposeImageSigner),
		Fingerprint(kept): string(PurposeTPMManufacturer),
	}, purposes)
}

// A guard holder stops writing a margin before its lease ends: another
// writer takes the guard over only once the lease has passed, so a write
// the holder starts in time commits before the takeover.
func TestLockWrites_HolderStopsBeforeTheLeaseEnds(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	guarded, unlock, err := store.lockWrites(ctx)
	require.NoError(t, err)
	defer unlock()

	held, err := store.guard.Get(ctx, store.guardIDGen.NextID(&writeGuardEntity{Name: writeGuardName}))
	require.NoError(t, err)
	deadline, ok := guarded.Deadline()
	require.True(t, ok, "the guarded writes have no deadline")
	assert.False(t, deadline.After(held.Expires.Add(-writeGuardMargin)), "the holder may write until %s, the guard passes at %s", deadline, held.Expires)
	assert.Greater(t, writeGuardMargin, time.Duration(0))
}
