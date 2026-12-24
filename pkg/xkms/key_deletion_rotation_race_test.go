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

package xkms

// Tests that a key's deletion and its rotation exclude each other (#3266):
// one of the two wins, and a deleted key ID has no version left.

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/claimclock"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// staleListBackend runs afterList after the call number at of ListKeys once
// armed, so the caller acts on a listing that is already stale.
type staleListBackend struct {
	Backend
	armed     bool
	calls, at int
	afterList func()
}

func (b *staleListBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	keys, err := b.Backend.ListKeys(ctx)
	if b.armed {
		if b.calls++; b.calls == b.at {
			b.afterList()
		}
	}
	return keys, err
}

// deleteMaterial deletes the backend key cn the way the package-level
// DeleteKey does, behind svc's deletion guard.
func deleteMaterial(svc *XKMSService, cn string) error {
	ctx := context.Background()
	b, err := svc.lookupBackend("software")
	if err != nil {
		return err
	}
	return svc.guardedDelete(ctx, "software", "", cn, func() error {
		keys, err := b.ListKeys(ctx)
		if err != nil {
			return err
		}
		for _, attrs := range keys {
			if attrs.CN == cn {
				return b.DeleteKey(ctx, attrs)
			}
		}
		return ErrKeyNotFound
	})
}

// materialOf returns the version numbers of keyID the backend holds.
func materialOf(t *testing.T, svc *XKMSService, keyID string) []uint32 {
	t.Helper()
	b, err := svc.lookupBackend("software")
	require.NoError(t, err)
	keys, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	present := versionsIn(keys, keyID, "")
	var out []uint32
	for n := uint32(1); len(out) < len(present); n++ {
		if _, ok := present[n]; ok {
			out = append(out, n)
		}
	}
	return out
}

func manualRotate(svc *XKMSService, keyID string) error {
	_, err := svc.RotateKey(ctxFor(""), &transport.RotateKeyRequest{Backend: "software", KeyID: keyID})
	return err
}

// requireKeyGone checks that no version of keyID is left, in the backend or
// in a record, and that the ID can be used again.
func requireKeyGone(t *testing.T, svc *XKMSService, keyID string) {
	t.Helper()
	require.Empty(t, materialOf(t, svc, keyID), "no version of the deleted key exists")
	require.False(t, versionRecordStored(t, svc, keyID), "no version record is left")
	policies, err := svc.requirePolicyStore()
	require.NoError(t, err)
	_, found, err := policies.Load(context.Background(), "", "software", keyID)
	require.NoError(t, err)
	require.False(t, found, "no policy record is left")
	genKey(t, svc, "", keyID, "ed25519", 0)
	require.NoError(t, manualRotate(svc, keyID))
	assert.Equal(t, []uint32{1, 2}, materialOf(t, svc, keyID))
}

// A deletion on another node runs at each point of a scheduled rotation after
// the scheduler judged the key due. Either the deletion succeeds and no
// version exists, or it is refused and the rotation commits; the tick reports
// no failure.
func TestDeletionDuringScheduledRotation_OneSideWins(t *testing.T) {
	var deletions, rotations int
	for at := 1; ; at++ {
		hooked := &staleListBackend{at: at}
		here, elsewhere := twoNodes(t, func(b Backend) Backend { hooked.Backend = b; return hooked })
		genKey(t, here, "", "k", "ed25519", 0)
		setScheduledRotation(t, here, "k", true, time.Now().Add(-time.Minute))
		var deletion error
		hooked.afterList = func() { deletion = deleteMaterial(elsewhere, "k") }
		here.rotationJudged = func(string) { hooked.armed = true }

		rotated, err := here.RotateDueKeys(context.Background(), "", time.Now())
		hooked.armed = false
		if hooked.calls < at {
			break // every listing of a rotation was tried
		}
		require.NoError(t, err, "listing %d", at)
		if deletion == nil {
			deletions++
			require.Empty(t, rotated, "listing %d", at)
			requireKeyGone(t, elsewhere, "k")
			continue
		}
		rotations++
		require.ErrorIs(t, deletion, keyversion.ErrVersionConflict, "listing %d", at)
		require.Equal(t, []string{"k"}, rotated, "listing %d", at)
		require.Equal(t, []uint32{1, 2}, materialOf(t, here, "k"))
		require.True(t, rotationOf(t, here, "k").AutoRotate, "the policy is kept")
	}
	assert.Positive(t, deletions)
	assert.Positive(t, rotations)
}

// A deletion that has claimed the key when the scheduler goes on to rotate
// it: the rotation is skipped, which is no failure, and the deletion ends
// with no version of the key left.
func TestDeletionUnderWay_ScheduledRotationIsSkipped(t *testing.T) {
	for _, onAnotherNode := range []bool{false, true} {
		t.Run(fmt.Sprintf("another node %v", onAnotherNode), func(t *testing.T) {
			here, elsewhere := twoNodes(t, nil)
			genKey(t, here, "", "k", "ed25519", 0)
			setScheduledRotation(t, here, "k", true, time.Now().Add(-time.Minute))
			deleter := here
			if onAnotherNode {
				deleter = elsewhere
			}
			claimed, resume, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			deleter.deletionClaimedHook = func(string) { close(claimed); <-resume }
			here.rotationJudged = func(string) {
				go func() { done <- deleteMaterial(deleter, "k") }()
				<-claimed
			}
			rotated, err := here.RotateDueKeys(context.Background(), "", time.Now())
			close(resume)
			require.NoError(t, <-done)
			require.NoError(t, err)
			assert.Empty(t, rotated)
			deleter.deletionClaimedHook = nil
			requireKeyGone(t, here, "k")
		})
	}
}

// A manual rotation during a deletion is refused, on the node that deletes
// the key and on another, whether or not the key was ever rotated.
func TestDeletionUnderWay_ManualRotationIsRefused(t *testing.T) {
	here, elsewhere := twoNodes(t, nil)
	genKey(t, here, "", "k", "ed25519", 0)
	var refused []error
	here.deletionClaimedHook = func(string) {
		refused = append(refused, manualRotate(here, "k"), manualRotate(elsewhere, "k"), deleteMaterial(here, "k"))
	}
	require.NoError(t, deleteMaterial(here, "k"))
	here.deletionClaimedHook = nil
	require.Len(t, refused, 3)
	for i, err := range refused {
		assert.ErrorIs(t, err, ErrKeyDeletionInProgress, "attempt %d", i)
	}
	requireKeyGone(t, here, "k")
}

// A deletion interrupted before it settled leaves its mark; a manual rotation
// is refused although the claim has expired.
func TestUnresolvedDeletion_ManualRotationIsRefused(t *testing.T) {
	svc, _ := twoNodes(t, nil)
	genKey(t, svc, "", "k", "ed25519", 0)
	k, err := svc.resolveKeyIn(context.Background(), "software", "k")
	require.NoError(t, err)
	_, err = svc.updatePolicyRecord(context.Background(), k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Deleting, rec.DeletingOwner, rec.DeletingSince = true, "dead-deletion", 1
		return nil
	})
	require.NoError(t, err)

	require.ErrorIs(t, manualRotate(svc, "k"), ErrKeyDeletionInProgress)
	assert.Equal(t, []uint32{1}, materialOf(t, svc, "k"))
	require.NoError(t, deleteMaterial(svc, "k"), "the deletion can be tried again")
	requireKeyGone(t, svc, "k")
}

// A rotation of this process that commits while the deletion waits for the
// version lock has won: the deletion is refused, not run on a rotated key.
func TestDeletionWaitingForARotation_IsRefused(t *testing.T) {
	hooked := &generateHookBackend{}
	svc, _ := twoNodes(t, func(b Backend) Backend { hooked.Backend = b; return hooked })
	genKey(t, svc, "", "k", "ed25519", 0)
	asked, done := make(chan struct{}), make(chan error, 1)
	svc.deletionAskedHook = func(string) { close(asked) }
	hooked.afterGenerate = func(context.Context) {
		hooked.afterGenerate = nil
		go func() { done <- deleteMaterial(svc, "k") }()
		// The rotation holds the version lock, so the deletion can go no
		// further than reading the version it was asked for.
		<-asked
	}
	require.NoError(t, manualRotate(svc, "k"))
	require.ErrorIs(t, <-done, keyversion.ErrVersionConflict)
	assert.Equal(t, []uint32{1, 2}, materialOf(t, svc, "k"))
}

// expireVersionClaims moves the version store's clock past the lifetime of the
// claims held now, until the test ends.
func expireVersionClaims(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { claimclock.Now = time.Now })
	claimclock.Now = func() time.Time { return time.Now().Add(keyversion.ClaimTTL + time.Minute) }
}

// A deletion of a key that outlives its version claim still keeps a rotation
// on another node out: the mark on the policy record does not expire.
func TestDeletionOutlivesItsVersionClaim_RotationIsRefused(t *testing.T) {
	here, elsewhere := twoNodes(t, nil)
	genKey(t, here, "", "k", "ed25519", 0)
	var rotation error
	here.deletionClaimedHook = func(string) {
		expireVersionClaims(t)
		rotation = manualRotate(elsewhere, "k")
	}
	require.NoError(t, deleteMaterial(here, "k"))
	here.deletionClaimedHook = nil
	require.ErrorIs(t, rotation, ErrKeyDeletionInProgress)
	requireKeyGone(t, here, "k")
}

// A rotation that took an expired version claim over and committed keeps its
// record when the first holder releases the claim.
func TestVersionClaimRelease_KeepsTheRecordOfALaterRotation(t *testing.T) {
	for _, gone := range []bool{false, true} {
		t.Run(fmt.Sprintf("gone %v", gone), func(t *testing.T) {
			here, elsewhere := twoNodes(t, nil)
			genKey(t, here, "", "k", "ed25519", 0)
			claim, err := here.claimVersions(context.Background(), "", "software", "k")
			require.NoError(t, err)
			expireVersionClaims(t)
			require.NoError(t, manualRotate(elsewhere, "k"))
			require.NoError(t, claim.Release(context.Background(), gone))
			require.True(t, versionRecordStored(t, here, "k"))
			assert.Greater(t, currentVersion(t, here, "k"), uint32(1))
		})
	}
}

// Deleting one version of a rotated key removes that version only: the record
// is kept, its claim is released and the key rotates again. A later deletion
// of the last material takes the record with it.
func TestDeleteOneVersionOfARotatedKey(t *testing.T) {
	svc, _ := twoNodes(t, nil)
	genKey(t, svc, "", "k", "ed25519", 0)
	require.NoError(t, manualRotate(svc, "k"))
	require.NoError(t, manualRotate(svc, "k"))

	require.NoError(t, deleteMaterial(svc, "k--v2"))
	assert.Equal(t, []uint32{1, 3}, materialOf(t, svc, "k"))
	assert.Equal(t, uint32(3), currentVersion(t, svc, "k"))
	require.NoError(t, manualRotate(svc, "k"), "the claim was released")

	require.NoError(t, deleteMaterial(svc, "k"))
	assert.Equal(t, []uint32{3, 4}, materialOf(t, svc, "k"))
	assert.True(t, versionRecordStored(t, svc, "k"))
	require.NoError(t, deleteMaterial(svc, "k--v3"))
	require.NoError(t, deleteMaterial(svc, "k--v4"))
	requireKeyGone(t, svc, "k")
}

// A deletion that fails keeps the key as it was: no version record appears
// for a key that had none, and the key rotates. One of a key that never
// existed leaves nothing that refuses its ID.
func TestFailedDeletion_LeavesNoVersionRecord(t *testing.T) {
	svc, _ := twoNodes(t, nil)
	genKey(t, svc, "", "k", "ed25519", 0)
	offline := errors.New("backend offline")
	require.ErrorIs(t, svc.guardedDelete(context.Background(), "software", "", "k", func() error { return offline }), offline)
	assert.False(t, versionRecordStored(t, svc, "k"))
	require.NoError(t, manualRotate(svc, "k"))

	require.ErrorIs(t, deleteMaterial(svc, "absent"), ErrKeyNotFound)
	assert.False(t, versionRecordStored(t, svc, "absent"))
	genKey(t, svc, "", "absent", "ed25519", 0)
}
