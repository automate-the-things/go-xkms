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

// Tests for slice 2 of row kms-rotation-scheduler (#2417): the scheduler
// rotates the keys whose policy asks for it once they are due, one failure
// does not stop the others, and on two nodes a due key is rotated once.

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// failGenerateBackend fails the generation of every new version of the key
// named failing.
type failGenerateBackend struct {
	Backend
	failing string
}

func (b *failGenerateBackend) GenerateEd25519(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if strings.HasPrefix(attrs.CN, keyversion.Name(b.failing, 2)) {
		return nil, errors.New("injected generate failure")
	}
	return b.Backend.GenerateEd25519(ctx, attrs)
}

// schedulerService returns a service over backend with a key-version store
// and a key-policy store of its own.
func schedulerService(t *testing.T, backend Backend) *XKMSService {
	t.Helper()
	svc, err := NewService(&ServiceConfig{Backends: map[string]Backend{"software": backend}, DefaultBackend: "software"})
	require.NoError(t, err)
	versions, err := keyversion.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	svc.SetKeyVersionStore(versions)
	policies, err := keypolicy.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	svc.SetKeyPolicyStore(policies)
	return svc
}

// versionsOf returns the version numbers the store records for keyID.
func versionsOf(t *testing.T, svc *XKMSService, keyID string) []uint32 {
	t.Helper()
	store, err := svc.requireVersionStore()
	require.NoError(t, err)
	rec, found, err := store.Load(context.Background(), "", "software", keyID)
	require.NoError(t, err)
	if !found {
		return []uint32{1}
	}
	var out []uint32
	for _, v := range rec.Versions {
		out = append(out, v.Number)
	}
	return out
}

// rotationOf returns keyID's stored rotation policy.
func rotationOf(t *testing.T, svc *XKMSService, keyID string) *keypolicy.Rotation {
	t.Helper()
	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	rec, found, err := store.Load(context.Background(), "", "software", keyID)
	require.NoError(t, err)
	require.True(t, found)
	require.NotNil(t, rec.Rotation)
	return rec.Rotation
}

// setClock sets the process clock the scheduler of svc reads to now.
func setClock(svc *XKMSService, now time.Time) {
	svc.processClock = func() time.Time { return now }
}

// scheduleTenantKey generates keyID in tenant with an automatic rotation
// policy whose next rotation is at next.
func scheduleTenantKey(t *testing.T, svc *XKMSService, tenant, keyID string, next time.Time) {
	t.Helper()
	genKey(t, svc, tenant, keyID, "ed25519", 0)
	k, err := svc.resolveKeyIn(ctxFor(tenant), "software", keyID)
	require.NoError(t, err)
	_, err = svc.updatePolicyRecord(ctxFor(tenant), k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Rotation = &keypolicy.Rotation{Enabled: true, AutoRotate: true, IntervalSeconds: 3600, NextRotation: next.Unix()}
		return nil
	})
	require.NoError(t, err)
}

// A due key is rotated, its schedule moves on by an interval, its earlier
// version is kept, and the next tick finds nothing due.
func TestRotateDueKeys_DueKeyRotatesAndMovesOn(t *testing.T) {
	svc, _ := policyKVService(t)
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(-time.Minute))
	now := time.Now()

	rotated, err := svc.RotateDueKeys(context.Background(), "", now)
	require.NoError(t, err)
	assert.Equal(t, []string{"aead"}, rotated)
	assert.Equal(t, []uint32{1, 2}, versionsOf(t, svc, "aead"), "the earlier version is kept")
	assert.Greater(t, rotationOf(t, svc, "aead").NextRotation, now.Unix(), "the schedule moved on")

	rotated, err = svc.RotateDueKeys(context.Background(), "", now)
	require.NoError(t, err)
	assert.Empty(t, rotated, "nothing is due on the next tick")
	assert.Equal(t, uint32(2), currentVersion(t, svc, "aead"))
}

// A host tick ahead of the process clock by more than an interval, repeated:
// the second call finds nothing due, as the decision and the next deadline
// share the tick's time basis (#3266).
func TestRotateDueKeys_SameAdvancedTickRotatesOnce(t *testing.T) {
	svc, _ := policyKVService(t)
	now := time.Now()
	setClock(svc, now)
	k, err := svc.resolveKeyIn(context.Background(), "software", "aead")
	require.NoError(t, err)
	_, err = svc.updatePolicyRecord(context.Background(), k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Rotation = &keypolicy.Rotation{Enabled: true, AutoRotate: true, IntervalSeconds: 10, NextRotation: now.Add(-time.Minute).Unix()}
		return nil
	})
	require.NoError(t, err)
	tick := now.Add(50 * time.Second) // inside the limit, past the interval

	for i, want := range [][]string{{"aead"}, nil} {
		rotated, err := svc.RotateDueKeys(context.Background(), "", tick)
		require.NoError(t, err)
		assert.Equal(t, want, rotated, "call %d", i)
	}
	assert.Equal(t, []uint32{1, 2}, versionsOf(t, svc, "aead"))
	assert.Greater(t, rotationOf(t, svc, "aead").NextRotation, tick.Unix())
}

// A tick years ahead of the process clock is refused with both times and
// changes nothing. The next tick at the real time rotates the due key, and
// its next rotation is one interval after the real time, not after the
// refused tick (#3266).
func TestRotateDueKeys_TickAheadOfTheClockRefused(t *testing.T) {
	svc, _ := policyKVService(t)
	now := time.Now()
	setClock(svc, now)
	due := now.Add(-time.Minute)
	setScheduledRotation(t, svc, "aead", true, due)
	tick := now.AddDate(5, 0, 0)

	rotated, err := svc.RotateDueKeys(context.Background(), "", tick)
	var ahead *RotationTickAheadError
	require.ErrorAs(t, err, &ahead)
	assert.True(t, ahead.Tick.Equal(tick), "the error names the tick")
	assert.True(t, ahead.Clock.Equal(now), "the error names the clock")
	assert.Empty(t, rotated)
	assert.Equal(t, uint32(1), currentVersion(t, svc, "aead"))
	assert.Equal(t, due.Unix(), rotationOf(t, svc, "aead").NextRotation, "the schedule is untouched")

	rotated, err = svc.RotateDueKeys(context.Background(), "", now)
	require.NoError(t, err)
	assert.Equal(t, []string{"aead"}, rotated)
	assert.Equal(t, now.Add(time.Hour).Unix(), rotationOf(t, svc, "aead").NextRotation, "one interval after the real time")
}

// A tick exactly one minute ahead of the process clock rotates; one second
// more is refused (#3266).
func TestRotateDueKeys_TickAtTheLeadLimit(t *testing.T) {
	svc, _ := policyKVService(t)
	now := time.Now()
	setClock(svc, now)
	setScheduledRotation(t, svc, "aead", true, now.Add(-time.Minute))

	rotated, err := svc.RotateDueKeys(context.Background(), "", now.Add(time.Minute+time.Second))
	var ahead *RotationTickAheadError
	require.ErrorAs(t, err, &ahead)
	assert.Empty(t, rotated)
	assert.Equal(t, uint32(1), currentVersion(t, svc, "aead"))

	rotated, err = svc.RotateDueKeys(context.Background(), "", now.Add(time.Minute))
	require.NoError(t, err)
	assert.Equal(t, []string{"aead"}, rotated)
	assert.Equal(t, uint32(2), currentVersion(t, svc, "aead"))
}

// One tenant's key fails: the due key of another tenant is still rotated,
// and the error names the tenant and the key that failed. Each tenant fails
// in turn, so the order the tenants are listed in does not matter.
func TestRotateAllDueKeys_OneTenantsFailureDoesNotStopAnother(t *testing.T) {
	for failing, other := range map[string]string{"acme": "globex", "globex": "acme"} {
		t.Run(failing+" fails", func(t *testing.T) {
			shared := setupDeriveService(t).backends["software"]
			svc := schedulerService(t, &failGenerateBackend{Backend: shared, failing: "key-" + failing})
			for _, tenant := range []string{failing, other} {
				scheduleTenantKey(t, svc, tenant, "key-"+tenant, time.Now().Add(-time.Minute))
			}

			rotated, err := svc.RotateAllDueKeys(context.Background(), time.Now())
			require.ErrorContains(t, err, "injected generate failure")
			require.ErrorContains(t, err, fmt.Sprintf("software/key-%s of tenant %q", failing, failing))
			assert.NotContains(t, err.Error(), other)
			assert.Equal(t, 1, rotated)
			for tenant, want := range map[string]uint64{failing: 1, other: 2} {
				resp, err := svc.GetKeyMetadata(ctxFor(tenant), keyRequest("key-"+tenant))
				require.NoError(t, err)
				assert.Equal(t, want, resp.Metadata.Version, "the key of %s", tenant)
			}
		})
	}
}

// A key not yet due, and an overdue key whose policy does not set
// auto_rotate -- as every policy stored before the scheduler -- are left
// alone.
func TestRotateDueKeys_NotYetDueIsUntouched(t *testing.T) {
	svc, _ := policyKVService(t)
	genKey(t, svc, "", "manual", "ed25519", 0)
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(time.Hour))
	setScheduledRotation(t, svc, "manual", false, time.Now().Add(-time.Hour))
	before := rotationOf(t, svc, "manual").NextRotation

	rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	require.NoError(t, err)
	assert.Empty(t, rotated)
	assert.Equal(t, uint32(1), currentVersion(t, svc, "aead"))
	assert.Equal(t, uint32(1), currentVersion(t, svc, "manual"))
	assert.Equal(t, before, rotationOf(t, svc, "manual").NextRotation, "a policy without auto_rotate is not touched")
}

// More due keys than one tick rotates, each due again by the next tick: the
// tick takes the oldest due dates first, so the key the first tick left is
// rotated by the second rather than starved by the keys listed before it
// (#3266).
func TestRotateDueKeys_LimitedTickDoesNotStarveOverdueKeys(t *testing.T) {
	svc, _ := policyKVService(t)
	start := time.Now()
	var keyIDs []string
	for i := range maxRotationsPerTick + 1 {
		keyID := fmt.Sprintf("k%03d", i)
		keyIDs = append(keyIDs, keyID)
		genKey(t, svc, "", keyID, "aes-256-gcm", 0)
		setScheduledRotation(t, svc, keyID, true, start.Add(-time.Minute))
	}
	last := keyIDs[maxRotationsPerTick]

	// Each tick is two hours on: more than the one-hour interval, so every
	// key rotated on one tick is due again on the next.
	rotated, err := svc.RotateDueKeys(context.Background(), "", start)
	require.NoError(t, err)
	require.Len(t, rotated, maxRotationsPerTick)
	require.NotContains(t, rotated, last, "the first tick leaves one key")

	setClock(svc, start.Add(2*time.Hour))
	rotated, err = svc.RotateDueKeys(context.Background(), "", start.Add(2*time.Hour))
	require.NoError(t, err)
	require.Len(t, rotated, maxRotationsPerTick)
	assert.Equal(t, last, rotated[0], "the oldest due date goes first")
	assert.Equal(t, uint32(2), currentVersion(t, svc, last))
}

// A key rotated by hand with no policy has no bookkeeping, so its counters
// stay at version 0. A policy installed afterwards, already due, keeps its
// own first due date: the tick does not take version 2 for an unfinished
// rotation and move the schedule an interval past that version's creation
// (#3266).
func TestRotateDueKeys_ReconciliationKeepsAnInstalledSchedule(t *testing.T) {
	svc, _ := policyKVService(t)
	_, err := svc.RotateKey(ctxFor(""), &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)
	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	rec, _, err := store.Load(context.Background(), "", "software", "aead")
	require.NoError(t, err)
	require.Zero(t, rec.Usage.Version, "the manual rotation had nothing to reconcile")

	due := time.Now().Add(-time.Minute)
	_, err = svc.SetKeyRotationPolicy(ctxFor(""), &transport.SetKeyRotationPolicyRequest{Backend: "software", KeyID: "aead",
		Policy: &transport.RotationPolicy{Enabled: true, IntervalSeconds: 30 * 24 * 3600, NextRotation: due.Unix(), AutoRotate: true}})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), rotationOf(t, svc, "aead").ScheduledVersion)

	rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	require.NoError(t, err)
	assert.Equal(t, []string{"aead"}, rotated, "the requested due date holds")
	assert.Equal(t, []uint32{1, 2, 3}, versionsOf(t, svc, "aead"))
	r := rotationOf(t, svc, "aead")
	assert.Equal(t, uint32(3), r.ScheduledVersion)
	assert.Greater(t, r.NextRotation, time.Now().Add(29*24*time.Hour).Unix(), "the rotation moved the schedule on")
}

// Two nodes over one store both find a key due. The rotation of one holds
// the key's claim while the other tries: the other's attempt is refused,
// which is not an error, and the key gains one version. A tick of either
// node afterwards finds nothing due.
func TestRotateDueKeys_TwoNodesMakeOneVersion(t *testing.T) {
	shared := setupDeriveService(t).backends["software"]
	hooked := &generateHookBackend{Backend: shared}
	here := schedulerService(t, hooked)
	elsewhere := schedulerService(t, shared)
	versionsKV, policiesKV := qrdbsdk.NewMemoryKVStore(), qrdbsdk.NewMemoryKVStore()
	for _, svc := range []*XKMSService{here, elsewhere} {
		versions, err := keyversion.NewStore(dao.NewStoreFactory(versionsKV))
		require.NoError(t, err)
		svc.SetKeyVersionStore(versions)
		policies, err := keypolicy.NewStore(dao.NewStoreFactory(policiesKV))
		require.NoError(t, err)
		svc.SetKeyPolicyStore(policies)
	}
	genKey(t, here, "", "k", "ed25519", 0)
	setScheduledRotation(t, here, "k", true, time.Now().Add(-time.Minute))
	now := time.Now()

	var other []string
	var otherErr error
	hooked.afterGenerate = func(ctx context.Context) {
		other, otherErr = elsewhere.RotateDueKeys(ctx, "", now)
	}
	mine, err := here.RotateDueKeys(context.Background(), "", now)
	hooked.afterGenerate = nil
	require.NoError(t, err)
	require.NoError(t, otherErr, "losing the race is not an error")
	assert.Equal(t, []string{"k"}, mine)
	assert.Empty(t, other, "the other node did not rotate the key")
	assert.Equal(t, []uint32{1, 2}, versionsOf(t, here, "k"), "one new version")

	for _, svc := range []*XKMSService{here, elsewhere} {
		rotated, err := svc.RotateDueKeys(context.Background(), "", now)
		require.NoError(t, err)
		assert.Empty(t, rotated)
	}
	assert.Equal(t, []uint32{1, 2}, versionsOf(t, here, "k"), "still one new version")
}

// Two nodes over one store. One judges the key due and pauses before it
// takes the key's claim; the other rotates the key, moves its schedule on
// and releases the claim; then the first resumes. The claim is free, so
// only the due check under the claim stops a second version (#3266).
func TestRotateDueKeys_DueCheckUnderTheClaimStopsAPausedNode(t *testing.T) {
	shared := setupDeriveService(t).backends["software"]
	here := schedulerService(t, shared)
	elsewhere := schedulerService(t, shared)
	versionsKV, policiesKV := qrdbsdk.NewMemoryKVStore(), qrdbsdk.NewMemoryKVStore()
	for _, svc := range []*XKMSService{here, elsewhere} {
		versions, err := keyversion.NewStore(dao.NewStoreFactory(versionsKV))
		require.NoError(t, err)
		svc.SetKeyVersionStore(versions)
		policies, err := keypolicy.NewStore(dao.NewStoreFactory(policiesKV))
		require.NoError(t, err)
		svc.SetKeyPolicyStore(policies)
	}
	genKey(t, here, "", "k", "ed25519", 0)
	setScheduledRotation(t, here, "k", true, time.Now().Add(-time.Minute))
	now := time.Now()

	var other []string
	var otherErr error
	paused := false
	here.rotationJudged = func(string) {
		paused = true
		other, otherErr = elsewhere.RotateDueKeys(context.Background(), "", now)
	}
	mine, err := here.RotateDueKeys(context.Background(), "", now)
	require.True(t, paused, "the node judged the key due before the other rotated it")
	require.NoError(t, otherErr)
	require.NoError(t, err, "finding the key rotated under the claim is not an error")
	assert.Equal(t, []string{"k"}, other)
	assert.Empty(t, mine, "the paused node did not rotate the key again")
	assert.Equal(t, []uint32{1, 2}, versionsOf(t, here, "k"), "one new version")
}

// One key whose rotation fails does not stop the others: they rotate, and
// the failure is returned naming the key.
func TestRotateDueKeys_OneFailureDoesNotStopTheRest(t *testing.T) {
	shared := setupDeriveService(t).backends["software"]
	svc := schedulerService(t, &failGenerateBackend{Backend: shared, failing: "bad"})
	for _, keyID := range []string{"a", "bad", "z"} {
		genKey(t, svc, "", keyID, "ed25519", 0)
		setScheduledRotation(t, svc, keyID, true, time.Now().Add(-time.Minute))
	}

	rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bad")
	assert.ElementsMatch(t, []string{"a", "z"}, rotated)
	assert.Equal(t, uint32(2), currentVersion(t, svc, "a"))
	assert.Equal(t, uint32(2), currentVersion(t, svc, "z"))
	assert.Equal(t, []uint32{1}, versionsOf(t, svc, "bad"), "the failed key keeps the version it had")
}

// A disabled, revoked or pending-deletion key keeps its versions however
// overdue its schedule, and the scheduler reports no error for it.
func TestRotateDueKeys_DisabledRevokedAndPendingDeletionAreSkipped(t *testing.T) {
	svc, _ := policyKVService(t)
	ctx := ctxFor("")
	for _, keyID := range []string{"disabled", "revoked", "deleting"} {
		genKey(t, svc, "", keyID, "ed25519", 0)
		setScheduledRotation(t, svc, keyID, true, time.Now().Add(-time.Minute))
	}
	_, err := svc.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{Backend: "software", KeyID: "disabled", Status: transport.KeyStatusDisabled})
	require.NoError(t, err)
	_, err = svc.RevokeKey(ctx, &transport.RevokeKeyRequest{Backend: "software", KeyID: "revoked", Reason: "compromised"})
	require.NoError(t, err)
	_, err = svc.ScheduleKeyDeletionFor(ctx, "software", "deleting", keypolicy.MinDeletionWindow)
	require.NoError(t, err)

	rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	require.NoError(t, err)
	assert.Empty(t, rotated)
	for _, keyID := range []string{"disabled", "revoked", "deleting"} {
		assert.Equal(t, []uint32{1}, versionsOf(t, svc, keyID), keyID)
	}
}

// A key left by an interrupted whole-key deletion -- its deletion claim
// expired, the key still enabled -- is neither rotated nor reconciled: the
// reconciliation's write would clear the claim and bring the key back into
// use without operator recovery (#3266).
func TestRotateDueKeys_UnresolvedDeletionIsSkipped(t *testing.T) {
	svc, kv := policyKVService(t)
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(-time.Minute))
	// A first rotation whose bookkeeping fails leaves the reconciliation
	// open, which the next tick would otherwise finish first.
	kv.conflict.Store(true)
	_, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	kv.conflict.Store(false)
	require.NoError(t, err)
	k, err := svc.resolveKeyIn(context.Background(), "software", "aead")
	require.NoError(t, err)
	_, err = svc.updatePolicyRecord(context.Background(), k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Deleting, rec.DeletingOwner, rec.DeletingSince = true, "dead-deletion", 1
		return nil
	})
	require.NoError(t, err)

	later := time.Now().Add(time.Hour)
	setClock(svc, later)
	rotated, err := svc.RotateDueKeys(context.Background(), "", later)
	require.NoError(t, err)
	assert.Empty(t, rotated)
	assert.Equal(t, []uint32{1, 2}, versionsOf(t, svc, "aead"))
	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	rec, _, err := store.Load(context.Background(), "", "software", "aead")
	require.NoError(t, err)
	assert.True(t, rec.Deleting, "the deletion claim is kept")
	assert.Equal(t, "dead-deletion", rec.DeletingOwner)
	assert.Zero(t, rec.Usage.Version, "the record was not written")

	// Judged again under the claim: a marker written after the listing
	// still stops the rotation.
	_, due, err := svc.settleRotation(context.Background(), k, time.Now().Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, due)
}

// A rotation whose bookkeeping fails leaves the key overdue; the next tick
// finishes the bookkeeping and does not rotate the key again.
func TestRotateDueKeys_BookkeepingFailureDoesNotRotateAgain(t *testing.T) {
	svc, kv := policyKVService(t)
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(-time.Minute))
	now := time.Now()

	kv.conflict.Store(true)
	rotated, err := svc.RotateDueKeys(context.Background(), "", now)
	kv.conflict.Store(false)
	require.NoError(t, err, "the version is committed though its bookkeeping fails")
	assert.Equal(t, []string{"aead"}, rotated)
	require.LessOrEqual(t, rotationOf(t, svc, "aead").NextRotation, now.Unix(), "the key is left overdue")

	for _, tick := range []time.Time{now, now.Add(time.Minute)} {
		setClock(svc, tick)
		rotated, err = svc.RotateDueKeys(context.Background(), "", tick)
		require.NoError(t, err)
		assert.Empty(t, rotated, "no second rotation for one due date")
	}
	assert.Equal(t, []uint32{1, 2}, versionsOf(t, svc, "aead"))
	assert.Greater(t, rotationOf(t, svc, "aead").NextRotation, now.Unix(), "the schedule moved on")
}

// A skip alone is no failure, but a skip rotateKeyAt joins with a failure to
// release the claim, or a version conflict joined with a failure to remove
// the unrecorded key, keeps the failure: only the benign member is dropped
// (#3266).
func TestWithoutRotationSkips_KeepsOperationalFailures(t *testing.T) {
	conflict := &keyversion.VersionConflictError{KeyID: "k", Backend: "software"}
	unavailable := &keypolicy.KeyUnavailableError{KeyID: "k", Status: keypolicy.StatusDisabled}
	release := errors.New("release claim: store offline")
	removal := &ErrKeyOperation{Operation: "remove unrecorded rotation", KeyID: "k--v2", Err: errors.New("backend offline")}

	for _, skip := range []error{
		errRotationNotDue, conflict, unavailable, fmt.Errorf("claim: %w", conflict),
		ErrKeyDeletionInProgress, errKeyGoneBeforeRotation,
	} {
		assert.NoError(t, withoutRotationSkips(skip), "%v", skip)
		assert.NoError(t, withoutRotationSkips(errors.Join(skip, nil)), "%v", skip)
	}
	assert.NoError(t, withoutRotationSkips(nil))

	err := withoutRotationSkips(errors.Join(errRotationNotDue, release))
	require.ErrorIs(t, err, release, "a claim left held is reported")
	assert.NotErrorIs(t, err, errRotationNotDue)

	err = withoutRotationSkips(errors.Join(errors.Join(conflict, removal), release))
	var op *ErrKeyOperation
	require.ErrorAs(t, err, &op, "a failed removal is reported")
	require.ErrorIs(t, err, release)
	assert.NotErrorIs(t, err, keyversion.ErrVersionConflict)

	missing := &KeyVersionMissingError{KeyID: "k", Version: 1}
	assert.Equal(t, missing, withoutRotationSkips(missing), "a version deleted outside xkms is reported")

	other := errors.New("generate failed")
	assert.Equal(t, other, withoutRotationSkips(other))
}

// claimKV is a version store's datastore whose next compare-and-swap, the
// claim of a rotation, runs onClaim once it is written; every later one, as
// the release of that claim, fails.
type claimKV struct {
	*qrdbsdk.MemoryKVStore
	onClaim func()
	claimed bool
}

func (s *claimKV) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	if s.claimed {
		return false, errors.New("injected release failure")
	}
	swapped, err := s.MemoryKVStore.CompareAndSwap(ctx, key, expected, next)
	if s.onClaim != nil {
		s.claimed = true
		s.onClaim()
	}
	return swapped, err
}

// A key found not due under its claim, whose claim then cannot be released,
// is reported: the claim refuses every rotation of the key until it expires.
// The key is not due, so it is not counted overdue (#3266).
func TestRotateDueKeys_FailedClaimReleaseIsReported(t *testing.T) {
	svc, _ := policyKVService(t)
	kv := &claimKV{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	versions, err := keyversion.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	svc.SetKeyVersionStore(versions)
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(-time.Minute))
	_, err = svc.RotateKey(ctxFor(""), &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(-time.Minute))
	kv.onClaim = func() { setScheduledRotation(t, svc, "aead", true, time.Now().Add(time.Hour)) }

	rotated, overdue, err := svc.rotateDueKeys(context.Background(), "", time.Now())
	require.ErrorContains(t, err, "injected release failure")
	assert.NotErrorIs(t, err, errRotationNotDue)
	assert.Empty(t, rotated)
	assert.Zero(t, overdue, "the key is not due")
	assert.Equal(t, []uint32{1, 2}, versionsOf(t, svc, "aead"))
}

// RotateAllDueKeys rotates the due keys of every tenant, and RunKeyRotation
// does so on each tick until its context ends.
func TestRunKeyRotation_RotatesOnEachTickUntilCancelled(t *testing.T) {
	svc, _ := policyKVService(t)
	genKey(t, svc, "tenant-a", "tk", "ed25519", 0)
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(-time.Minute))
	tk, err := svc.resolveKeyIn(ctxFor("tenant-a"), "software", "tk")
	require.NoError(t, err)
	_, err = svc.updatePolicyRecord(ctxFor("tenant-a"), tk, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Rotation = &keypolicy.Rotation{Enabled: true, AutoRotate: true, IntervalSeconds: 3600, NextRotation: time.Now().Add(-time.Minute).Unix()}
		return nil
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.RunKeyRotation(ctx, ticks)
	}()
	ticks <- time.Now()
	ticks <- time.Now() // the second tick is taken only once the first is done
	cancel()
	<-done

	assert.Equal(t, uint32(2), currentVersion(t, svc, "aead"))
	resp, err := svc.GetKeyMetadata(ctxFor("tenant-a"), keyRequest("tk"))
	require.NoError(t, err)
	assert.Equal(t, uint64(2), resp.Metadata.Version, "the tenant's key is rotated too")
}

// RunKeyRotation without a key-policy store does nothing and keeps running.
func TestRunKeyRotation_NoPolicyStoreIsQuiet(t *testing.T) {
	svc := setupDeriveService(t)
	svc.SetKeyPolicyStore(nil)
	ctx, cancel := context.WithCancel(context.Background())
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.RunKeyRotation(ctx, ticks)
	}()
	ticks <- time.Now()
	ticks <- time.Now()
	cancel()
	<-done
	_, err := svc.RotateAllDueKeys(context.Background(), time.Now())
	require.ErrorIs(t, err, ErrKeyPoliciesNotConfigured)
}

// Without a key-policy store a tick too far ahead of the process clock is
// refused as such by both entry points, before the missing store is
// reported; an ordinary tick still reports the missing store (#3266).
func TestRotateDueKeys_TickAheadRefusedWithoutPolicyStore(t *testing.T) {
	svc := setupDeriveService(t)
	svc.SetKeyPolicyStore(nil)
	now := time.Now()
	setClock(svc, now)

	for name, rotate := range map[string]func(time.Time) error{
		"RotateDueKeys": func(tick time.Time) error {
			_, err := svc.RotateDueKeys(context.Background(), "", tick)
			return err
		},
		"RotateAllDueKeys": func(tick time.Time) error {
			_, err := svc.RotateAllDueKeys(context.Background(), tick)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			tick := now.Add(time.Minute + time.Second)
			var ahead *RotationTickAheadError
			require.ErrorAs(t, rotate(tick), &ahead)
			assert.True(t, ahead.Tick.Equal(tick), "the error names the tick")
			assert.True(t, ahead.Clock.Equal(now), "the error names the clock")

			require.ErrorIs(t, rotate(now), ErrKeyPoliciesNotConfigured)
		})
	}
}

// rotationFailures is a log handler that keeps the errors RunKeyRotation
// warns about and drops every other record.
type rotationFailures struct {
	slog.Handler
	errs chan error
}

func (h rotationFailures) Enabled(context.Context, slog.Level) bool { return true }

func (h rotationFailures) Handle(_ context.Context, rec slog.Record) error {
	if rec.Level != slog.LevelWarn || rec.Message != "scheduled key rotation failed" {
		return nil
	}
	rec.Attrs(func(a slog.Attr) bool {
		if err, ok := a.Value.Any().(error); ok {
			h.errs <- err
		}
		return true
	})
	return nil
}

// RunKeyRotation without a key-policy store warns about a tick too far ahead
// of the process clock, once, and stays quiet on the ordinary ticks around
// it (#3266).
func TestRunKeyRotation_TickAheadWithoutPolicyStoreIsReported(t *testing.T) {
	svc := setupDeriveService(t)
	svc.SetKeyPolicyStore(nil)
	now := time.Now()
	setClock(svc, now)

	// Setting a default slog logger redirects package log too: restore both.
	logger, writer, flags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(logger)
		log.SetOutput(writer)
		log.SetFlags(flags)
	})
	warned := rotationFailures{Handler: slog.DiscardHandler, errs: make(chan error, 3)} // one per tick
	slog.SetDefault(slog.New(warned))

	ticks := make(chan time.Time, 3)
	ticks <- now
	ticks <- now.AddDate(5, 0, 0)
	ticks <- now
	close(ticks)
	svc.RunKeyRotation(context.Background(), ticks)

	require.Len(t, warned.errs, 1, "only the refused tick is reported")
	var ahead *RotationTickAheadError
	require.ErrorAs(t, <-warned.errs, &ahead)
	assert.True(t, ahead.Tick.Equal(now.AddDate(5, 0, 0)), "the warning names the tick")
}

// RunKeyRotation returns when the host closes its tick channel, though its
// context is still live, rather than scanning the stores on every zero-time
// receive (#3266).
func TestRunKeyRotation_ClosedTicksReturn(t *testing.T) {
	svc, _ := policyKVService(t)
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.RunKeyRotation(context.Background(), ticks)
	}()
	close(ticks)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunKeyRotation kept running after its tick channel closed")
	}
}

// A scheduled rotation carries no caller identity: the version it records
// names no creator.
func TestRotateDueKeys_NoCallerIdentity(t *testing.T) {
	svc, _ := policyKVService(t)
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(-time.Minute))
	_, err := svc.RotateDueKeys(identityCtx("someone"), "", time.Now())
	require.NoError(t, err)
	store, err := svc.requireVersionStore()
	require.NoError(t, err)
	rec, found, err := store.Load(context.Background(), "", "software", "aead")
	require.NoError(t, err)
	require.True(t, found)
	v, err := rec.Version(2)
	require.NoError(t, err)
	assert.Empty(t, v.CreatedBy, "the scheduler acts for no caller")
}

// auto_rotate is accepted on an enabled policy, stored and reported; it is
// refused on a disabled one, and retain_versions stays refused without it.
func TestKeyRotationPolicy_AutoRotateAccepted(t *testing.T) {
	svc := keyManagementService(t)
	set := func(p *transport.RotationPolicy) (*transport.KeyRotationPolicyResponse, error) {
		return svc.SetKeyRotationPolicy(ctxFor(""), &transport.SetKeyRotationPolicyRequest{Backend: "software", KeyID: "signer", Policy: p})
	}
	resp, err := set(&transport.RotationPolicy{Enabled: true, IntervalSeconds: 3600, AutoRotate: true})
	require.NoError(t, err)
	assert.True(t, resp.Policy.AutoRotate)
	got, err := svc.GetKeyRotationPolicy(ctxFor(""), keyRequest("signer"))
	require.NoError(t, err)
	assert.True(t, got.Policy.AutoRotate)
	assert.True(t, rotationOf(t, svc, "signer").AutoRotate)

	var invalid *InvalidKeyPolicyError
	_, err = set(&transport.RotationPolicy{AutoRotate: true})
	require.ErrorAs(t, err, &invalid, "auto_rotate needs an enabled policy")
	var unenforceable *UnenforceablePolicyError
	_, err = set(&transport.RotationPolicy{Enabled: true, IntervalSeconds: 3600, RetainVersions: 3})
	require.ErrorAs(t, err, &unenforceable)
}

// A service with a key-policy store and no key-version store, as
// NewEmbeddedService allows, refuses auto_rotate rather than storing a
// schedule every tick of which would fail; a policy without it is still
// stored (#3266).
// twoNodes returns two services over one backend and one pair of stores, here
// using the backend as wrap returns it (nil for the shared one itself).
func twoNodes(t *testing.T, wrap func(Backend) Backend) (here, elsewhere *XKMSService) {
	t.Helper()
	shared := setupDeriveService(t).backends["software"]
	mine := shared
	if wrap != nil {
		mine = wrap(shared)
	}
	here, elsewhere = schedulerService(t, mine), schedulerService(t, shared)
	versionsKV, policiesKV := qrdbsdk.NewMemoryKVStore(), qrdbsdk.NewMemoryKVStore()
	for _, svc := range []*XKMSService{here, elsewhere} {
		versions, err := keyversion.NewStore(dao.NewStoreFactory(versionsKV))
		require.NoError(t, err)
		svc.SetKeyVersionStore(versions)
		policies, err := keypolicy.NewStore(dao.NewStoreFactory(policiesKV))
		require.NoError(t, err)
		svc.SetKeyPolicyStore(policies)
	}
	return here, elsewhere
}

// versionRecordStored reports whether the store holds a version record of
// keyID.
func versionRecordStored(t *testing.T, svc *XKMSService, keyID string) bool {
	t.Helper()
	store, err := svc.requireVersionStore()
	require.NoError(t, err)
	_, found, err := store.Load(context.Background(), "", "software", keyID)
	require.NoError(t, err)
	return found
}

// A rotation committed, here or on another node, after SetKeyRotationPolicy
// resolved the key and before it writes the policy: the schedule is set for
// the new version, so the next tick keeps the date asked for (#3266).
func TestKeyRotationPolicy_RotationBeforeTheWriteKeepsTheDate(t *testing.T) {
	for _, onAnotherNode := range []bool{false, true} {
		t.Run(fmt.Sprintf("another node %v", onAnotherNode), func(t *testing.T) {
			here, elsewhere := twoNodes(t, nil)
			genKey(t, here, "", "k", "ed25519", 0)
			rotator := here
			if onAnotherNode {
				rotator = elsewhere
			}
			here.rotationPolicyHook = func(keyID string) {
				_, err := rotator.RotateKey(ctxFor(""), &transport.RotateKeyRequest{Backend: "software", KeyID: keyID})
				require.NoError(t, err)
			}
			want := time.Now().Add(time.Hour).Unix()
			_, err := here.SetKeyRotationPolicy(ctxFor(""), &transport.SetKeyRotationPolicyRequest{
				Backend: "software", KeyID: "k",
				Policy: &transport.RotationPolicy{Enabled: true, AutoRotate: true, IntervalSeconds: 30 * 24 * 3600, NextRotation: want},
			})
			require.NoError(t, err)

			rotated, err := here.RotateDueKeys(context.Background(), "", time.Now())
			require.NoError(t, err)
			assert.Empty(t, rotated)
			got := rotationOf(t, here, "k")
			assert.Equal(t, want, got.NextRotation, "the date asked for holds")
			assert.Equal(t, uint32(2), got.ScheduledVersion)

			setClock(here, time.Unix(want, 0))
			rotated, err = here.RotateDueKeys(context.Background(), "", time.Unix(want, 0))
			require.NoError(t, err)
			assert.Equal(t, []string{"k"}, rotated, "the key rotates on the date asked for")
		})
	}
}

// While the policy is written no other node can commit a rotation, and a key
// that had no version record has none afterwards, so its ID is not refused
// once the key is gone (#3266).
func TestKeyRotationPolicy_NoRotationCommitsDuringTheWrite(t *testing.T) {
	here, elsewhere := twoNodes(t, nil)
	genKey(t, here, "", "k", "ed25519", 0)
	kv := &policyKV{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	policies, err := keypolicy.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	here.SetKeyPolicyStore(policies)
	var during error
	kv.onRead = func() {
		_, during = elsewhere.RotateKey(ctxFor(""), &transport.RotateKeyRequest{Backend: "software", KeyID: "k"})
	}
	kv.armed.Store(true)
	_, err = here.SetKeyRotationPolicy(ctxFor(""), &transport.SetKeyRotationPolicyRequest{
		Backend: "software", KeyID: "k",
		Policy: &transport.RotationPolicy{Enabled: true, AutoRotate: true, IntervalSeconds: 3600},
	})
	require.NoError(t, err)
	require.ErrorIs(t, during, keyversion.ErrVersionConflict)
	assert.Equal(t, uint32(1), rotationOf(t, here, "k").ScheduledVersion)
	assert.False(t, versionRecordStored(t, here, "k"), "no version record is left behind")

	_, err = elsewhere.RotateKey(ctxFor(""), &transport.RotateKeyRequest{Backend: "software", KeyID: "k"})
	require.NoError(t, err, "the claim was released")
}

func TestKeyRotationPolicy_AutoRotateNeedsVersionStore(t *testing.T) {
	svc, _ := policyKVService(t)
	svc.SetKeyVersionStore(nil)
	set := func(auto bool) error {
		_, err := svc.SetKeyRotationPolicy(ctxFor(""), &transport.SetKeyRotationPolicyRequest{Backend: "software", KeyID: "aead",
			Policy: &transport.RotationPolicy{Enabled: true, IntervalSeconds: 3600, AutoRotate: auto}})
		return err
	}
	require.ErrorIs(t, set(true), ErrKeyVersionsNotConfigured)
	got, err := svc.GetKeyRotationPolicy(ctxFor(""), keyRequest("aead"))
	require.NoError(t, err)
	assert.Nil(t, got.Policy, "nothing was stored")
	require.NoError(t, set(false))
}

// A key pinned by exact name, as the barrier's seal wrapping key, is refused
// auto_rotate with the reason RotateScopeKeys gives: a new version would
// leave the material in use unchanged (#3266).
func TestKeyRotationPolicy_AutoRotateRefusesPinnedKeys(t *testing.T) {
	svc, _ := policyKVService(t)
	genKey(t, svc, "", seal.SealKeyCN, "ecdsa", 0)
	_, err := svc.SetKeyRotationPolicy(ctxFor(""), &transport.SetKeyRotationPolicyRequest{Backend: "software", KeyID: seal.SealKeyCN,
		Policy: &transport.RotationPolicy{Enabled: true, IntervalSeconds: 3600, AutoRotate: true}})
	var unsupported *KeyRotationUnsupportedError
	require.ErrorAs(t, err, &unsupported)
	assert.Equal(t, SkipReasonBarrierSealKey, unsupported.Reason)
}

// An interval whose next deadline cannot be represented is refused when the
// policy is installed, and a stored record carrying one -- written before
// the bound -- rotates once and is then never due, rather than wrapping
// into the past and rotating on every tick (#3266).
func TestKeyRotationPolicy_IntervalOverflow(t *testing.T) {
	svc, _ := policyKVService(t)
	var invalid *InvalidKeyPolicyError
	_, err := svc.SetKeyRotationPolicy(ctxFor(""), &transport.SetKeyRotationPolicyRequest{Backend: "software", KeyID: "aead",
		Policy: &transport.RotationPolicy{Enabled: true, IntervalSeconds: math.MaxInt64, AutoRotate: true}})
	require.ErrorAs(t, err, &invalid)
	assert.Equal(t, "interval_seconds", invalid.Field)
	_, err = svc.SetKeyRotationPolicy(ctxFor(""), &transport.SetKeyRotationPolicyRequest{Backend: "software", KeyID: "aead",
		Policy: &transport.RotationPolicy{Enabled: true, IntervalSeconds: maxRotationIntervalSeconds, AutoRotate: true}})
	require.NoError(t, err, "the bound itself is accepted")

	storeUnboundedInterval(t, svc, "aead")
	now := time.Now()
	for i, want := range [][]string{{"aead"}, nil} {
		rotated, err := svc.RotateDueKeys(context.Background(), "", now)
		require.NoError(t, err)
		assert.Equal(t, want, rotated, "tick %d", i)
	}
	assert.Equal(t, int64(math.MaxInt64), rotationOf(t, svc, "aead").NextRotation, "the deadline saturates")
	assert.Equal(t, []uint32{1, 2}, versionsOf(t, svc, "aead"))
}

// The time a skipped key is judged again saturates too: a certified key
// whose stored interval predates the bound is skipped once, not on every
// tick (#3266).
func TestRotateDueKeys_SkipIntervalOverflow(t *testing.T) {
	svc, _ := policyKVService(t)
	genKey(t, svc, "", "tls", "ecdsa", 0)
	saveCert(t, svc, "tls")
	storeUnboundedInterval(t, svc, "tls")

	rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	require.NoError(t, err)
	assert.Empty(t, rotated)
	assert.Equal(t, int64(math.MaxInt64), rotationOf(t, svc, "tls").SkippedUntil, "the retry time saturates")
}

// storeUnboundedInterval stores on keyID an overdue automatic policy with an
// interval no policy can be installed with, as a record written before the
// interval was bounded may hold.
func storeUnboundedInterval(t *testing.T, svc *XKMSService, keyID string) {
	t.Helper()
	k, err := svc.resolveKeyIn(context.Background(), "software", keyID)
	require.NoError(t, err)
	_, err = svc.updatePolicyRecord(context.Background(), k, func(rec *keypolicy.Record, now time.Time) error {
		rec.Rotation = &keypolicy.Rotation{Enabled: true, AutoRotate: true, IntervalSeconds: math.MaxInt64 - 10, NextRotation: now.Add(-time.Minute).Unix()}
		return nil
	})
	require.NoError(t, err)
}

// A key type that cannot be rotated is refused when an automatic rotation
// is asked of it, not at every tick.
func TestCheckRotatable_RefusesWhatCannotBeRotated(t *testing.T) {
	var unsupported *KeyRotationUnsupportedError
	require.ErrorAs(t, checkRotatable(&types.KeyAttributes{CN: "q", QuantumAttributes: &types.QuantumAttributes{}}), &unsupported)
	require.ErrorAs(t, checkRotatable(&types.KeyAttributes{CN: "x", X25519Attributes: &types.X25519Attributes{}}), &unsupported)
	require.NoError(t, checkRotatable(&types.KeyAttributes{CN: "e"}))
}
