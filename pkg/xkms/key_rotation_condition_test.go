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

// Tests for slice 1 of row kms-rotation-scheduler (#2417): rotateKey judges a
// condition while it holds the key's claim, and a scheduled rotation first
// finishes the bookkeeping an earlier rotation left open.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// currentVersion returns the version the store records as keyID's current.
func currentVersion(t *testing.T, svc *XKMSService, keyID string) uint32 {
	t.Helper()
	store, err := svc.requireVersionStore()
	require.NoError(t, err)
	rec, found, err := store.Load(context.Background(), "", "software", keyID)
	require.NoError(t, err)
	if !found {
		return 1
	}
	return rec.Current
}

// setScheduledRotation stores an automatic rotation policy on keyID whose
// next rotation is at next, as a scheduler-enabled policy would.
func setScheduledRotation(t *testing.T, svc *XKMSService, keyID string, autoRotate bool, next time.Time) {
	t.Helper()
	ctx := context.Background()
	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	k, err := svc.resolveKeyIn(ctx, "software", keyID)
	require.NoError(t, err)
	_, err = svc.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Rotation = &keypolicy.Rotation{Enabled: true, AutoRotate: autoRotate, IntervalSeconds: 3600, NextRotation: next.Unix()}
		return nil
	})
	require.NoError(t, err)
	_, found, err := store.Load(ctx, "", "software", keyID)
	require.NoError(t, err)
	require.True(t, found)
}

// The condition runs while the rotation holds the key's claim: a rotation
// elsewhere is refused while it runs. A refused condition creates no
// version and releases the claim; a condition that passes lets the
// rotation go on.
func TestRotateKey_ConditionCheckedUnderTheClaim(t *testing.T) {
	ctx := context.Background()
	here, elsewhere, shared := twoProcesses(t)
	genKey(t, here, "", "k", "ed25519", 0)

	refused := errors.New("not due")
	var during error
	ran := false
	_, err := here.rotateKey(ctx, shared, "software", "k", func(ctx context.Context, k *versionedKey) error {
		ran = true
		assert.Equal(t, uint32(1), k.record.Current, "the condition sees the record read under the lock")
		_, during = elsewhere.rotateKey(ctx, shared, "software", "k", nil)
		return refused
	})
	require.True(t, ran, "the condition is checked")
	require.ErrorIs(t, err, refused, "a refused condition stops the rotation")
	require.ErrorIs(t, during, keyversion.ErrVersionConflict, "the condition runs while the claim is held")
	assert.Equal(t, uint32(1), currentVersion(t, here, "k"), "a refused condition creates no version")

	next, err := here.rotateKey(ctx, shared, "software", "k", func(context.Context, *versionedKey) error { return nil })
	require.NoError(t, err, "a refused condition released the claim; a passing one rotates")
	assert.Equal(t, uint32(2), next.version)
	assert.Equal(t, uint32(2), currentVersion(t, here, "k"))
}

// A rotation whose bookkeeping failed leaves the next rotation time in the
// past. rotateIfDue finishes that bookkeeping first, which moves the
// schedule on from the new version, and then finds nothing due: it does not
// rotate the key again.
func TestRotateIfDue_FinishesOpenBookkeepingFirst(t *testing.T) {
	svc, kv := policyKVService(t)
	ctx := ctxFor("")
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(-time.Minute))

	kv.conflict.Store(true)
	_, err := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err, "the version is committed though its bookkeeping fails")
	kv.conflict.Store(false)
	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	before, _, err := store.Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	require.NotNil(t, before.Rotation)
	now := time.Now()
	require.LessOrEqual(t, before.Rotation.NextRotation, now.Unix(), "the failed bookkeeping left the key overdue")

	rotated, err := svc.rotateIfDue(ctx, "", "software", "aead", now)
	require.NoError(t, err)
	assert.False(t, rotated, "the key was rotated a moment ago")
	assert.Equal(t, uint32(2), currentVersion(t, svc, "aead"), "no second rotation")
	after, _, err := store.Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	assert.EqualValues(t, 2, after.Usage.Version, "the bookkeeping is finished")
	assert.Greater(t, after.Rotation.NextRotation, now.Unix(), "the schedule moved on from the new version")
}

// rotateIfDue rotates an overdue key whose policy asks for automatic
// rotation, and moves its schedule on.
func TestRotateIfDue_OverdueKeyRotates(t *testing.T) {
	svc, _ := policyKVService(t)
	ctx := ctxFor("")
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(-time.Minute))
	now := time.Now()

	rotated, err := svc.rotateIfDue(ctx, "", "software", "aead", now)
	require.NoError(t, err)
	assert.True(t, rotated)
	assert.Equal(t, uint32(2), currentVersion(t, svc, "aead"))
	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	after, _, err := store.Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	assert.Greater(t, after.Rotation.NextRotation, now.Unix(), "the schedule moved on")
}

// A policy without auto_rotate -- every policy stored before the scheduler
// -- is never rotated by it, however overdue; neither is a key not yet due
// or one that is not enabled.
func TestRotateIfDue_RefusesWhatIsNotDue(t *testing.T) {
	cases := map[string]func(t *testing.T, svc *XKMSService){
		"auto_rotate off": func(t *testing.T, svc *XKMSService) {
			setScheduledRotation(t, svc, "aead", false, time.Now().Add(-time.Hour))
		},
		"not yet due": func(t *testing.T, svc *XKMSService) {
			setScheduledRotation(t, svc, "aead", true, time.Now().Add(time.Hour))
		},
		"no policy": func(*testing.T, *XKMSService) {},
		"disabled": func(t *testing.T, svc *XKMSService) {
			setScheduledRotation(t, svc, "aead", true, time.Now().Add(-time.Hour))
			_, err := svc.UpdateKeyStatus(ctxFor(""), &transport.UpdateKeyStatusRequest{Backend: "software", KeyID: "aead", Status: transport.KeyStatusDisabled})
			require.NoError(t, err)
		},
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			svc, _ := policyKVService(t)
			arrange(t, svc)
			rotated, err := svc.rotateIfDue(ctxFor(""), "", "software", "aead", time.Now())
			require.NoError(t, err)
			assert.False(t, rotated)
			assert.Equal(t, uint32(1), currentVersion(t, svc, "aead"))
		})
	}
}
