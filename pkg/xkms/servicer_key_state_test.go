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

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScheduleKeyDeletionKeepsTheKey(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()

	rec, err := svc.ScheduleKeyDeletionFor(ctx, "software", "signer", 0)
	require.NoError(t, err)
	assert.Equal(t, keypolicy.StatusPendingDeletion, rec.Status)
	assert.InDelta(t, time.Now().Add(keypolicy.DefaultDeletionWindow).Unix(), rec.DeletionDate, 5)

	_, err = svc.GetKey(ctx, "software", "signer")
	require.NoError(t, err, "a key pending deletion stays until purged")

	_, err = svc.ScheduleKeyDeletionFor(ctx, "software", "aead", time.Hour)
	assert.ErrorIs(t, err, keypolicy.ErrDeletionWindowTooShort)
}

func TestCancelKeyDeletion(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()

	_, err := svc.CancelKeyDeletionFor(ctx, "software", "signer")
	assert.ErrorIs(t, err, keypolicy.ErrNotPendingDeletion)

	_, err = svc.ScheduleKeyDeletionFor(ctx, "software", "signer", 0)
	require.NoError(t, err)
	rec, err := svc.CancelKeyDeletionFor(ctx, "software", "signer")
	require.NoError(t, err)
	assert.Equal(t, keypolicy.StatusEnabled, rec.EffectiveStatus())
	assert.Zero(t, rec.DeletionDate)
}

func TestUpdateKeyStatusRefusesPendingDeletion(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()

	_, err := svc.ScheduleKeyDeletionFor(ctx, "software", "signer", 0)
	require.NoError(t, err)
	_, err = svc.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{Backend: "software", KeyID: "signer", Status: transport.KeyStatusEnabled})
	var transition *KeyStatusTransitionError
	require.ErrorAs(t, err, &transition)
	assert.Equal(t, string(keypolicy.StatusPendingDeletion), transition.From)
}

func TestPurgeDueKeys(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()

	_, err := svc.ScheduleKeyDeletionFor(ctx, "software", "signer", keypolicy.MinDeletionWindow)
	require.NoError(t, err)

	purged, err := svc.PurgeDueKeys(ctx, "", time.Now())
	require.NoError(t, err)
	assert.Empty(t, purged, "nothing is purged inside the window")
	_, err = svc.GetKey(ctx, "software", "signer")
	require.NoError(t, err)

	purged, err = svc.PurgeDueKeys(ctx, "", time.Now().Add(keypolicy.MinDeletionWindow+time.Minute))
	require.NoError(t, err)
	assert.Equal(t, []string{"signer"}, purged)
	_, err = svc.GetKey(ctx, "software", "signer")
	assert.True(t, errors.Is(err, ErrKeyNotFound), "purged key: err = %v", err)
	_, err = svc.GetKey(ctx, "software", "aead")
	assert.NoError(t, err, "a key not pending deletion is kept")
}
