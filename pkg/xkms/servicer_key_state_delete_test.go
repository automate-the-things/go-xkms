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
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeleteKey_SchedulesDeletion proves DeleteKey leaves the key pending
// deletion with a deletion date one default window away.
func TestDeleteKey_SchedulesDeletion(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()

	require.NoError(t, svc.DeleteKey(ctx, "software", "signer"))

	rec, found, err := svc.KeyPolicyStore().Load(ctx, "", "software", "signer")
	require.NoError(t, err)
	require.True(t, found, "DeleteKey keeps the policy record")
	assert.Equal(t, keypolicy.StatusPendingDeletion, rec.Status)
	assert.InDelta(t, time.Now().Add(keypolicy.DefaultDeletionWindow).Unix(), rec.DeletionDate, 5)

	_, err = svc.GetKey(ctx, "software", "signer")
	require.NoError(t, err, "a deleted key stays until purged")

	assert.ErrorIs(t, svc.DeleteKey(ctx, "software", "signer"), keypolicy.ErrDeletionPending)
}

func TestDeleteKey_WithoutPolicyStoreRefusesAndKeepsTheKey(t *testing.T) {
	svc := setupDeriveService(t)
	ctx := context.Background()
	genKey(t, svc, "", "signer", "ecdsa", 0)

	assert.ErrorIs(t, svc.DeleteKey(ctx, "software", "signer"), ErrKeyPoliciesNotConfigured)
	_, err := svc.GetKey(ctx, "software", "signer")
	require.NoError(t, err, "a key whose deletion cannot be scheduled is kept")
}

// withKeyPolicyStore wires an in-memory key policy store into svc when it has none.
func withKeyPolicyStore(t *testing.T, svc *XKMSService) {
	t.Helper()
	if svc.KeyPolicyStore() != nil {
		return
	}
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
}

// purgeDeletedKeys purges every key whose default deletion window has run out.
func purgeDeletedKeys(t *testing.T, svc *XKMSService) {
	t.Helper()
	_, err := svc.PurgeAllDueKeys(context.Background(), time.Now().Add(keypolicy.DefaultDeletionWindow+time.Minute))
	require.NoError(t, err)
}

// TestDeleteKey_GoneOnlyAfterPurge proves the key is removed only by a purge
// past its deletion date.
func TestDeleteKey_GoneOnlyAfterPurge(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()

	require.NoError(t, svc.DeleteKey(ctx, "software", "signer"))

	purged, err := svc.PurgeDueKeys(ctx, "", time.Now().Add(keypolicy.DefaultDeletionWindow-time.Hour))
	require.NoError(t, err)
	assert.Empty(t, purged, "nothing is purged inside the window")
	_, err = svc.GetKey(ctx, "software", "signer")
	require.NoError(t, err)

	purged, err = svc.PurgeDueKeys(ctx, "", time.Now().Add(keypolicy.DefaultDeletionWindow+time.Minute))
	require.NoError(t, err)
	assert.Equal(t, []string{"signer"}, purged)
	_, err = svc.GetKey(ctx, "software", "signer")
	assert.True(t, errors.Is(err, ErrKeyNotFound), "purged key: err = %v", err)
}

// TestDeleteKey_CancelRestoresTheKey proves CancelKeyDeletion after DeleteKey
// keeps the key, disabled, with no deletion date.
func TestDeleteKey_CancelRestoresTheKey(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()

	require.NoError(t, svc.DeleteKey(ctx, "software", "signer"))
	rec, err := svc.CancelKeyDeletionFor(ctx, "software", "signer")
	require.NoError(t, err)
	assert.Equal(t, keypolicy.StatusEnabled, rec.EffectiveStatus())
	assert.Zero(t, rec.DeletionDate)

	purged, err := svc.PurgeDueKeys(ctx, "", time.Now().Add(keypolicy.DefaultDeletionWindow+time.Minute))
	require.NoError(t, err)
	assert.Empty(t, purged)
	_, err = svc.GetKey(ctx, "software", "signer")
	require.NoError(t, err)
}

// TestDisabledKey_VerifyAllowedPrivateUseRefused proves a disabled key still
// verifies signatures while Sign, Encrypt and Decrypt stay refused.
func TestDisabledKey_VerifyAllowedPrivateUseRefused(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()
	data := []byte("payload")

	signed, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: data})
	require.NoError(t, err)
	sealed, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: data})
	require.NoError(t, err)

	for _, keyID := range []string{"signer", "aead"} {
		_, err = svc.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{Backend: "software", KeyID: keyID, Status: transport.KeyStatusDisabled})
		require.NoError(t, err)
	}

	valid, err := svc.Verify(ctx, &transport.VerifyRequest{Backend: "software", KeyID: "signer", Data: data, Signature: signed.Signature})
	require.NoError(t, err)
	assert.True(t, valid.Valid, "a disabled key verifies a valid signature")

	invalid, err := svc.Verify(ctx, &transport.VerifyRequest{Backend: "software", KeyID: "signer", Data: []byte("tampered"), Signature: signed.Signature})
	require.NoError(t, err)
	assert.False(t, invalid.Valid, "a disabled key rejects an invalid signature")

	refused := map[string]func() error{
		"sign": func() error {
			_, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: data})
			return err
		},
		"encrypt": func() error {
			_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: data})
			return err
		},
		"decrypt": func() error {
			_, err := svc.Decrypt(ctx, &transport.DecryptRequest{
				Backend: "software", KeyID: "aead", Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode,
			})
			return err
		},
	}
	for name, call := range refused {
		var unavailable *keypolicy.KeyUnavailableError
		require.ErrorAs(t, call(), &unavailable, name)
		assert.Equal(t, keypolicy.StatusDisabled, unavailable.Status, name)
	}
}

// TestPendingDeletionKey_VerifyRefused proves a key pending deletion is
// refused Verify as well as every private-key use.
func TestPendingDeletionKey_VerifyRefused(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()
	data := []byte("payload")

	signed, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: data})
	require.NoError(t, err)
	require.NoError(t, svc.DeleteKey(ctx, "software", "signer"))

	_, err = svc.Verify(ctx, &transport.VerifyRequest{Backend: "software", KeyID: "signer", Data: data, Signature: signed.Signature})
	var unavailable *keypolicy.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, keypolicy.StatusPendingDeletion, unavailable.Status)

	_, err = svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: data})
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, keypolicy.StatusPendingDeletion, unavailable.Status)
}

// TestPendingDeletionKey_EncryptDecryptRefused proves a key pending deletion
// neither encrypts nor opens what it sealed before.
func TestPendingDeletionKey_EncryptDecryptRefused(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()

	sealed, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("payload")})
	require.NoError(t, err)
	require.NoError(t, svc.DeleteKey(ctx, "software", "aead"))

	_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("payload")})
	var unavailable *keypolicy.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, keypolicy.StatusPendingDeletion, unavailable.Status)

	_, err = svc.Decrypt(ctx, &transport.DecryptRequest{
		Backend: "software", KeyID: "aead", Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode,
	})
	unavailable = nil
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, keypolicy.StatusPendingDeletion, unavailable.Status)
}

func TestPendingDeletionKey_RotateRefused(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()
	require.NoError(t, svc.DeleteKey(ctx, "software", "signer"))

	_, err := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "signer"})
	var unavailable *keypolicy.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, keypolicy.StatusPendingDeletion, unavailable.Status)

	_, err = svc.rotateKey(ctx, svc.backends["software"], "software", "signer", nil)
	require.ErrorAs(t, err, &unavailable, "every caller of rotateKey is refused")
}

// A key pending deletion still holds its name until purge, so generating a
// key under that name is a typed conflict, never an internal error.
func TestPendingDeletionKey_GenerateSameNameIsConflict(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()
	require.NoError(t, svc.DeleteKey(ctx, "software", "signer"))

	_, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "signer", Algorithm: "ecdsa"})
	var exists *KeyExistsError
	require.ErrorAs(t, err, &exists)
	assert.Equal(t, "signer", exists.KeyID)
	assert.NotErrorIs(t, err, ErrOperationFailed, "a name conflict is not an operation failure")

	_, err = svc.GetKey(ctx, "software", "signer")
	require.NoError(t, err, "the refused generate leaves the pending key in place")
}

// TestKeyState_DeleteThenCancelRestoresState runs every key state through
// DeleteKey and CancelKeyDeletion and checks the state after each step.
func TestKeyState_DeleteThenCancelRestoresState(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(t *testing.T, svc *XKMSService)
		want keypolicy.Status
	}{
		{"enabled", func(*testing.T, *XKMSService) {}, keypolicy.StatusEnabled},
		{"disabled", func(t *testing.T, svc *XKMSService) {
			_, err := svc.UpdateKeyStatus(context.Background(), &transport.UpdateKeyStatusRequest{Backend: "software", KeyID: "signer", Status: transport.KeyStatusDisabled})
			require.NoError(t, err)
		}, keypolicy.StatusDisabled},
		{"revoked", func(t *testing.T, svc *XKMSService) {
			_, err := svc.RevokeKey(context.Background(), &transport.RevokeKeyRequest{Backend: "software", KeyID: "signer", Reason: "test"})
			require.NoError(t, err)
		}, keypolicy.StatusRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := keyManagementService(t)
			ctx := context.Background()
			tc.set(t, svc)

			require.NoError(t, svc.DeleteKey(ctx, "software", "signer"))
			rec, found, err := svc.KeyPolicyStore().Load(ctx, "", "software", "signer")
			require.NoError(t, err)
			require.True(t, found)
			assert.Equal(t, keypolicy.StatusPendingDeletion, rec.Status)

			rec, err = svc.CancelKeyDeletionFor(ctx, "software", "signer")
			require.NoError(t, err)
			assert.Equal(t, tc.want, rec.EffectiveStatus())
			assert.Zero(t, rec.DeletionDate)

			rec, found, err = svc.KeyPolicyStore().Load(ctx, "", "software", "signer")
			require.NoError(t, err)
			require.True(t, found)
			assert.Equal(t, tc.want, rec.EffectiveStatus(), "stored state after cancel")
		})
	}
}

// TestRevokedKey_NoPathLeavesRevoked checks every state-changing call on a
// revoked key is refused or leaves it revoked.
func TestRevokedKey_NoPathLeavesRevoked(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()
	_, err := svc.RevokeKey(ctx, &transport.RevokeKeyRequest{Backend: "software", KeyID: "signer", Reason: "test"})
	require.NoError(t, err)

	revoked := func(step string) {
		t.Helper()
		rec, found, err := svc.KeyPolicyStore().Load(ctx, "", "software", "signer")
		require.NoError(t, err, step)
		require.True(t, found, step)
		assert.Equal(t, keypolicy.StatusRevoked, rec.EffectiveStatus(), step)
	}

	for _, status := range []transport.KeyStatus{transport.KeyStatusEnabled, transport.KeyStatusDisabled} {
		_, err := svc.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{Backend: "software", KeyID: "signer", Status: status})
		require.Error(t, err, status)
		revoked("update " + string(status))
	}

	_, err = svc.CancelKeyDeletionFor(ctx, "software", "signer")
	require.ErrorIs(t, err, keypolicy.ErrNotPendingDeletion)
	revoked("cancel without schedule")

	_, err = svc.RevokeKey(ctx, &transport.RevokeKeyRequest{Backend: "software", KeyID: "signer", Reason: "again"})
	require.NoError(t, err)
	revoked("revoke again")

	_, err = svc.ScheduleKeyDeletionFor(ctx, "software", "signer", 0)
	require.NoError(t, err)
	for _, status := range []transport.KeyStatus{transport.KeyStatusEnabled, transport.KeyStatusDisabled} {
		_, err := svc.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{Backend: "software", KeyID: "signer", Status: status})
		require.Error(t, err, status)
	}
	_, err = svc.CancelKeyDeletionFor(ctx, "software", "signer")
	require.NoError(t, err)
	revoked("cancel after schedule")
}

// A key revoked while pending deletion stays pending deletion: the purge
// still destroys it once the window has passed.
func TestPendingDeletionKey_RevokeKeepsDeletion(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()

	_, err := svc.ScheduleKeyDeletionFor(ctx, "software", "signer", 0)
	require.NoError(t, err)
	_, err = svc.RevokeKey(ctx, &transport.RevokeKeyRequest{Backend: "software", KeyID: "signer", Reason: "compromised"})
	require.NoError(t, err)

	rec, found, err := svc.KeyPolicyStore().Load(ctx, "", "software", "signer")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, keypolicy.StatusPendingDeletion, rec.EffectiveStatus())
	assert.Equal(t, keypolicy.StatusRevoked, rec.PriorStatus)
	assert.Equal(t, "compromised", rec.RevokeReason)

	purged, err := svc.PurgeDueKeys(ctx, "", time.Now().Add(keypolicy.DefaultDeletionWindow+time.Minute))
	require.NoError(t, err)
	assert.Equal(t, []string{"signer"}, purged)
	_, err = svc.GetKey(ctx, "software", "signer")
	assert.True(t, errors.Is(err, ErrKeyNotFound), "purged key: err = %v", err)
}

// Cancelling the deletion of a key revoked while pending deletion leaves it
// revoked.
func TestPendingDeletionKey_RevokeThenCancelLeavesRevoked(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()

	_, err := svc.ScheduleKeyDeletionFor(ctx, "software", "signer", 0)
	require.NoError(t, err)
	_, err = svc.RevokeKey(ctx, &transport.RevokeKeyRequest{Backend: "software", KeyID: "signer", Reason: "compromised"})
	require.NoError(t, err)
	_, err = svc.CancelKeyDeletionFor(ctx, "software", "signer")
	require.NoError(t, err)

	rec, found, err := svc.KeyPolicyStore().Load(ctx, "", "software", "signer")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, keypolicy.StatusRevoked, rec.EffectiveStatus())
	assert.Zero(t, rec.DeletionDate)
}

// A window too large for a time.Duration is refused, not wrapped: 2^62
// seconds in nanoseconds wraps to zero, the default window.
func TestScheduleKeyDeletion_WindowOverflowRefused(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()

	_, err := svc.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer", WindowSeconds: int64(1) << 62})
	var policyErr *InvalidKeyPolicyError
	require.ErrorAs(t, err, &policyErr)
	assert.Equal(t, "window_seconds", policyErr.Field)

	rec, found, err := svc.KeyPolicyStore().Load(ctx, "", "software", "signer")
	require.NoError(t, err)
	if found {
		assert.NotEqual(t, keypolicy.StatusPendingDeletion, rec.EffectiveStatus())
	}
}
