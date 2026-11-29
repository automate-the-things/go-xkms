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
	assert.Equal(t, keypolicy.StatusDisabled, rec.Status)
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
