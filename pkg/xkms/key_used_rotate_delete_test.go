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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// TestUsedKey_RotateThenDelete proves a key used before and after a rotation
// can be deleted: both versions are refused at once, and the purge leaves no
// key, version record or policy record behind.
func TestUsedKey_RotateThenDelete(t *testing.T) {
	svc := keyManagementService(t)
	ctx := context.Background()
	plaintext := []byte("payload")

	encrypt := func() (*transport.EncryptResponse, error) {
		return svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: plaintext})
	}
	decrypt := func(sealed *transport.EncryptResponse) (*transport.DecryptResponse, error) {
		return svc.Decrypt(ctx, &transport.DecryptRequest{
			Backend: "software", KeyID: "aead", KeyVersion: sealed.KeyVersion,
			Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode,
		})
	}

	first, err := encrypt()
	require.NoError(t, err)
	require.Equal(t, uint32(2), rotate(t, svc, "", "aead"))
	second, err := encrypt()
	require.NoError(t, err)
	require.Equal(t, uint32(1), first.KeyVersion)
	require.Equal(t, uint32(2), second.KeyVersion)
	for _, sealed := range []*transport.EncryptResponse{first, second} {
		opened, err := decrypt(sealed)
		require.NoError(t, err, "version %d", sealed.KeyVersion)
		require.Equal(t, plaintext, opened.Plaintext, "version %d", sealed.KeyVersion)
	}

	require.NoError(t, svc.DeleteKey(ctx, "software", "aead"))

	refused := func(call string, err error) {
		t.Helper()
		var unavailable *keypolicy.KeyUnavailableError
		require.ErrorAs(t, err, &unavailable, call)
		assert.Equal(t, keypolicy.StatusPendingDeletion, unavailable.Status, call)
	}
	_, err = encrypt()
	refused("encrypt", err)
	_, err = decrypt(first)
	refused("decrypt with version 1", err)
	_, err = decrypt(second)
	refused("decrypt with version 2", err)

	purgeDeletedKeys(t, svc)

	_, err = svc.GetKey(ctx, "software", "aead")
	require.ErrorIs(t, err, ErrKeyNotFound)
	b, err := svc.LookupBackend("software")
	require.NoError(t, err)
	keys, err := b.ListKeys(ctx)
	require.NoError(t, err)
	for _, attrs := range keys {
		assert.NotEqual(t, "aead", keyversion.BaseKeyID(attrs.CN), "no version outlives the purge: %s", attrs.CN)
	}
	_, found, err := svc.KeyVersionStore().Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	assert.False(t, found, "the version record is deleted")
	_, found, err = svc.KeyPolicyStore().Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	assert.False(t, found, "the policy record is deleted")
}
