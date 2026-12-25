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

//go:build azurekv

package azurekv

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// mainKeyVaultClient and mainSecretsClient carry only the exported method
// sets, as a caller's own client written against them does: embedding the
// interface hides every other method of the mock.
type mainKeyVaultClient struct{ KeyVaultClient }

type mainSecretsClient struct{ SecretsClient }

// TestClientWithExportedMethodSetOnly proves a client with only the exported
// method set still builds a backend that creates, reads and signs, and that
// the operations needing a method it lacks fail with backend.ErrNotSupported
// and change nothing: adoption writes no tag and no record, rotation makes
// no version, and deleting a key held in a secret leaves it in place.
func TestClientWithExportedMethodSetOnly(t *testing.T) {
	ctx := context.Background()
	vault := NewMockKeyVaultClient()
	secrets := NewMockSecretsClient()
	keyStorage := storage.New()
	b, err := NewBackendWithClients(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  keyStorage,
		CertStorage: storage.New(),
	}, mainKeyVaultClient{vault}, mainSecretsClient{secrets})
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })

	own := adoptRSAAttrs("main-set-key")
	_, err = b.GenerateKey(ctx, own)
	require.NoError(t, err)
	_, err = b.GetKey(ctx, own)
	require.NoError(t, err)
	signer, err := b.Signer(ctx, own)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("payload"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	external := adoptRSAAttrs("main-set-external")
	plantKey(t, vault, external.CN, nil)
	require.ErrorIs(t, b.AdoptKey(ctx, external, nil), backend.ErrNotSupported)
	require.Empty(t, vault.keys[external.CN].tags, "a refused adoption writes no tag")
	_, err = storage.GetKey(ctx, keyStorage, vaultName(external))
	require.ErrorIs(t, err, storage.ErrNotFound, "a refused adoption writes no record")

	version := vault.keys[vaultName(own)].version
	require.ErrorIs(t, b.RotateKey(ctx, own), backend.ErrNotSupported)
	require.Equal(t, version, vault.keys[vaultName(own)].version, "a refused rotation makes no version")

	sym := &types.KeyAttributes{
		CN:                 "main-set-secret",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_AZUREKV,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	_, err = b.GenerateSymmetricKey(ctx, sym)
	require.NoError(t, err)
	require.ErrorIs(t, b.DeleteKey(ctx, sym), backend.ErrNotSupported)
	_, err = b.GetSymmetricKey(ctx, sym)
	require.NoError(t, err, "a refused delete leaves the key in place")
}
