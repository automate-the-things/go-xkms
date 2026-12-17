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

package seal

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestEnsureSealKey_AzureKV_UnownedSealKeyNeedsAdopt (go-xkms#3292): a seal
// key made before owner tags lives under its bare name with no tags. The
// next start fails with ErrKeyNotAdopted naming AdoptKey and writes no new
// secret; after AdoptKey the root key sealed under the old secret opens.
func TestEnsureSealKey_AzureKV_UnownedSealKeyNeedsAdopt(t *testing.T) {
	ctx := context.Background()
	secrets := azurekv.NewMockSecretsClient()
	newBackend := func() *azurekv.Backend {
		b, err := azurekv.NewBackendWithClients(&azurekv.Config{
			VaultURL:    "https://mock-vault.vault.azure.net",
			KeyStorage:  storage.New(),
			CertStorage: storage.New(),
		}, azurekv.NewMockKeyVaultClient(), secrets)
		require.NoError(t, err)
		t.Cleanup(func() { _ = b.Close() })
		return b
	}

	old, err := BuildCloudKMSStrategy(ctx, StrategyAzureKV, types.StoreAzureKV, newBackend())
	require.NoError(t, err)
	rootKey := []byte("0123456789abcdef0123456789abcdef")
	sealed, err := old.SealRootKey(ctx, rootKey, Credentials{})
	require.NoError(t, err)
	require.Equal(t, 1, secrets.MoveToBareName(SealKeyCN), "one seal secret, now pre-upgrade")

	upgraded := newBackend()
	_, err = BuildCloudKMSStrategy(ctx, StrategyAzureKV, types.StoreAzureKV, upgraded)
	require.ErrorIs(t, err, backend.ErrKeyNotAdopted)
	var notAdopted *ErrSealKeyNotAdopted
	require.ErrorAs(t, err, &notAdopted)
	require.Contains(t, err.Error(), "AdoptKey")
	require.Equal(t, 1, secrets.SetSecretCallCount(), "no new seal key material")

	require.NoError(t, upgraded.AdoptKey(ctx, SealKeyAttributes(types.StoreAzureKV)))
	strategy, err := BuildCloudKMSStrategy(ctx, StrategyAzureKV, types.StoreAzureKV, upgraded)
	require.NoError(t, err)
	require.Equal(t, 1, secrets.SetSecretCallCount(), "adoption writes no secret")
	unsealed, err := strategy.UnsealRootKey(ctx, sealed, Credentials{})
	require.NoError(t, err)
	require.Equal(t, rootKey, unsealed)
}
