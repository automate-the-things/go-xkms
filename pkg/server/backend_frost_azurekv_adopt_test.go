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

//go:build azurekv && frost

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/frost"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestFrostSecretSealKeyAzureKV_PreUpgradeKeyAdopted (go-xkms#3292): FROST
// seals its secret shares with Azure Key Vault, under a wrapping key made
// before keys carried their owner: a bare name, no tags. At start-up the
// FROST backend adopts that configured system key and the sealed share opens;
// no new key material is written. A tenant's key or another name keeps the
// typed error and is never adopted.
func TestFrostSecretSealKeyAzureKV_PreUpgradeKeyAdopted(t *testing.T) {
	ctx := context.Background()
	keys := azurekv.NewMockKeyVaultClient()
	secrets := &platformNamingSecrets{MockSecretsClient: azurekv.NewMockSecretsClient()}
	newBackend := func() *azurekv.Backend {
		b, err := azurekv.NewBackendWithClients(&azurekv.Config{
			VaultURL:    "https://mock-vault.vault.azure.net",
			KeyStorage:  storage.New(),
			CertStorage: storage.New(),
		}, keys, secrets)
		require.NoError(t, err)
		t.Cleanup(func() { _ = b.Close() })
		return b
	}
	s := newMinimalServer(t, &config.Config{})

	before := newBackend()
	attrs, err := s.ensureFrostSecretSealKey("azurekv", before)
	require.NoError(t, err)
	plaintext := []byte("FROST share sealed before the upgrade")
	sealed, err := (&fixedKeyAttrsSealer{inner: before, attrs: attrs}).Seal(ctx, plaintext, nil)
	require.NoError(t, err)

	// Back to the pre-upgrade state: the secret under its bare name, no tags.
	require.Len(t, secrets.names, 1)
	resp, err := secrets.GetSecret(ctx, secrets.names[0], "", nil)
	require.NoError(t, err)
	secrets.DeleteSecretValue(secrets.names[0])
	secrets.SetSecretValue(attrs.CN, resp.Value)

	// Without the start-up rule the key is refused, never replaced.
	err = seal.EnsureSealKey(ctx, seal.StrategyAzureKV, newBackend(), attrs)
	require.ErrorIs(t, err, backend.ErrKeyNotAdopted)

	upgraded := newBackend()
	got, err := s.ensureFrostSecretSealKey("azurekv", upgraded)
	require.NoError(t, err, "start-up adopts the configured FROST wrapping key")
	require.Equal(t, 1, secrets.SetSecretCallCount(), "adoption writes no new key material")
	opened, err := (&fixedKeyAttrsSealer{inner: upgraded, attrs: got}).Unseal(ctx, sealed, nil)
	require.NoError(t, err)
	require.Equal(t, plaintext, opened, "the pre-upgrade share opens")

	tenant := *attrs
	tenant.TenantID = "tenant-a"
	require.False(t, isFrostSealKey(seal.StrategyAzureKV, &tenant), "a tenant's key is not the node's")
	other := *attrs
	other.CN = "other-wrap"
	require.False(t, isFrostSealKey(seal.StrategyAzureKV, &other), "another name is not the node's FROST key")
	require.False(t, isFrostSealKey(seal.StrategyPKCS11, attrs), "only cloud strategies adopt")
	require.False(t, isFrostSealKey(seal.StrategyAzureKV, sealKeyAttributesFor(types.StoreAzureKV)), "the barrier seal key is not the FROST key")
	require.True(t, isFrostSealKey(seal.StrategyAzureKV, frost.SymmetricSecretSealKeyAttributes(types.StoreAzureKV)))
}
