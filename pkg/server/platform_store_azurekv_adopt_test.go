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

package server

import (
	"context"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// platformNamingSecrets records the vault name of every secret written, so a
// test can move the seal secret to its pre-upgrade bare name.
type platformNamingSecrets struct {
	*azurekv.MockSecretsClient
	names []string
}

func (s *platformNamingSecrets) SetSecret(ctx context.Context, name string, params azsecrets.SetSecretParameters, options *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	s.names = append(s.names, name)
	return s.MockSecretsClient.SetSecret(ctx, name, params, options)
}

// TestPlatformStoreAzureKV_PreUpgradeSealKeyAdopted (go-xkms#3292): the node
// seals its barrier with another strategy and seals the platform credential
// store with Azure Key Vault. The store was sealed under a seal key made
// before keys carried their owner: a bare name, no tags. At start-up the
// platform store builder adopts that configured system seal key and the
// store opens; no new key material is written. A tenant's seal key is never
// adopted there.
func TestPlatformStoreAzureKV_PreUpgradeSealKeyAdopted(t *testing.T) {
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

	// No seal strategy is configured for the node: only the platform store
	// uses cloud sealing.
	s := newMinimalServer(t, &config.Config{})
	keyAttrs := sealKeyAttributesFor(types.StoreAzureKV)

	before := newBackend()
	require.NoError(t, s.ensureSealKey(seal.StrategyAzureKV, before, keyAttrs))
	plaintext := []byte("platform store sealed before the upgrade")
	sealed, err := (&fixedKeyAttrsSealer{inner: before, attrs: keyAttrs}).Seal(ctx, plaintext, nil)
	require.NoError(t, err)

	// Back to the pre-upgrade state: the secret under its bare name, no tags.
	require.Len(t, secrets.names, 1)
	resp, err := secrets.GetSecret(ctx, secrets.names[0], "", nil)
	require.NoError(t, err)
	secrets.DeleteSecretValue(secrets.names[0])
	secrets.SetSecretValue(keyAttrs.CN, resp.Value)

	upgraded := newBackend()
	require.NoError(t, s.ensureSealKey(seal.StrategyAzureKV, upgraded, keyAttrs), "start-up adopts the configured seal key")
	require.Equal(t, 1, secrets.SetSecretCallCount(), "adoption writes no new key material")
	got, err := (&fixedKeyAttrsSealer{inner: upgraded, attrs: keyAttrs}).Unseal(ctx, sealed, nil)
	require.NoError(t, err)
	require.Equal(t, plaintext, got, "the pre-upgrade store opens")

	tenant := *keyAttrs
	tenant.TenantID = "tenant-a"
	require.False(t, isNodeSealKey(seal.StrategyAzureKV, &tenant), "a tenant's seal key is not the node's")
	other := *keyAttrs
	other.CN = "other-seal"
	require.False(t, isNodeSealKey(seal.StrategyAzureKV, &other), "another name is not the node's seal key")
	require.False(t, isNodeSealKey(seal.StrategyPKCS11, keyAttrs), "only cloud strategies adopt")
	require.True(t, isNodeSealKey(seal.StrategyAzureKV, keyAttrs))
}
