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

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// namingSecrets records the vault name of every secret written, so a test
// can move a secret to its pre-upgrade bare name.
type namingSecrets struct {
	*azurekv.MockSecretsClient
	names []string
}

func (s *namingSecrets) SetSecret(ctx context.Context, name string, params azsecrets.SetSecretParameters, options *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	s.names = append(s.names, name)
	return s.MockSecretsClient.SetSecret(ctx, name, params, options)
}

// moveToBareName moves the one secret written to bare, without tags, as a
// secret made before names carried the owner hash and secrets carried tags.
func (s *namingSecrets) moveToBareName(t *testing.T, bare string) {
	t.Helper()
	require.Len(t, s.names, 1)
	resp, err := s.GetSecret(context.Background(), s.names[0], "", nil)
	require.NoError(t, err)
	s.DeleteSecretValue(s.names[0])
	s.SetSecretValue(bare, resp.Value)
}

// TestBuildCloudKMSStrategy_AzureKV_PreUpgradeSealKeyAdopted (go-xkms#3292):
// a seal key made before owner tags lives under its bare name with no tags,
// and the root key was sealed under it. EnsureSealKey alone provisions
// nothing over it (ErrSealKeyNotAdopted naming AdoptKey); the start-up path,
// BuildCloudKMSStrategy, adopts the node's own seal key and the root key
// sealed under the old secret opens. No secret is written.
func TestBuildCloudKMSStrategy_AzureKV_PreUpgradeSealKeyAdopted(t *testing.T) {
	ctx := context.Background()
	secrets := &namingSecrets{MockSecretsClient: azurekv.NewMockSecretsClient()}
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
	secrets.moveToBareName(t, SealKeyCN)

	upgraded := newBackend()
	err = EnsureSealKey(ctx, StrategyAzureKV, upgraded, SealKeyAttributes(types.StoreAzureKV))
	require.ErrorIs(t, err, backend.ErrKeyNotAdopted)
	var notAdopted *ErrSealKeyNotAdopted
	require.ErrorAs(t, err, &notAdopted)
	require.Contains(t, err.Error(), "AdoptKey")
	require.Equal(t, 1, secrets.SetSecretCallCount(), "no new seal key material")

	strategy, err := BuildCloudKMSStrategy(ctx, StrategyAzureKV, types.StoreAzureKV, upgraded)
	require.NoError(t, err, "start-up adopts the node's own seal key")
	require.Equal(t, 1, secrets.SetSecretCallCount(), "adoption writes no secret")
	unsealed, err := strategy.UnsealRootKey(ctx, sealed, Credentials{})
	require.NoError(t, err)
	require.Equal(t, rootKey, unsealed)

	require.NoError(t, EnsureSealKey(ctx, StrategyAzureKV, upgraded, SealKeyAttributes(types.StoreAzureKV)), "the adopted key is ours")
}

// TestAdoptNodeSealKey_OnlyTheNodeSealKey (go-xkms#3292): start-up adopts
// only the system tenant's seal key; an ErrSealKeyNotAdopted for any other
// name or tenant is returned unchanged and nothing is adopted.
func TestAdoptNodeSealKey_OnlyTheNodeSealKey(t *testing.T) {
	attrs := SealKeyAttributes(types.StoreAzureKV)
	other := *attrs
	other.CN = "other-seal"
	notAdopted := &ErrSealKeyNotAdopted{Strategy: string(StrategyAzureKV), CN: other.CN, Err: backend.ErrKeyNotAdopted}
	err := adoptNodeSealKey(context.Background(), nil, &other, notAdopted)
	require.Same(t, notAdopted, err)

	tenant := *attrs
	tenant.TenantID = "tenant-a"
	notAdopted.CN = tenant.CN
	err = adoptNodeSealKey(context.Background(), nil, &tenant, notAdopted)
	require.Same(t, notAdopted, err)
}
