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
	"crypto/x509"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// foldKeyClient is a key vault whose key names, like Key Vault's, are
// case-insensitive.
type foldKeyClient struct{ KeyVaultClient }

func (c foldKeyClient) CreateKey(ctx context.Context, name string, p azkeys.CreateKeyParameters, o *azkeys.CreateKeyOptions) (azkeys.CreateKeyResponse, error) {
	return c.KeyVaultClient.CreateKey(ctx, strings.ToLower(name), p, o)
}

func (c foldKeyClient) GetKey(ctx context.Context, name, version string, o *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error) {
	return c.KeyVaultClient.GetKey(ctx, strings.ToLower(name), version, o)
}

func (c foldKeyClient) GetPublicKey(ctx context.Context, name, version string) ([]byte, error) {
	return c.KeyVaultClient.GetPublicKey(ctx, strings.ToLower(name), version)
}

func (c foldKeyClient) Sign(ctx context.Context, name, version string, p azkeys.SignParameters, o *azkeys.SignOptions) (azkeys.SignResponse, error) {
	return c.KeyVaultClient.Sign(ctx, strings.ToLower(name), version, p, o)
}

// foldSecretsClient is a secret store whose names are case-insensitive.
type foldSecretsClient struct{ SecretsClient }

func (c foldSecretsClient) SetSecret(ctx context.Context, name string, p azsecrets.SetSecretParameters, o *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	return c.SecretsClient.SetSecret(ctx, strings.ToLower(name), p, o)
}

func (c foldSecretsClient) GetSecret(ctx context.Context, name, version string, o *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	return c.SecretsClient.GetSecret(ctx, strings.ToLower(name), version, o)
}

func foldBackend(t *testing.T) *Backend {
	t.Helper()
	b, err := NewBackendWithClients(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, foldKeyClient{NewMockKeyVaultClient()}, foldSecretsClient{NewMockSecretsClient()})
	require.NoError(t, err)
	return b
}

// systemNameOfTenantKey is a system key name that differs from the tenant's
// provider key name only in case.
func systemNameOfTenantKey(tenant, cn string) string {
	return strings.ToUpper("xkt-") + hex.EncodeToString([]byte(tenant)) + "-" + cn
}

// A system key whose name matches a tenant's key name but for case is its
// own Key Vault key, not the tenant's.
func TestCaseFold_SystemAsymmetricKeyIsNotATenantsKey(t *testing.T) {
	b := foldBackend(t)
	ctx := context.Background()
	tenant := &types.KeyAttributes{
		CN: "release-signing", TenantID: "tenant-a", KeyType: backend.KEY_TYPE_SIGNING,
		StoreType: backend.STORE_AZUREKV, KeyAlgorithm: x509.ECDSA,
	}
	system := &types.KeyAttributes{
		CN: systemNameOfTenantKey("tenant-a", "release-signing"), KeyType: backend.KEY_TYPE_SIGNING,
		StoreType: backend.STORE_AZUREKV, KeyAlgorithm: x509.ECDSA,
	}
	_, err := b.CreateKey(tenant)
	require.NoError(t, err)
	_, err = b.CreateKey(system)
	require.NoError(t, err, "the system key must not land on the tenant's key")

	tenantSigner, err := b.Signer(ctx, tenant)
	require.NoError(t, err)
	systemSigner, err := b.Signer(ctx, system)
	require.NoError(t, err)
	assert.NotEqual(t, tenantSigner.Public(), systemSigner.Public())
}

func TestCaseFold_SystemSymmetricKeyIsNotATenantsKey(t *testing.T) {
	b := foldBackend(t)
	ctx := context.Background()
	tenant := &types.KeyAttributes{
		CN: "data", TenantID: "tenant-a", KeyType: backend.KEY_TYPE_ENCRYPTION,
		StoreType: backend.STORE_AZUREKV, SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	system := &types.KeyAttributes{
		CN: systemNameOfTenantKey("tenant-a", "data"), KeyType: backend.KEY_TYPE_ENCRYPTION,
		StoreType: backend.STORE_AZUREKV, SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	_, err := b.GenerateSymmetricKey(ctx, tenant)
	require.NoError(t, err)
	_, err = b.GenerateSymmetricKey(ctx, system)
	require.NoError(t, err)

	tenantKey, err := b.GetSymmetricKey(ctx, tenant)
	require.NoError(t, err)
	systemKey, err := b.GetSymmetricKey(ctx, system)
	require.NoError(t, err)
	tenantRaw, err := tenantKey.Raw()
	require.NoError(t, err)
	systemRaw, err := systemKey.Raw()
	require.NoError(t, err)
	assert.NotEqual(t, tenantRaw, systemRaw, "the system key overwrote the tenant's")
}
