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

package ca

import (
	"context"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestCA_AdoptsConfiguredKey_AzureKV is the Azure Key Vault row of
// assertCAAdoptsConfiguredKey: both keys sit under their bare names with no
// tags, as keys made before this release do.
func TestCA_AdoptsConfiguredKey_AzureKV(t *testing.T) {
	vault := azurekv.NewMockKeyVaultClient()
	for _, cn := range []string{"root.example", "other.example"} {
		kty, size := azkeys.KeyTypeRSA, int32(2048)
		_, err := vault.CreateKey(context.Background(), cn, azkeys.CreateKeyParameters{Kty: &kty, KeySize: &size}, nil)
		require.NoError(t, err)
	}
	b, err := azurekv.NewBackendWithClients(&azurekv.Config{
		VaultURL:    "https://mock-vault.vault.azure.net",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, vault, azurekv.NewMockSecretsClient())
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })

	assertCAAdoptsConfiguredKey(t, b, types.StoreAzureKV, "root.example", "other.example")
	require.Equal(t, 1, vault.CreateKeyCallCount("root.example"), "adoption creates no key")
}
