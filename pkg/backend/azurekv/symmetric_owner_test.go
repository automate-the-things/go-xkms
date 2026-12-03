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
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// A system secret stored before the tenant encoding may carry, as its literal
// name, the encoded name of a tenant's key. It carries no owner mark, so the
// tenant neither reads its bytes nor replaces it.
func TestSymmetricKey_PreUpgradeSystemSecretAtTenantName(t *testing.T) {
	ctx := context.Background()
	cfg := &Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}
	b, err := NewBackendWithClients(cfg, NewMockKeyVaultClient(), NewMockSecretsClient())
	require.NoError(t, err)
	tenant := &types.KeyAttributes{
		CN: "data", TenantID: "tenant-a", KeyType: backend.KEY_TYPE_ENCRYPTION,
		StoreType: backend.STORE_AZUREKV, SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	name := providerKeyID(tenant)

	// The pre-upgrade layout: the secret and its metadata under the literal
	// name, with no owner mark.
	system := bytes.Repeat([]byte{0x5a}, 32)
	require.NoError(t, b.storeSymmetricKeySecret(ctx, name, system, tenant))
	meta, err := json.Marshal(map[string]interface{}{
		"cn": name, "algorithm": string(types.SymmetricAES256GCM), "key_size": 256, "symmetric": true,
	})
	require.NoError(t, err)
	require.NoError(t, storage.SaveKey(ctx, cfg.KeyStorage, name, meta))

	_, err = b.GetSymmetricKey(ctx, tenant)
	assert.ErrorIs(t, err, backend.ErrKeyNotFound, "the tenant never reads an unmarked system secret")

	_, err = b.GenerateSymmetricKey(ctx, tenant)
	require.Error(t, err, "the tenant never replaces an unmarked system secret")
	kept, err := b.retrieveSymmetricKeySecret(ctx, name)
	require.NoError(t, err)
	assert.Equal(t, system, kept, "the system secret keeps its material")
	stored, err := storage.GetKey(ctx, cfg.KeyStorage, name)
	require.NoError(t, err)
	assert.Equal(t, meta, stored, "the system secret keeps its metadata")
}
