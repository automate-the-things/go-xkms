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
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// A tenant's symmetric key made before the tenant encoding lives under its
// bare common name. Once the operator maps that name to its tenant, the
// tenant still decrypts what the key encrypted; no other tenant reaches it.
func TestLegacySymmetricKey_MappedTenantDecryptsOldCiphertext(t *testing.T) {
	ctx := context.Background()
	keys, secrets := NewMockKeyVaultClient(), NewMockSecretsClient()
	cfg := &Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}
	attrs := func(tenant string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN: "data", TenantID: tenant, KeyType: backend.KEY_TYPE_ENCRYPTION,
			StoreType: backend.STORE_AZUREKV, SymmetricAlgorithm: types.SymmetricAES256GCM,
		}
	}

	// The old layout stored every key under its bare common name, which is
	// where the system tenant's key of that name lives now.
	old, err := NewBackendWithClients(cfg, keys, secrets)
	require.NoError(t, err)
	_, err = old.GenerateSymmetricKey(ctx, attrs(""))
	require.NoError(t, err)
	enc, err := old.SymmetricEncrypter(ctx, attrs(""))
	require.NoError(t, err)
	sealed, err := enc.Encrypt([]byte("tenant data"), nil)
	require.NoError(t, err)

	upgraded := *cfg
	upgraded.LegacyKeyOwners = map[string]string{"data": "tenant-a"}
	b, err := NewBackendWithClients(&upgraded, keys, secrets)
	require.NoError(t, err)

	dec, err := b.SymmetricEncrypter(ctx, attrs("tenant-a"))
	require.NoError(t, err, "the mapped tenant reaches its legacy key")
	plain, err := dec.Decrypt(sealed, nil)
	require.NoError(t, err)
	assert.Equal(t, []byte("tenant data"), plain)

	_, err = b.SymmetricEncrypter(ctx, attrs("tenant-b"))
	assert.ErrorIs(t, err, backend.ErrKeyNotFound, "an unmapped tenant does not")
}

// failingGetStorage fails every Get of a key containing failOn with a
// storage error other than not-found.
type failingGetStorage struct {
	storage.Backend
	failOn string
}

var errMetadataUnreadable = errors.New("storage unavailable")

func (s *failingGetStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if s.failOn != "" && strings.Contains(key, s.failOn) {
		return nil, errMetadataUnreadable
	}
	return s.Backend.Get(ctx, key)
}

func TestLegacySymmetricKey_MetadataReadFailureDoesNotFallBack(t *testing.T) {
	ctx := context.Background()
	keys, secrets := NewMockKeyVaultClient(), NewMockSecretsClient()
	store := &failingGetStorage{Backend: storage.New()}
	cfg := &Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  store,
		CertStorage: storage.New(),
	}
	attrs := func(tenant string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN: "data", TenantID: tenant, KeyType: backend.KEY_TYPE_ENCRYPTION,
			StoreType: backend.STORE_AZUREKV, SymmetricAlgorithm: types.SymmetricAES256GCM,
		}
	}

	// Both the legacy key under the bare name and the tenant's current key
	// exist.
	old, err := NewBackendWithClients(cfg, keys, secrets)
	require.NoError(t, err)
	_, err = old.GenerateSymmetricKey(ctx, attrs(""))
	require.NoError(t, err)
	_, err = old.GenerateSymmetricKey(ctx, attrs("tenant-a"))
	require.NoError(t, err)

	upgraded := *cfg
	upgraded.LegacyKeyOwners = map[string]string{"data": "tenant-a"}
	b, err := NewBackendWithClients(&upgraded, keys, secrets)
	require.NoError(t, err)

	// A storage failure reading the current key's metadata is returned; the
	// legacy key is never selected in its place.
	store.failOn = providerKeyID(attrs("tenant-a"))
	_, err = b.GetSymmetricKey(ctx, attrs("tenant-a"))
	require.ErrorIs(t, err, errMetadataUnreadable)
	_, err = b.SymmetricEncrypter(ctx, attrs("tenant-a"))
	require.ErrorIs(t, err, errMetadataUnreadable)
}
