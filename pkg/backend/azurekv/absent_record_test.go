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
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// nilOnAbsentStore answers a read of an absent key with no data and no
// error, as pkg/storage/constructors.go documents for the embedded QRDB
// stores (NewFile, NewPebble, qrdb.NewMemory).
type nilOnAbsentStore struct {
	storage.Backend
}

func (s nilOnAbsentStore) Get(ctx context.Context, key string) ([]byte, error) {
	data, err := s.Backend.Get(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil
	}
	return data, err
}

// fileStoreBackend is tenantCheckBackend over a key store with the embedded
// stores' absent-key answer.
func fileStoreBackend(t *testing.T) (*Backend, *MockSecretsClient) {
	t.Helper()
	secrets := NewMockSecretsClient()
	b, err := NewBackendWithClients(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  nilOnAbsentStore{storage.New()},
		CertStorage: storage.New(),
	}, NewMockKeyVaultClient(), secrets)
	require.NoError(t, err)
	return b, secrets
}

// TestAbsentRecord_NilOnAbsentStore (go-xkms#3292 review round 8): on a store that
// answers an absent record with nil data and no error, an absent record is
// still absent. getRecord answers it with storage.ErrNotFound; an adoption
// whose record write was lost after the owner tags landed is finished by the
// retry, not refused as already owned; and a tenant's first Save carries the
// tenant binding the vault object's tags verified.
func TestAbsentRecord_NilOnAbsentStore(t *testing.T) {
	ctx := context.Background()

	t.Run("getRecord answers absent with ErrNotFound", func(t *testing.T) {
		b, _ := fileStoreBackend(t)
		raw, err := storage.GetKey(ctx, b.config.KeyStorage, "absent")
		require.NoError(t, err, "the store answers an absent record with no error")
		require.Nil(t, raw)
		_, err = b.getRecord(ctx, "absent")
		require.ErrorIs(t, err, storage.ErrNotFound)
	})

	t.Run("adoption retry after a lost record write", func(t *testing.T) {
		b, secrets := fileStoreBackend(t)
		attrs := symmetricTenantAttrs("legacy-file-seal", "")
		value := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
		secrets.SetSecretValue(attrs.CN, &value)
		require.NoError(t, b.AdoptKey(ctx, attrs, nil))

		// The owner tags landed; the record write did not.
		require.NoError(t, storage.DeleteKey(ctx, b.config.KeyStorage, vaultName(attrs)))

		require.NoError(t, b.AdoptKey(ctx, attrs, nil), "the retry finishes the adoption")
		data, err := b.getRecord(ctx, vaultName(attrs))
		require.NoError(t, err)
		var record map[string]interface{}
		require.NoError(t, json.Unmarshal(data, &record))
		assert.Equal(t, attrs.CN, record[cloudNameField])
		require.ErrorIs(t, b.AdoptKey(ctx, attrs, nil), ErrKeyTenantMismatch, "a finished adoption is never redone")
	})

	t.Run("tenant first Save carries the verified binding", func(t *testing.T) {
		b, _ := fileStoreBackend(t)
		attrs := symmetricTenantAttrs("tenant-file-key", "tenant-a")
		_, err := b.GenerateSymmetricKey(ctx, attrs)
		require.NoError(t, err)
		require.NoError(t, storage.DeleteKey(ctx, b.config.KeyStorage, vaultName(attrs)))

		// With no record, Save may write neither tenant field: the binding
		// is the one the owner tags verified.
		require.NoError(t, b.Save(attrs, []byte(`{"tenant_id":"tenant-a","tenant_bound":true}`), backend.FSEXT_PRIVATE_BLOB, true))
		forged := symmetricTenantAttrs("tenant-file-key-2", "tenant-a")
		_, err = b.GenerateSymmetricKey(ctx, forged)
		require.NoError(t, err)
		require.NoError(t, storage.DeleteKey(ctx, b.config.KeyStorage, vaultName(forged)))
		require.ErrorIs(t, b.Save(forged, []byte(`{"note":"no binding"}`), backend.FSEXT_PRIVATE_BLOB, true), ErrKeyTenantMismatch)
	})
}
