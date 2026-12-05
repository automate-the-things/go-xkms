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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Two tenants, and the system tenant, each hold a key under the same key ID:
// each is its own Key Vault key, and the listing reports each under its own
// tenant and the shared key ID.
func TestListKeys_KeepsEachTenantsKey(t *testing.T) {
	b, err := NewBackendWithClient(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, NewMockKeyVaultClient())
	require.NoError(t, err)

	tenants := []string{"tenant-a", "tenant-b", ""}
	pubs := map[string]any{}
	for _, tenant := range tenants {
		attrs := &types.KeyAttributes{
			CN:           "release-signing",
			TenantID:     tenant,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_AZUREKV,
			KeyAlgorithm: x509.ECDSA,
		}
		_, err := b.CreateKey(attrs)
		require.NoError(t, err, "tenant %q", tenant)
		signer, err := b.Signer(context.Background(), attrs)
		require.NoError(t, err, "tenant %q", tenant)
		pubs[tenant] = signer.Public()
	}

	listed, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	var got []string
	for _, ka := range listed {
		assert.Equal(t, "release-signing", ka.CN)
		got = append(got, ka.TenantID)
	}
	assert.ElementsMatch(t, tenants, got)

	// Each tenant's attributes still reach its own key, not the last one
	// created under the shared key ID.
	for _, tenant := range tenants {
		signer, err := b.Signer(context.Background(), &types.KeyAttributes{
			CN: "release-signing", TenantID: tenant, KeyType: backend.KEY_TYPE_SIGNING,
			StoreType: backend.STORE_AZUREKV, KeyAlgorithm: x509.ECDSA,
		})
		require.NoError(t, err, "tenant %q", tenant)
		assert.Equal(t, pubs[tenant], signer.Public(), "tenant %q", tenant)
	}
	assert.NotEqual(t, pubs["tenant-a"], pubs["tenant-b"])
}
