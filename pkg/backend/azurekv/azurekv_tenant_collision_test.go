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
	"crypto/x509"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestCreateKey_CrossTenantNameCollisionRefused proves a second tenant
// creating a key under a name another tenant's vault key already holds is
// refused, rather than handed the first tenant's key as its own, while the
// owner's repeated create stays idempotent.
func TestCreateKey_CrossTenantNameCollisionRefused(t *testing.T) {
	b, err := NewBackendWithClient(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, NewMockKeyVaultClient())
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}
	attrsFor := func(tenant string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:           "shared-name",
			TenantID:     tenant,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_AZUREKV,
			KeyAlgorithm: x509.RSA,
		}
	}

	ownerID, err := b.CreateKey(attrsFor("tenant-a"))
	if err != nil {
		t.Fatalf("CreateKey(tenant-a) error = %v", err)
	}

	otherID, err := b.CreateKey(attrsFor("tenant-b"))
	if !errors.Is(err, backend.ErrKeyAlreadyExists) {
		t.Fatalf("CreateKey(tenant-b) = %q, %v; want backend.ErrKeyAlreadyExists", otherID, err)
	}
	if otherID != "" {
		t.Fatalf("CreateKey(tenant-b) reported key %q; want none", otherID)
	}

	againID, err := b.CreateKey(attrsFor("tenant-a"))
	if err != nil {
		t.Fatalf("CreateKey(tenant-a) again error = %v", err)
	}
	if againID != ownerID {
		t.Fatalf("CreateKey(tenant-a) again = %q, want %q", againID, ownerID)
	}
}
