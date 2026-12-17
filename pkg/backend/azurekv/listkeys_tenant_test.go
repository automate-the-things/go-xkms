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
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestListKeys_ReportsTheTenantEachKeyWasCreatedFor: the tenant-scoped view
// of a backend (xkms.TenantScopedBackend) keeps only the keys whose TenantID
// is the caller's, so ListKeys must report the tenant a key was created for.
// Without it every Azure Key Vault key was invisible to every tenant, and a
// tenant's repository signing key bound to an existing key never resolved.
func TestListKeys_ReportsTheTenantEachKeyWasCreatedFor(t *testing.T) {
	b, err := NewBackendWithClient(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, NewMockKeyVaultClient())
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}

	want := map[string]string{"tenant-a-signer": "tenant-a", "tenant-b-signer": "tenant-b"}
	for cn, tenant := range want {
		attrs := &types.KeyAttributes{
			CN:           cn,
			TenantID:     tenant,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_AZUREKV,
			KeyAlgorithm: x509.RSA,
		}
		if _, err := b.CreateKey(attrs); err != nil {
			t.Fatalf("CreateKey(%s) error = %v", cn, err)
		}
	}

	listed, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	got := map[string]string{}
	for _, ka := range listed {
		got[ka.CN] = ka.TenantID
	}
	for cn, tenant := range want {
		if got[cn] != tenant {
			t.Errorf("ListKeys reported %q under tenant %q, want %q", cn, got[cn], tenant)
		}
	}
}


// TestCreateKey_RefusesANameAnotherTenantOwns: Azure Key Vault has one
// namespace of key names per vault, so a create of a name another tenant's
// key already has must be refused, never answered with that tenant's key
// (go-xkms#3292). The operator (no tenant) is refused the same way, and a
// tenant cannot take over a key whose record names no tenant.
func TestCreateKey_RefusesANameAnotherTenantOwns(t *testing.T) {
	b, err := NewBackendWithClient(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, NewMockKeyVaultClient())
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}
	attrs := func(cn, tenant string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:           cn,
			TenantID:     tenant,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_AZUREKV,
			KeyAlgorithm: x509.RSA,
		}
	}

	ownerID, err := b.CreateKey(attrs("shared", "tenant-a"))
	if err != nil {
		t.Fatalf("CreateKey(tenant-a) error = %v", err)
	}
	if again, err := b.CreateKey(attrs("shared", "tenant-a")); err != nil || again != ownerID {
		t.Fatalf("CreateKey(tenant-a) again = %q, %v; want its own key %q", again, err, ownerID)
	}
	for _, caller := range []string{"tenant-b", ""} {
		if id, err := b.CreateKey(attrs("shared", caller)); !errors.Is(err, ErrKeyAlreadyExists) || id != "" {
			t.Errorf("CreateKey(%q) of tenant-a's key = %q, %v; want ErrKeyAlreadyExists and no key", caller, id, err)
		}
		if id, err := b.CreateSecretKey(attrs("shared", caller), 32); !errors.Is(err, ErrKeyAlreadyExists) || id != "" {
			t.Errorf("CreateSecretKey(%q) of tenant-a's key = %q, %v; want ErrKeyAlreadyExists and no key", caller, id, err)
		}
	}

	if _, err := b.CreateKey(attrs("operator-key", "")); err != nil {
		t.Fatalf("CreateKey(operator) error = %v", err)
	}
	if id, err := b.CreateKey(attrs("operator-key", "tenant-b")); !errors.Is(err, ErrKeyAlreadyExists) || id != "" {
		t.Errorf("CreateKey(tenant-b) of the operator's key = %q, %v; want ErrKeyAlreadyExists and no key", id, err)
	}

	listed, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	for _, ka := range listed {
		if ka.CN == "shared" && ka.TenantID != "tenant-a" {
			t.Errorf("after the refused creates, ListKeys reports %q under tenant %q, want tenant-a", ka.CN, ka.TenantID)
		}
	}
}
