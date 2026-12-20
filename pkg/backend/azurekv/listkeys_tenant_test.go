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
	b, err := NewBackendWithClients(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, NewMockKeyVaultClient(), NewMockSecretsClient())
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

// TestCreateKey_SameNameGivesEachTenantItsOwnKey: Azure Key Vault has one
// namespace of key names per vault, so the backend names each key in the
// vault after its owner (vaultName). A create of a name another tenant (or
// the operator) already uses makes a separate key for the caller, never
// answers with the other owner's key, and a second create by the same owner
// is refused (go-xkms#3292).
func TestCreateKey_SameNameGivesEachTenantItsOwnKey(t *testing.T) {
	b, err := NewBackendWithClients(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, NewMockKeyVaultClient(), NewMockSecretsClient())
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

	owners := []string{"tenant-a", "tenant-b", ""}
	ids := map[string]string{}
	for _, owner := range owners {
		id, err := b.CreateKey(attrs("shared", owner))
		if err != nil {
			t.Fatalf("CreateKey(%q) error = %v", owner, err)
		}
		for other, otherID := range ids {
			if id == otherID {
				t.Errorf("CreateKey(%q) answered with the key of %q: %q", owner, other, id)
			}
		}
		ids[owner] = id
	}
	for _, owner := range owners {
		if again, err := b.CreateKey(attrs("shared", owner)); !errors.Is(err, ErrKeyAlreadyExists) || again != "" {
			t.Errorf("CreateKey(%q) again = %q, %v; want ErrKeyAlreadyExists, its key %q kept", owner, again, err, ids[owner])
		}
	}

	listed, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	seen := map[string]int{}
	for _, ka := range listed {
		if ka.CN == "shared" {
			seen[ka.TenantID]++
		}
	}
	for _, owner := range owners {
		if seen[owner] != 1 {
			t.Errorf("ListKeys reports %d keys named \"shared\" under tenant %q, want 1", seen[owner], owner)
		}
	}
}
