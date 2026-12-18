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
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// TestGenerateSymmetricKey_KeysOnlyRefusesTheSecretWrite: a backend over an
// injected keys client alone cannot check the secret namespace, so it never
// writes a secret (go-xkms#3292).
func TestGenerateSymmetricKey_KeysOnlyRefusesTheSecretWrite(t *testing.T) {
	b, err := NewBackendWithClient(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, NewMockKeyVaultClient())
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}
	attrs := symmetricTenantAttrs("keys-only", "tenant-a")
	if _, err := b.GenerateSymmetricKey(context.Background(), attrs); !errors.Is(err, ErrUnsupportedOperation) {
		t.Fatalf("GenerateSymmetricKey() on a keys-only backend error = %v, want ErrUnsupportedOperation", err)
	}
	if b.secretsClient != nil {
		t.Fatal("a secrets client was built to write an unchecked secret")
	}
	if _, err := storage.GetKey(context.Background(), b.config.KeyStorage, vaultName(attrs)); err == nil {
		t.Fatal("a refused create left a metadata record")
	}
}
