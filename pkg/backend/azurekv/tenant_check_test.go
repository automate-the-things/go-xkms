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
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// tenantCheckBackend returns a backend on a mock vault whose
// Config.LegacyTenantKeys is legacy, with a mock secrets client for
// symmetric keys.
func tenantCheckBackend(t *testing.T, legacy map[string]string) (*Backend, *MockKeyVaultClient) {
	t.Helper()
	mock := NewMockKeyVaultClient()
	b, err := NewBackendWithClients(&Config{
		VaultURL:         "https://test-vault.vault.azure.net/",
		KeyStorage:       storage.New(),
		CertStorage:      storage.New(),
		LegacyTenantKeys: legacy,
	}, mock, NewMockSecretsClient())
	if err != nil {
		t.Fatalf("NewBackendWithClients() error = %v", err)
	}
	return b, mock
}

func symmetricTenantAttrs(cn, tenant string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:                 cn,
		TenantID:           tenant,
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_AZUREKV,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
}

func tenantAttrs(cn, tenant string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:           cn,
		TenantID:     tenant,
		KeyType:      backend.KEY_TYPE_SIGNING,
		StoreType:    backend.STORE_AZUREKV,
		KeyAlgorithm: x509.RSA,
	}
}

// useKey runs every get, sign, decrypt and rotate path on attrs and returns
// the first error, naming the path.
func useKey(b *Backend, attrs *types.KeyAttributes) (string, error) {
	ctx := context.Background()
	digest := sha256.Sum256([]byte("tenant check"))
	if _, err := b.GetKey(ctx, attrs); err != nil {
		return "GetKey", err
	}
	if _, err := b.Get(attrs, backend.FSEXT_PUBLIC_PEM); err != nil {
		return "Get(public)", err
	}
	if _, err := b.Get(attrs, backend.FSEXT_PRIVATE_BLOB); err != nil {
		return "Get(blob)", err
	}
	if _, err := b.Signer(ctx, attrs); err != nil {
		return "Signer", err
	}
	if _, err := b.Sign(attrs, digest[:]); err != nil {
		return "Sign", err
	}
	if _, err := b.Decrypter(ctx, attrs); err != nil {
		return "Decrypter", err
	}
	if err := b.RotateKey(ctx, attrs); err != nil {
		return "RotateKey", err
	}
	return "", nil
}

// refusedEverywhere checks that every get, sign, decrypt, rotate and delete
// path refuses attrs with ErrKeyTenantMismatch, and that the key survives.
func refusedEverywhere(t *testing.T, b *Backend, mock *MockKeyVaultClient, attrs *types.KeyAttributes) {
	t.Helper()
	ctx := context.Background()
	digest := sha256.Sum256([]byte("tenant check"))
	calls := map[string]func() error{
		"GetKey":      func() error { _, err := b.GetKey(ctx, attrs); return err },
		"Get(public)": func() error { _, err := b.Get(attrs, backend.FSEXT_PUBLIC_PEM); return err },
		"Get(blob)":   func() error { _, err := b.Get(attrs, backend.FSEXT_PRIVATE_BLOB); return err },
		"Signer":      func() error { _, err := b.Signer(ctx, attrs); return err },
		"Sign":        func() error { _, err := b.Sign(attrs, digest[:]); return err },
		"Decrypter":   func() error { _, err := b.Decrypter(ctx, attrs); return err },
		"RotateKey":   func() error { return b.RotateKey(ctx, attrs) },
		"DeleteKey":   func() error { return b.DeleteKey(ctx, attrs) },
		"Delete":      func() error { return b.Delete(attrs) },
	}
	for name, call := range calls {
		if name == "GetKey" || name == "Get(blob)" {
			// A key with no metadata record is not found by these paths,
			// for every caller, before any tenant is checked.
			if ok, _ := storage.KeyExists(ctx, b.config.KeyStorage, attrs.CN); !ok {
				continue
			}
		}
		if err := call(); !errors.Is(err, ErrKeyTenantMismatch) {
			t.Errorf("%s(%q) by tenant %q error = %v, want ErrKeyTenantMismatch", name, attrs.CN, attrs.TenantID, err)
		}
	}
	if inVault, err := b.vaultHasKey(ctx, attrs.CN); err != nil || !inVault {
		t.Errorf("key %q was deleted by tenant %q", attrs.CN, attrs.TenantID)
	}
}

// TestTenantCheck_AnotherTenantIsRefused: a key is used only by the tenant
// it is bound to (go-xkms#3322). Another tenant and the system tenant are
// refused on get, sign, decrypt, rotate and delete; the owner succeeds.
func TestTenantCheck_AnotherTenantIsRefused(t *testing.T) {
	b, mock := tenantCheckBackend(t, nil)
	if _, err := b.CreateKey(tenantAttrs("a-key", "tenant-a")); err != nil {
		t.Fatalf("CreateKey(tenant-a) error = %v", err)
	}

	for _, caller := range []string{"tenant-b", ""} {
		refusedEverywhere(t, b, mock, tenantAttrs("a-key", caller))
	}

	owner := tenantAttrs("a-key", "tenant-a")
	if path, err := useKey(b, owner); err != nil {
		t.Fatalf("%s by the owner error = %v", path, err)
	}
	if err := b.DeleteKey(context.Background(), owner); err != nil {
		t.Fatalf("DeleteKey by the owner error = %v", err)
	}
	if inVault, err := b.vaultHasKey(context.Background(), "a-key"); err != nil || inVault {
		t.Error("the owner's DeleteKey left the key in the vault")
	}
}

// TestTenantCheck_SystemKey: a key the system tenant created is the system
// tenant's alone.
func TestTenantCheck_SystemKey(t *testing.T) {
	b, mock := tenantCheckBackend(t, nil)
	if _, err := b.CreateKey(tenantAttrs("op-key", "")); err != nil {
		t.Fatalf("CreateKey(system) error = %v", err)
	}
	refusedEverywhere(t, b, mock, tenantAttrs("op-key", "tenant-b"))
	if path, err := useKey(b, tenantAttrs("op-key", "")); err != nil {
		t.Fatalf("%s by the system tenant error = %v", path, err)
	}
	if err := b.Delete(tenantAttrs("op-key", "")); err != nil {
		t.Fatalf("Delete by the system tenant error = %v", err)
	}
}

// createOutsideXKMS creates a vault key with no metadata record, as a key
// created outside xkms has.
func createOutsideXKMS(t *testing.T, b *Backend, mock *MockKeyVaultClient, cn string) {
	t.Helper()
	params, err := b.getKeyParameters(tenantAttrs(cn, ""))
	if err != nil {
		t.Fatalf("getKeyParameters() error = %v", err)
	}
	if _, err := mock.CreateKey(context.Background(), cn, params, nil); err != nil {
		t.Fatalf("mock CreateKey(%s) error = %v", cn, err)
	}
}

// TestTenantCheck_KeyWithNoRecord: a vault key with no metadata record is
// the system tenant's; a tenant is refused unless Config.LegacyTenantKeys
// assigns the key to it, and then the system tenant keeps its access.
func TestTenantCheck_KeyWithNoRecord(t *testing.T) {
	b, mock := tenantCheckBackend(t, map[string]string{"assigned": "tenant-a"})
	createOutsideXKMS(t, b, mock, "outside")
	createOutsideXKMS(t, b, mock, "assigned")
	ctx := context.Background()

	refusedEverywhere(t, b, mock, tenantAttrs("outside", "tenant-a"))
	// A symmetric key of the name would bind the vault key's name to the
	// caller: the generate is refused and writes no record.
	for _, attrs := range []*types.KeyAttributes{symmetricTenantAttrs("outside", "tenant-b"), symmetricTenantAttrs("assigned", "tenant-b")} {
		if _, err := b.GenerateSymmetricKey(ctx, attrs); !errors.Is(err, ErrKeyAlreadyExists) {
			t.Errorf("GenerateSymmetricKey(%s) by %q error = %v, want ErrKeyAlreadyExists", attrs.CN, attrs.TenantID, err)
		}
		if ok, _ := storage.KeyExists(ctx, b.config.KeyStorage, attrs.CN); ok {
			t.Errorf("refused GenerateSymmetricKey(%s) by %q wrote a metadata record", attrs.CN, attrs.TenantID)
		}
	}
	if _, err := b.Signer(ctx, tenantAttrs("outside", "")); err != nil {
		t.Errorf("Signer(outside) by the system tenant error = %v", err)
	}

	refusedEverywhere(t, b, mock, tenantAttrs("assigned", "tenant-b"))
	for _, caller := range []string{"tenant-a", ""} {
		if _, err := b.Signer(ctx, tenantAttrs("assigned", caller)); err != nil {
			t.Errorf("Signer(assigned) by %q error = %v", caller, err)
		}
		if _, err := b.Get(tenantAttrs("assigned", caller), backend.FSEXT_PUBLIC_PEM); err != nil {
			t.Errorf("Get(assigned, public) by %q error = %v", caller, err)
		}
	}
	if err := b.DeleteKey(ctx, tenantAttrs("assigned", "tenant-a")); err != nil {
		t.Errorf("DeleteKey(assigned) by tenant-a error = %v", err)
	}
	if err := b.DeleteKey(ctx, tenantAttrs("outside", "")); err != nil {
		t.Errorf("DeleteKey(outside) by the system tenant error = %v", err)
	}
}

// TestTenantCheck_RecordBeforeTenantBinding: a metadata record written
// before keys were bound to their tenant (no tenant_bound) names no tenant:
// it is the system tenant's unless Config.LegacyTenantKeys assigns it.
func TestTenantCheck_RecordBeforeTenantBinding(t *testing.T) {
	b, mock := tenantCheckBackend(t, map[string]string{"old-a": "tenant-a"})
	ctx := context.Background()
	for _, cn := range []string{"old-a", "old-op"} {
		createOutsideXKMS(t, b, mock, cn)
		record, _ := json.Marshal(map[string]interface{}{"cn": cn, "algorithm": "RSA", "key_type": "SIGNING"})
		if err := storage.SaveKey(ctx, b.config.KeyStorage, cn, record); err != nil {
			t.Fatalf("SaveKey(%s) error = %v", cn, err)
		}
	}

	refusedEverywhere(t, b, mock, tenantAttrs("old-op", "tenant-a"))
	refusedEverywhere(t, b, mock, tenantAttrs("old-a", "tenant-b"))
	for _, caller := range []string{"tenant-a", ""} {
		if path, err := useKey(b, tenantAttrs("old-a", caller)); err != nil {
			t.Errorf("%s(old-a) by %q error = %v", path, caller, err)
		}
	}
	if path, err := useKey(b, tenantAttrs("old-op", "")); err != nil {
		t.Errorf("%s(old-op) by the system tenant error = %v", path, err)
	}
}

// wrapForImport runs GetImportParameters and WrapKey for a fresh RSA key.
func wrapForImport(t *testing.T, b *Backend, attrs *types.KeyAttributes) *backend.WrappedKeyMaterial {
	t.Helper()
	ctx := context.Background()
	params, err := b.GetImportParameters(ctx, attrs, backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256)
	if err != nil {
		t.Fatalf("GetImportParameters() error = %v", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey() error = %v", err)
	}
	wrapped, err := b.WrapKey(ctx, der, params)
	if err != nil {
		t.Fatalf("WrapKey() error = %v", err)
	}
	return wrapped
}

// TestTenantCheck_Import: a tenant never imports into a name another tenant
// owns, nor into a vault key with no metadata record (created outside
// xkms), which is the system tenant's or the tenant Config.LegacyTenantKeys
// assigns it to. The refused import never reaches the vault.
func TestTenantCheck_Import(t *testing.T) {
	b, mock := tenantCheckBackend(t, map[string]string{"assigned": "tenant-a"})
	ctx := context.Background()

	owned := tenantAttrs("imported", "tenant-a")
	if err := b.ImportKey(ctx, owned, wrapForImport(t, b, owned)); err != nil {
		t.Fatalf("ImportKey(tenant-a, new name) error = %v", err)
	}
	createOutsideXKMS(t, b, mock, "outside")
	createOutsideXKMS(t, b, mock, "assigned")

	refused := []*types.KeyAttributes{
		tenantAttrs("imported", "tenant-b"),
		tenantAttrs("imported", ""),
		tenantAttrs("outside", "tenant-a"),
		tenantAttrs("assigned", "tenant-b"),
	}
	for _, attrs := range refused {
		wrapped := wrapForImport(t, b, attrs)
		before, _ := mock.LastImportKey()
		if err := b.ImportKey(ctx, attrs, wrapped); !errors.Is(err, ErrKeyAlreadyExists) {
			t.Errorf("ImportKey(%s) by %q error = %v, want ErrKeyAlreadyExists", attrs.CN, attrs.TenantID, err)
		}
		if after, _ := mock.LastImportKey(); after != before {
			t.Errorf("refused ImportKey(%s) by %q reached the vault", attrs.CN, attrs.TenantID)
		}
	}

	// The system tenant, and the tenant a key is assigned to, pass the
	// tenant check: the import reaches the vault (whose mock refuses a
	// second key of the name with its own error).
	allowed := []*types.KeyAttributes{
		tenantAttrs("outside", ""),
		tenantAttrs("assigned", "tenant-a"),
		tenantAttrs("assigned", ""),
	}
	for _, attrs := range allowed {
		err := b.ImportKey(ctx, attrs, wrapForImport(t, b, attrs))
		if errors.Is(err, ErrKeyAlreadyExists) || errors.Is(err, ErrKeyTenantMismatch) {
			t.Errorf("ImportKey(%s) by %q error = %v, want the tenant check passed", attrs.CN, attrs.TenantID, err)
		}
		if name, _ := mock.LastImportKey(); name != attrs.CN {
			t.Errorf("ImportKey(%s) by %q never reached the vault", attrs.CN, attrs.TenantID)
		}
	}
}

// TestTenantCheck_LegacyTenantKeysValidated: Config.Validate refuses a
// LegacyTenantKeys entry that names no key or no tenant.
func TestTenantCheck_LegacyTenantKeysValidated(t *testing.T) {
	for _, m := range []map[string]string{{"": "tenant-a"}, {"key": ""}} {
		_, err := NewBackendWithClient(&Config{
			VaultURL:         "https://test-vault.vault.azure.net/",
			KeyStorage:       storage.New(),
			CertStorage:      storage.New(),
			LegacyTenantKeys: m,
		}, NewMockKeyVaultClient())
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("NewBackendWithClient(LegacyTenantKeys %q) error = %v, want ErrInvalidConfig", m, err)
		}
	}
}
