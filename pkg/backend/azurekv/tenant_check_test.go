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
	"encoding/base64"
	"errors"
	"net/http"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// tenantCheckBackend returns a backend on a mock vault and a mock secrets
// client, for the owner-tag tests (go-xkms#3292).
func tenantCheckBackend(t *testing.T) (*Backend, *MockKeyVaultClient, *MockSecretsClient) {
	t.Helper()
	mock := NewMockKeyVaultClient()
	secrets := NewMockSecretsClient()
	b, err := NewBackendWithClients(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, mock, secrets)
	if err != nil {
		t.Fatalf("NewBackendWithClients() error = %v", err)
	}
	return b, mock, secrets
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

// useKey runs every use of attrs' key and returns the first that fails.
func useKey(b *Backend, attrs *types.KeyAttributes) (string, error) {
	ctx := context.Background()
	digest := sha256.Sum256([]byte("tenant check"))
	if _, err := b.GetKey(ctx, attrs); err != nil {
		return "GetKey", err
	}
	if _, err := b.Get(attrs, backend.FSEXT_PUBLIC_PEM); err != nil {
		return "Get(public)", err
	}
	if _, err := b.Signer(ctx, attrs); err != nil {
		return "Signer", err
	}
	sig, err := b.Sign(attrs, digest[:])
	if err != nil {
		return "Sign", err
	}
	if err := b.Verify(attrs, digest[:], sig); err != nil {
		return "Verify", err
	}
	if _, err := b.Decrypter(ctx, attrs); err != nil {
		return "Decrypter", err
	}
	if err := b.RotateKey(ctx, attrs); err != nil {
		return "RotateKey", err
	}
	return "", nil
}

// refusedEverywhere checks that every use of attrs' key, delete included,
// is refused with ErrKeyTenantMismatch.
func refusedEverywhere(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
	t.Helper()
	ctx := context.Background()
	digest := sha256.Sum256([]byte("tenant check"))
	calls := map[string]func() error{
		"GetKey":      func() error { _, err := b.GetKey(ctx, attrs); return err },
		"Get(public)": func() error { _, err := b.Get(attrs, backend.FSEXT_PUBLIC_PEM); return err },
		"Signer":      func() error { _, err := b.Signer(ctx, attrs); return err },
		"Sign":        func() error { _, err := b.Sign(attrs, digest[:]); return err },
		"Verify":      func() error { return b.Verify(attrs, digest[:], []byte("sig")) },
		"Decrypter":   func() error { _, err := b.Decrypter(ctx, attrs); return err },
		"RotateKey":   func() error { return b.RotateKey(ctx, attrs) },
		"DeleteKey":   func() error { return b.DeleteKey(ctx, attrs) },
		"Delete":      func() error { return b.Delete(attrs) },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, ErrKeyTenantMismatch) {
			t.Errorf("%s(%q) by tenant %q error = %v, want ErrKeyTenantMismatch", name, attrs.CN, attrs.TenantID, err)
		}
	}
}

// keyInVault reports whether the mock vault holds a key named name.
func keyInVault(t *testing.T, mock *MockKeyVaultClient, name string) bool {
	t.Helper()
	resp, err := mock.GetKey(context.Background(), name, "", nil)
	found, err := vaultKeyFound(name, resp, err)
	if err != nil {
		t.Fatalf("GetKey(%q) error = %v", name, err)
	}
	return found
}

// plantKey creates a key named name in the mock vault directly, with tags,
// as a writer outside this backend would.
func plantKey(t *testing.T, mock *MockKeyVaultClient, name string, tags map[string]*string) {
	t.Helper()
	kty, size := azkeys.KeyTypeRSA, int32(2048)
	if _, err := mock.CreateKey(context.Background(), name, azkeys.CreateKeyParameters{Kty: &kty, KeySize: &size, Tags: tags}, nil); err != nil {
		t.Fatalf("CreateKey(%q) error = %v", name, err)
	}
}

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

// TestOwner_KeyCarriesTheOwner: a key is created under the name with its
// owner hash and the owner tags; only the owner reaches it, and the owner's
// delete removes it.
func TestOwner_KeyCarriesTheOwner(t *testing.T) {
	b, mock, _ := tenantCheckBackend(t)
	owner := tenantAttrs("a-key", "tenant-a")
	if _, err := b.CreateKey(owner); err != nil {
		t.Fatalf("CreateKey(tenant-a) error = %v", err)
	}
	name := vaultName(owner)
	resp, err := mock.GetKey(context.Background(), name, "", nil)
	if err != nil {
		t.Fatalf("GetKey(%q) error = %v", name, err)
	}
	if err := checkOwnerTags("key", name, resp.Tags, owner); err != nil {
		t.Fatalf("created key tags: %v", err)
	}
	if keyInVault(t, mock, "a-key") {
		t.Fatal("the key was created under its bare CN")
	}

	for _, caller := range []string{"tenant-b", ""} {
		if _, err := b.Signer(context.Background(), tenantAttrs("a-key", caller)); !errors.Is(err, backend.ErrKeyNotFound) {
			t.Errorf("Signer by %q error = %v, want ErrKeyNotFound", caller, err)
		}
		if err := b.Delete(tenantAttrs("a-key", caller)); err != nil {
			t.Errorf("Delete by %q error = %v", caller, err)
		}
	}
	if !keyInVault(t, mock, name) {
		t.Fatal("another tenant's Delete removed the key")
	}

	if path, err := useKey(b, owner); err != nil {
		t.Fatalf("%s by the owner error = %v", path, err)
	}
	if err := b.DeleteKey(context.Background(), owner); err != nil {
		t.Fatalf("DeleteKey by the owner error = %v", err)
	}
	if keyInVault(t, mock, name) {
		t.Error("the owner's DeleteKey left the key in the vault")
	}
}

// TestOwner_ForeignKeyOfTheName: a key under the caller's own name whose
// tags name another tenant, or carry no owner, is refused for every use;
// so is an untagged key under the bare CN, for every caller.
func TestOwner_ForeignKeyOfTheName(t *testing.T) {
	b, mock, _ := tenantCheckBackend(t)
	a := tenantAttrs("k", "tenant-a")
	plantKey(t, mock, vaultName(a), withOwnerTags(nil, "tenant-b"))
	refusedEverywhere(t, b, a)
	if !keyInVault(t, mock, vaultName(a)) {
		t.Fatal("a refused Delete removed the key")
	}

	b2, mock2, _ := tenantCheckBackend(t)
	plantKey(t, mock2, "bare", nil)
	for _, caller := range []string{"tenant-a", ""} {
		refusedEverywhere(t, b2, tenantAttrs("bare", caller))
	}
}

// TestOwner_ForeignSecretOfTheName: a secret under the caller's own name
// that names another tenant, or no owner, is never read or deleted.
func TestOwner_ForeignSecretOfTheName(t *testing.T) {
	ctx := context.Background()
	for _, tags := range []map[string]*string{withOwnerTags(nil, "tenant-b"), nil} {
		b, _, secrets := tenantCheckBackend(t)
		attrs := symmetricTenantAttrs("sym", "tenant-a")
		value := base64.StdEncoding.EncodeToString(make([]byte, 32))
		secrets.SetSecretValue(vaultName(attrs), &value)
		secrets.SetSecretTags(vaultName(attrs), tags)

		if _, err := b.GetSymmetricKey(ctx, attrs); !errors.Is(err, ErrKeyTenantMismatch) {
			t.Errorf("GetSymmetricKey error = %v, want ErrKeyTenantMismatch", err)
		}
		if err := b.Delete(attrs); !errors.Is(err, ErrKeyTenantMismatch) {
			t.Errorf("Delete error = %v, want ErrKeyTenantMismatch", err)
		}
		if _, err := secrets.GetSecret(ctx, vaultName(attrs), "", nil); err != nil {
			t.Errorf("the foreign secret was deleted: %v", err)
		}
		// A secret without any go-xkms tag is not adopted; one of another
		// tenant's is an existing name (go-xkms#3292).
		want := ErrKeyAlreadyExists
		if tags == nil {
			want = ErrKeyNotAdopted
		}
		if _, err := b.GenerateSymmetricKey(ctx, attrs); !errors.Is(err, want) {
			t.Errorf("GenerateSymmetricKey over it error = %v, want %v", err, want)
		}
	}
}

// TestOwner_TwoWriters: create is create-only, for keys, imports and
// secrets; two tenants of one CN get two objects.
func TestOwner_TwoWriters(t *testing.T) {
	ctx := context.Background()
	b, mock, secrets := tenantCheckBackend(t)

	a := tenantAttrs("shared", "tenant-a")
	if _, err := b.CreateKey(a); err != nil {
		t.Fatalf("CreateKey error = %v", err)
	}
	if _, err := b.CreateKey(a); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Errorf("second CreateKey error = %v, want ErrKeyAlreadyExists", err)
	}
	if n := mock.CreateKeyCallCount(vaultName(a)); n != 1 {
		t.Errorf("CreateKey reached the vault %d times, want 1", n)
	}
	if err := b.ImportKey(ctx, a, wrapForImport(t, b, a)); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Errorf("ImportKey over the key error = %v, want ErrKeyAlreadyExists", err)
	}
	other := tenantAttrs("shared", "tenant-b")
	if _, err := b.CreateKey(other); err != nil {
		t.Fatalf("CreateKey(tenant-b, same CN) error = %v", err)
	}
	if path, err := useKey(b, other); err != nil {
		t.Errorf("%s by tenant-b error = %v", path, err)
	}

	imported := tenantAttrs("imported", "tenant-a")
	if err := b.ImportKey(ctx, imported, wrapForImport(t, b, imported)); err != nil {
		t.Fatalf("ImportKey error = %v", err)
	}
	if name, params := mock.LastImportKey(); name != vaultName(imported) || checkOwnerTags("key", name, params.Tags, imported) != nil {
		t.Errorf("ImportKey sent name %q tags %v, want %q with the owner tags", name, params.Tags, vaultName(imported))
	}
	if err := b.ImportKey(ctx, imported, wrapForImport(t, b, imported)); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Errorf("second ImportKey error = %v, want ErrKeyAlreadyExists", err)
	}

	sym := symmetricTenantAttrs("sym", "tenant-a")
	if _, err := b.GenerateSymmetricKey(ctx, sym); err != nil {
		t.Fatalf("GenerateSymmetricKey error = %v", err)
	}
	if _, err := b.GenerateSymmetricKey(ctx, sym); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Errorf("second GenerateSymmetricKey error = %v, want ErrKeyAlreadyExists", err)
	}
	if n := secrets.SetSecretCallCount(); n != 1 {
		t.Errorf("SetSecret called %d times, want 1", n)
	}
	if _, err := b.GetSymmetricKey(ctx, sym); err != nil {
		t.Errorf("GetSymmetricKey by the owner error = %v", err)
	}
}

// TestOwner_FailureAfterCreate: the owner is on the key from the create
// call, so a key whose record was never written is still the creator's.
func TestOwner_FailureAfterCreate(t *testing.T) {
	ctx := context.Background()
	b, mock, _ := tenantCheckBackend(t)
	owner := tenantAttrs("half", "tenant-a")
	if _, err := b.CreateKey(owner); err != nil {
		t.Fatalf("CreateKey error = %v", err)
	}
	// The record write is what fails after the create call.
	if err := storage.DeleteKey(ctx, b.config.KeyStorage, vaultName(owner)); err != nil {
		t.Fatalf("DeleteKey(record) error = %v", err)
	}
	if _, err := b.Signer(ctx, owner); err != nil {
		t.Errorf("Signer by the owner error = %v", err)
	}
	if _, err := b.CreateKey(owner); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Errorf("CreateKey again error = %v, want ErrKeyAlreadyExists", err)
	}
	// Even under the other tenant's own name, the key refuses it.
	other := tenantAttrs("half", "tenant-b")
	resp, _ := mock.GetKey(ctx, vaultName(owner), "", nil)
	plantKey(t, mock, vaultName(other), resp.Tags)
	refusedEverywhere(t, b, other)
}

// TestOwner_DeleteSecretBackedKey: Delete removes the secret that holds a
// symmetric key, and its record.
func TestOwner_DeleteSecretBackedKey(t *testing.T) {
	ctx := context.Background()
	b, _, secrets := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("sym", "tenant-a")
	if _, err := b.GenerateSymmetricKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateSymmetricKey error = %v", err)
	}
	if err := b.Delete(attrs); err != nil {
		t.Fatalf("Delete error = %v", err)
	}
	_, err := secrets.GetSecret(ctx, vaultName(attrs), "", nil)
	var respErr *azcore.ResponseError
	if !errors.As(err, &respErr) || respErr.StatusCode != http.StatusNotFound {
		t.Errorf("GetSecret after Delete error = %v, want 404", err)
	}
	if ok, _ := storage.KeyExists(ctx, b.config.KeyStorage, vaultName(attrs)); ok {
		t.Error("Delete left the record")
	}
	if _, err := b.GetSymmetricKey(ctx, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("GetSymmetricKey after Delete error = %v, want ErrKeyNotFound", err)
	}
}

// TestOwner_Adopt: AdoptKey writes the named tenant's tags on an untagged
// key, and refuses a key that already carries a tag of ours.
func TestOwner_Adopt(t *testing.T) {
	ctx := context.Background()
	b, mock, _ := tenantCheckBackend(t)
	plantKey(t, mock, "external", nil)
	owner := tenantAttrs("external", "tenant-a")
	if err := b.AdoptKey(ctx, owner, nil); err != nil {
		t.Fatalf("AdoptKey error = %v", err)
	}
	if path, err := useKey(b, owner); err != nil {
		t.Errorf("%s by the adopting tenant error = %v", path, err)
	}
	refusedEverywhere(t, b, tenantAttrs("external", "tenant-b"))
	for _, caller := range []string{"", "tenant-b"} {
		if err := b.AdoptKey(ctx, tenantAttrs("external", caller), nil); !errors.Is(err, ErrKeyTenantMismatch) {
			t.Errorf("AdoptKey of a tagged key for %q error = %v, want ErrKeyTenantMismatch", caller, err)
		}
	}
	if _, err := b.CreateKey(tenantAttrs("made", "tenant-a")); err != nil {
		t.Fatalf("CreateKey error = %v", err)
	}
	plain := tenantAttrs(vaultName(tenantAttrs("made", "tenant-a")), "")
	if err := b.AdoptKey(ctx, plain, nil); !errors.Is(err, ErrKeyTenantMismatch) {
		t.Errorf("AdoptKey of a created key error = %v, want ErrKeyTenantMismatch", err)
	}
}

// TestOwner_RotationKeepsTheTag: the new version carries the owner tags.
func TestOwner_RotationKeepsTheTag(t *testing.T) {
	ctx := context.Background()
	b, mock, _ := tenantCheckBackend(t)
	owner := tenantAttrs("rotated", "tenant-a")
	if _, err := b.CreateKey(owner); err != nil {
		t.Fatalf("CreateKey error = %v", err)
	}
	if err := b.RotateKey(ctx, owner); err != nil {
		t.Fatalf("RotateKey error = %v", err)
	}
	resp, err := mock.GetKey(ctx, vaultName(owner), "", nil)
	if err != nil {
		t.Fatalf("GetKey error = %v", err)
	}
	if err := checkOwnerTags("key", vaultName(owner), resp.Tags, owner); err != nil {
		t.Errorf("rotated key tags: %v", err)
	}
	if _, err := b.Signer(ctx, owner); err != nil {
		t.Errorf("Signer after rotation error = %v", err)
	}
	refusedEverywhere(t, b, tenantAttrs(vaultName(owner), "tenant-b"))
}
