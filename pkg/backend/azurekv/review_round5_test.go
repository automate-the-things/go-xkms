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
	"errors"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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

// TestKeysOnly_RefusesWhatItCannotCheck: a backend over an injected keys
// client alone cannot look a name up in the secrets namespace. A key create,
// a secret-key create, an import and a metadata read each need that lookup,
// so each is refused with ErrUnsupportedOperation before anything is written
// or read, never run as if no secret held the name (go-xkms#3292).
func TestKeysOnly_RefusesWhatItCannotCheck(t *testing.T) {
	ctx := context.Background()
	mock := NewMockKeyVaultClient()
	b, err := NewBackendWithClient(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, mock)
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}
	key := tenantAttrs("keys-only-key", "tenant-a")
	if _, err := b.CreateKey(key); !errors.Is(err, ErrUnsupportedOperation) {
		t.Errorf("CreateKey() on a keys-only backend error = %v, want ErrUnsupportedOperation", err)
	}
	oct := symmetricTenantAttrs("keys-only-oct", "tenant-a")
	if _, err := b.CreateSecretKey(oct, 32); !errors.Is(err, ErrUnsupportedOperation) {
		t.Errorf("CreateSecretKey() on a keys-only backend error = %v, want ErrUnsupportedOperation", err)
	}
	imported := tenantAttrs("keys-only-import", "tenant-a")
	if err := b.ImportKey(ctx, imported, wrapForImport(t, b, imported)); !errors.Is(err, ErrUnsupportedOperation) {
		t.Errorf("ImportKey() on a keys-only backend error = %v, want ErrUnsupportedOperation", err)
	}
	for _, a := range []*types.KeyAttributes{key, oct} {
		if n := mock.CreateKeyCallCount(vaultName(a)); n != 0 {
			t.Errorf("CreateKey of %q reached the vault %d times, want 0", a.CN, n)
		}
	}
	if name, _ := mock.LastImportKey(); name != "" {
		t.Errorf("ImportKey reached the vault for %q", name)
	}
	for _, a := range []*types.KeyAttributes{key, oct, imported} {
		if _, err := storage.GetKey(ctx, b.config.KeyStorage, vaultName(a)); err == nil {
			t.Errorf("a refused write left a metadata record for %q", a.CN)
		}
	}
	if _, err := b.Get(key, backend.FSEXT_PRIVATE_BLOB); !errors.Is(err, ErrUnsupportedOperation) {
		t.Errorf("Get(metadata) on a keys-only backend error = %v, want ErrUnsupportedOperation", err)
	}
	if b.secretsClient != nil {
		t.Error("a secrets client was built for an unchecked lookup")
	}
}

// TestRotateKey_OctKeyRotatesThroughTheKeysAPI: a symmetric key held by an
// oct key in the Keys API (CreateSecretKey, or adopted) rotates through the
// Keys API with the owner tags, not through a secret lookup that finds
// nothing (go-xkms#3292).
func TestRotateKey_OctKeyRotatesThroughTheKeysAPI(t *testing.T) {
	ctx := context.Background()
	b, mock, secrets := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("oct-rotate", "tenant-a")
	if _, err := b.CreateSecretKey(attrs, 32); err != nil {
		t.Fatalf("CreateSecretKey() error = %v", err)
	}
	if err := b.RotateKey(ctx, attrs); err != nil {
		t.Fatalf("RotateKey() of an oct key error = %v", err)
	}
	if got := secrets.SetSecretCallCount(); got != 0 {
		t.Fatalf("SetSecret calls = %d, want 0", got)
	}
	resp, err := mock.GetKey(ctx, vaultName(attrs), "", nil)
	if err != nil {
		t.Fatalf("GetKey(rotated) error = %v", err)
	}
	if err := checkOwnerTags("key", vaultName(attrs), resp.Tags, attrs); err != nil {
		t.Fatalf("rotated oct key owner: %v", err)
	}
	if err := b.RotateKey(ctx, symmetricTenantAttrs("oct-rotate", "tenant-b")); err == nil {
		t.Fatal("RotateKey() of the oct key by another tenant succeeded")
	}
}

// failingAdoptionBackend is a backend whose metadata store can fail its
// writes or deletes, for an adoption stopped after its tag write.
func failingAdoptionBackend(t *testing.T) (*Backend, *MockKeyVaultClient, *MockSecretsClient, *failingStorage) {
	t.Helper()
	store := &failingStorage{Backend: storage.New()}
	mock, secrets := NewMockKeyVaultClient(), NewMockSecretsClient()
	b, err := NewBackendWithClients(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  store,
		CertStorage: storage.New(),
	}, mock, secrets)
	if err != nil {
		t.Fatalf("NewBackendWithClients() error = %v", err)
	}
	return b, mock, secrets, store
}

// TestAdopt_RetryFinishesAfterTheRecordWriteFailed: an adoption whose tag
// write landed but whose record write failed is finished by the same
// tenant's retry, on every adoption path; another tenant is still refused
// (go-xkms#3292).
func TestAdopt_RetryFinishesAfterTheRecordWriteFailed(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		plant func(*MockKeyVaultClient, *MockSecretsClient)
		attrs func(tenant string) *types.KeyAttributes
	}{
		"secret": {
			plant: func(_ *MockKeyVaultClient, secrets *MockSecretsClient) {
				value := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
				secrets.SetSecretValue("legacy", &value)
			},
			attrs: func(tenant string) *types.KeyAttributes { return symmetricTenantAttrs("legacy", tenant) },
		},
		"oct key": {
			plant: func(mock *MockKeyVaultClient, _ *MockSecretsClient) {
				kty, size := azkeys.KeyTypeOct, int32(256)
				if _, err := mock.CreateKey(ctx, "legacy", azkeys.CreateKeyParameters{Kty: &kty, KeySize: &size}, nil); err != nil {
					t.Fatalf("CreateKey(oct) error = %v", err)
				}
			},
			attrs: func(tenant string) *types.KeyAttributes { return symmetricTenantAttrs("legacy", tenant) },
		},
		"asymmetric key": {
			plant: func(mock *MockKeyVaultClient, _ *MockSecretsClient) { plantKey(t, mock, "legacy", nil) },
			attrs: func(tenant string) *types.KeyAttributes { return tenantAttrs("legacy", tenant) },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			b, mock, secrets, store := failingAdoptionBackend(t)
			tc.plant(mock, secrets)
			attrs := tc.attrs("tenant-a")

			store.putErr = errors.New("metadata store unavailable")
			if err := b.AdoptKey(ctx, attrs, nil); err == nil {
				t.Fatal("AdoptKey() succeeded while the record could not be written")
			}
			store.putErr = nil

			if err := b.AdoptKey(ctx, tc.attrs("tenant-b"), nil); !errors.Is(err, ErrKeyTenantMismatch) {
				t.Fatalf("AdoptKey() by another tenant error = %v, want ErrKeyTenantMismatch", err)
			}
			if err := b.AdoptKey(ctx, attrs, nil); err != nil {
				t.Fatalf("AdoptKey() retry error = %v", err)
			}
			if _, err := storage.GetKey(ctx, b.config.KeyStorage, vaultName(attrs)); err != nil {
				t.Fatalf("the retry wrote no record: %v", err)
			}
			if err := b.AdoptKey(ctx, attrs, nil); !errors.Is(err, ErrKeyTenantMismatch) {
				t.Fatalf("AdoptKey() of a finished adoption error = %v, want ErrKeyTenantMismatch", err)
			}
		})
	}
}

// TestAdopt_RetryDropsTheBareRecordAfterTheDeleteFailed: an adoption whose
// record was written but whose pre-upgrade record could not be dropped is
// finished by the same tenant's retry (go-xkms#3292).
func TestAdopt_RetryDropsTheBareRecordAfterTheDeleteFailed(t *testing.T) {
	ctx := context.Background()
	b, _, secrets, store := failingAdoptionBackend(t)
	attrs := symmetricTenantAttrs("legacy", "tenant-a")
	value := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	secrets.SetSecretValue(attrs.CN, &value)
	bare := []byte(`{"cn":"legacy","algorithm":"aes256-gcm","key_size":256,"symmetric":true}`)
	if err := storage.SaveKey(ctx, b.config.KeyStorage, attrs.CN, bare); err != nil {
		t.Fatalf("SaveKey(bare) error = %v", err)
	}

	store.deleteErr = errors.New("metadata store unavailable")
	if err := b.AdoptKey(ctx, attrs, nil); err == nil {
		t.Fatal("AdoptKey() succeeded while the bare record could not be dropped")
	}
	store.deleteErr = nil

	if err := b.AdoptKey(ctx, symmetricTenantAttrs("legacy", "tenant-b"), nil); !errors.Is(err, ErrKeyTenantMismatch) {
		t.Fatalf("AdoptKey() by another tenant error = %v, want ErrKeyTenantMismatch", err)
	}
	if err := b.AdoptKey(ctx, attrs, nil); err != nil {
		t.Fatalf("AdoptKey() retry error = %v", err)
	}
	if _, err := storage.GetKey(ctx, b.config.KeyStorage, attrs.CN); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("the bare record is still there after the retry: %v", err)
	}
}

// TestSave_TenantRecordWithoutAPreviousRecordCarriesTheBinding: when a
// tenant's record is missing, the record it saves must carry the binding the
// vault object's owner tags verify; one with neither ownership field would
// list under the system tenant (go-xkms#3292).
func TestSave_TenantRecordWithoutAPreviousRecordCarriesTheBinding(t *testing.T) {
	ctx := context.Background()
	b, _, _ := tenantCheckBackend(t)
	attrs := tenantAttrs("lost-record", "tenant-a")
	if _, err := b.CreateKey(attrs); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}
	if err := storage.DeleteKey(ctx, b.config.KeyStorage, vaultName(attrs)); err != nil {
		t.Fatalf("DeleteKey(record) error = %v", err)
	}

	unbound := []byte(`{"cn":"lost-record","key_type":"SIGNING","algorithm":"RSA"}`)
	if err := b.Save(attrs, unbound, backend.FSEXT_PRIVATE_BLOB, true); !errors.Is(err, ErrKeyTenantMismatch) {
		t.Fatalf("tenant Save() of a record with no binding error = %v, want ErrKeyTenantMismatch", err)
	}
	other := []byte(`{"cn":"lost-record","key_type":"SIGNING","algorithm":"RSA","tenant_id":"tenant-b","tenant_bound":true}`)
	if err := b.Save(attrs, other, backend.FSEXT_PRIVATE_BLOB, true); !errors.Is(err, ErrKeyTenantMismatch) {
		t.Fatalf("tenant Save() of a record bound to another tenant error = %v, want ErrKeyTenantMismatch", err)
	}

	listed, err := b.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	for _, ka := range listed {
		if ka.CN == "lost-record" {
			t.Fatalf("ListKeys reports lost-record under tenant %q after refused saves", ka.TenantID)
		}
	}

	bound := []byte(`{"cn":"lost-record","key_type":"SIGNING","algorithm":"RSA","tenant_id":"tenant-a","tenant_bound":true}`)
	if err := b.Save(attrs, bound, backend.FSEXT_PRIVATE_BLOB, true); err != nil {
		t.Fatalf("tenant Save() of its bound record error = %v", err)
	}
}

// TestRecord_SystemTenantIsOwnerChecked: the system tenant's metadata record
// for a name whose vault key another tenant owns is neither read nor written;
// Get and Save apply the owner check Signer applies (go-xkms#3292).
func TestRecord_SystemTenantIsOwnerChecked(t *testing.T) {
	ctx := context.Background()
	b, mock, _ := tenantCheckBackend(t)
	plantKey(t, mock, "taken", nil)
	if err := b.AdoptKey(ctx, tenantAttrs("taken", "tenant-b"), nil); err != nil {
		t.Fatalf("AdoptKey(tenant-b) error = %v", err)
	}
	system := tenantAttrs("taken", "")

	record := []byte(`{"cn":"taken","key_type":"SIGNING","algorithm":"RSA"}`)
	if err := b.Save(system, record, backend.FSEXT_PRIVATE_BLOB, true); !errors.Is(err, ErrKeyTenantMismatch) {
		t.Fatalf("system Save() of a record for tenant-b's key error = %v, want ErrKeyTenantMismatch", err)
	}
	listed, err := b.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	for _, ka := range listed {
		if ka.CN == "taken" && ka.TenantID == "" {
			t.Fatal("ListKeys reports tenant-b's key under the system tenant")
		}
	}

	// A record already in the store (written before this check) is not
	// read back for the system tenant either.
	if err := storage.SaveKey(ctx, b.config.KeyStorage, vaultName(system), record); err != nil {
		t.Fatalf("SaveKey() error = %v", err)
	}
	if _, err := b.Get(system, backend.FSEXT_PRIVATE_BLOB); !errors.Is(err, ErrKeyTenantMismatch) {
		t.Fatalf("system Get() of a record for tenant-b's key error = %v, want ErrKeyTenantMismatch", err)
	}
	if _, err := b.Get(tenantAttrs("taken", "tenant-b"), backend.FSEXT_PRIVATE_BLOB); err != nil {
		t.Fatalf("owner Get() of its record error = %v", err)
	}
}
