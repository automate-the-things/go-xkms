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

//go:build gcpkms

package gcpkms

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// tenantCheckBackend returns a backend over a mock Cloud KMS whose
// Config.LegacyTenantKeys is legacy.
func tenantCheckBackend(t *testing.T, legacy map[string]string) (*Backend, *MockKMSClient, *Config) {
	t.Helper()
	config := newCoverageTestConfig()
	config.LegacyTenantKeys = legacy
	client := &MockKMSClient{}
	b, err := NewBackendWithClient(config, client)
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}
	return b, client, config
}

func tenantAttrs(cn, tenant string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:           cn,
		TenantID:     tenant,
		KeyType:      backend.KEY_TYPE_SIGNING,
		StoreType:    backend.STORE_GCPKMS,
		KeyAlgorithm: x509.RSA,
	}
}

// useKey runs every non-destructive operation that reaches an existing key
// and returns each one's error by name. Decrypter is left out: the mock key
// is a signing key, so an allowed caller gets ErrOperationNotSupported.
func useKey(b *Backend, attrs *types.KeyAttributes, withRecord bool) map[string]error {
	ctx := context.Background()
	digest := sha256.Sum256([]byte("tenant check"))
	got := map[string]error{}
	if withRecord {
		// GetKey reports a key with no metadata record as not found.
		_, got["GetKey"] = b.GetKey(ctx, attrs)
	}
	_, got["Get"] = b.Get(attrs, backend.FSEXT_PUBLIC_PEM)
	_, got["Signer"] = b.Signer(ctx, attrs)
	_, got["Sign"] = b.Sign(attrs, digest[:], crypto.SHA256)
	got["RotateKey"] = b.RotateKey(ctx, attrs)
	return got
}

// refusedEverywhere asserts that every operation on the key, Decrypter and
// both deletes included, is refused with ErrKeyTenantMismatch.
func refusedEverywhere(t *testing.T, b *Backend, attrs *types.KeyAttributes, withRecord bool) {
	t.Helper()
	ctx := context.Background()
	got := useKey(b, attrs, withRecord)
	_, got["Decrypter"] = b.Decrypter(ctx, attrs)
	got["DeleteKey"] = b.DeleteKey(ctx, attrs)
	got["Delete"] = b.Delete(attrs)
	for op, err := range got {
		if !errors.Is(err, ErrKeyTenantMismatch) {
			t.Errorf("%s(%q) by tenant %q = %v, want ErrKeyTenantMismatch", op, attrs.CN, attrs.TenantID, err)
		}
		if errors.Is(err, backend.ErrKeyNotFound) {
			t.Errorf("%s(%q) by tenant %q reported ErrKeyNotFound for a key that exists", op, attrs.CN, attrs.TenantID)
		}
	}
}

// allowedEverywhere asserts that the caller may use the key, then deletes it.
func allowedEverywhere(t *testing.T, b *Backend, attrs *types.KeyAttributes, withRecord bool) {
	t.Helper()
	ctx := context.Background()
	for op, err := range useKey(b, attrs, withRecord) {
		if err != nil {
			t.Errorf("%s(%q) by tenant %q error = %v", op, attrs.CN, attrs.TenantID, err)
		}
	}
	if _, err := b.Decrypter(ctx, attrs); errors.Is(err, ErrKeyTenantMismatch) {
		t.Errorf("Decrypter(%q) by tenant %q = %v, want no tenant refusal", attrs.CN, attrs.TenantID, err)
	}
	if err := b.DeleteKey(ctx, attrs); err != nil {
		t.Errorf("DeleteKey(%q) by tenant %q error = %v", attrs.CN, attrs.TenantID, err)
	}
}

func createTenantKey(t *testing.T, b *Backend, cn, tenant string) {
	t.Helper()
	if _, err := b.GenerateRSA(context.Background(), tenantAttrs(cn, tenant)); err != nil {
		t.Fatalf("GenerateRSA(%q, tenant %q) error = %v", cn, tenant, err)
	}
}

func recordExists(t *testing.T, config *Config, cn string) bool {
	t.Helper()
	_, err := storage.GetKey(context.Background(), config.KeyStorage, cn)
	if errors.Is(err, storage.ErrNotFound) {
		return false
	}
	if err != nil {
		t.Fatalf("storage.GetKey(%q) error = %v", cn, err)
	}
	return true
}

// TestTenantCheck_AnotherTenantIsRefused: get, sign, rotate and delete of a
// tenant's key by another tenant, or by the system tenant, are refused with
// ErrKeyTenantMismatch, and a refused delete leaves the key and its record;
// the owner keeps every operation (go-xkms#3322).
func TestTenantCheck_AnotherTenantIsRefused(t *testing.T) {
	b, client, config := tenantCheckBackend(t, nil)
	createTenantKey(t, b, "owned", "tenant-a")

	destroys := 0
	client.DestroyCryptoKeyVersionFunc = func(ctx context.Context, req *kmspb.DestroyCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
		destroys++
		return &kmspb.CryptoKeyVersion{Name: req.Name, State: kmspb.CryptoKeyVersion_DESTROY_SCHEDULED}, nil
	}
	for _, caller := range []string{"tenant-b", ""} {
		refusedEverywhere(t, b, tenantAttrs("owned", caller), true)
	}
	if destroys != 0 {
		t.Errorf("refused deletes destroyed %d key versions, want 0", destroys)
	}
	if !recordExists(t, config, "owned") {
		t.Fatal("a refused delete removed tenant-a's metadata record")
	}

	allowedEverywhere(t, b, tenantAttrs("owned", "tenant-a"), true)
	if recordExists(t, config, "owned") {
		t.Error("the owner's DeleteKey left the metadata record")
	}
}

// TestTenantCheck_SystemKey: a key the system tenant created is the system
// tenant's alone.
func TestTenantCheck_SystemKey(t *testing.T) {
	b, _, _ := tenantCheckBackend(t, nil)
	createTenantKey(t, b, "system", "")
	refusedEverywhere(t, b, tenantAttrs("system", "tenant-a"), true)
	allowedEverywhere(t, b, tenantAttrs("system", ""), true)
}

// TestTenantCheck_KeyWithNoRecord: a crypto key created outside xkms has no
// metadata record. Only the system tenant reaches it, unless
// Config.LegacyTenantKeys assigns it to a tenant; the system tenant keeps
// access to an assigned key.
func TestTenantCheck_KeyWithNoRecord(t *testing.T) {
	b, _, _ := tenantCheckBackend(t, map[string]string{"assigned": "tenant-a"})

	refusedEverywhere(t, b, tenantAttrs("outside", "tenant-a"), false)
	allowedEverywhere(t, b, tenantAttrs("outside", ""), false)

	refusedEverywhere(t, b, tenantAttrs("assigned", "tenant-b"), false)
	allowedEverywhere(t, b, tenantAttrs("assigned", "tenant-a"), false)
	allowedEverywhere(t, b, tenantAttrs("assigned", ""), false)
}

// TestTenantCheck_RecordBeforeTenantBinding: a record written before keys
// were bound to their tenant names no tenant; it is treated as a key with
// no record.
func TestTenantCheck_RecordBeforeTenantBinding(t *testing.T) {
	b, _, config := tenantCheckBackend(t, map[string]string{"assigned": "tenant-a"})
	for _, cn := range []string{"old", "assigned"} {
		record, err := json.Marshal(map[string]interface{}{"cn": cn, "store_type": backend.STORE_GCPKMS})
		if err != nil {
			t.Fatal(err)
		}
		if err := storage.SaveKey(context.Background(), config.KeyStorage, cn, record); err != nil {
			t.Fatalf("storage.SaveKey(%q) error = %v", cn, err)
		}
	}

	refusedEverywhere(t, b, tenantAttrs("old", "tenant-a"), true)
	allowedEverywhere(t, b, tenantAttrs("old", ""), true)

	refusedEverywhere(t, b, tenantAttrs("assigned", "tenant-b"), true)
	allowedEverywhere(t, b, tenantAttrs("assigned", "tenant-a"), true)
}

// TestTenantCheck_Import: an import into another tenant's key, or into a key
// with no metadata record, is refused before Cloud KMS is asked; the owner,
// the system tenant on a key with no record, and the tenant
// Config.LegacyTenantKeys assigns a key to may import.
func TestTenantCheck_Import(t *testing.T) {
	b, client, config := tenantCheckBackend(t, map[string]string{"assigned": "tenant-a"})
	createTenantKey(t, b, "owned", "tenant-a")

	imports := 0
	client.ImportCryptoKeyVersionFunc = func(ctx context.Context, req *kmspb.ImportCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
		imports++
		return &kmspb.CryptoKeyVersion{
			Name:      req.Parent + "/cryptoKeyVersions/2",
			State:     kmspb.CryptoKeyVersion_ENABLED,
			Algorithm: req.Algorithm,
		}, nil
	}
	wrapped := &backend.WrappedKeyMaterial{
		ImportToken: []byte("projects/test-project/locations/us-central1/keyRings/test-keyring/importJobs/job"),
		Algorithm:   backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
		WrappedKey:  []byte{1},
	}
	importKey := func(cn, tenant string) error {
		return b.ImportKey(context.Background(), tenantAttrs(cn, tenant), wrapped)
	}

	for _, refused := range []struct{ cn, tenant string }{
		{"owned", "tenant-b"},
		{"owned", ""},
		{"outside", "tenant-a"},
		{"assigned", "tenant-b"},
	} {
		if err := importKey(refused.cn, refused.tenant); !errors.Is(err, ErrKeyAlreadyExists) {
			t.Errorf("ImportKey(%q) by tenant %q = %v, want ErrKeyAlreadyExists", refused.cn, refused.tenant, err)
		}
	}
	if imports != 0 {
		t.Fatalf("refused imports reached Cloud KMS %d times, want 0", imports)
	}
	if recordExists(t, config, "outside") || recordExists(t, config, "assigned") {
		t.Fatal("a refused import wrote a metadata record")
	}

	for _, allowed := range []struct{ cn, tenant string }{
		{"owned", "tenant-a"},
		{"outside", ""},
		{"assigned", "tenant-a"},
	} {
		if err := importKey(allowed.cn, allowed.tenant); err != nil {
			t.Errorf("ImportKey(%q) by tenant %q error = %v", allowed.cn, allowed.tenant, err)
		}
	}
	if imports != 3 {
		t.Errorf("allowed imports reached Cloud KMS %d times, want 3", imports)
	}
	// The import binds the key to the importing tenant.
	refusedEverywhere(t, b, tenantAttrs("assigned", ""), true)
	refusedEverywhere(t, b, tenantAttrs("outside", "tenant-a"), true)
}

// TestTenantCheck_LegacyTenantKeysValidated: an entry needs both a key name
// and a tenant.
func TestTenantCheck_LegacyTenantKeysValidated(t *testing.T) {
	for _, legacy := range []map[string]string{{"": "tenant-a"}, {"key": ""}} {
		config := newCoverageTestConfig()
		config.LegacyTenantKeys = legacy
		if err := config.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("Validate() with LegacyTenantKeys %v = %v, want ErrInvalidConfig", legacy, err)
		}
	}
	config := newCoverageTestConfig()
	config.LegacyTenantKeys = map[string]string{"key": "tenant-a"}
	if err := config.Validate(); err != nil {
		t.Errorf("Validate() with a valid LegacyTenantKeys entry error = %v", err)
	}
}
