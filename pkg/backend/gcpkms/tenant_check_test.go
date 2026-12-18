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
	"maps"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"

	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// tenantCheckBackend returns a backend over a mock Cloud KMS.
func tenantCheckBackend(t *testing.T) (*Backend, *MockKMSClient, *Config) {
	t.Helper()
	config := newCoverageTestConfig()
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
func useKey(b *Backend, attrs *types.KeyAttributes) map[string]error {
	ctx := context.Background()
	digest := sha256.Sum256([]byte("tenant check"))
	got := map[string]error{}
	_, got["GetKey"] = b.GetKey(ctx, attrs)
	_, got["Get"] = b.Get(attrs, backend.FSEXT_PUBLIC_PEM)
	_, got["Signer"] = b.Signer(ctx, attrs)
	_, got["Sign"] = b.Sign(attrs, digest[:], crypto.SHA256)
	got["RotateKey"] = b.RotateKey(ctx, attrs)
	return got
}

// refusedEverywhere asserts that every operation on the key, Decrypter and
// both deletes included, is refused with ErrKeyTenantMismatch.
func refusedEverywhere(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
	t.Helper()
	ctx := context.Background()
	got := useKey(b, attrs)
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
func allowedEverywhere(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
	t.Helper()
	ctx := context.Background()
	for op, err := range useKey(b, attrs) {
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

// plantKey plants an RSA signing CryptoKey named cn with labels, as one
// made outside go-xkms (or by another writer) would be.
func plantKey(b *Backend, client *MockKMSClient, cn string, labels map[string]string) {
	client.PutCryptoKey(&kmspb.CryptoKey{
		Name:            b.cryptoKeyName(cn),
		Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
		VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256},
		Labels:          labels,
	})
}

// labelsOf returns the labels the mock holds on the CryptoKey named cn.
func labelsOf(t *testing.T, b *Backend, client *MockKMSClient, cn string) map[string]string {
	t.Helper()
	key, ok := client.keys[b.cryptoKeyName(cn)]
	if !ok {
		t.Fatalf("no CryptoKey %q", cn)
	}
	return key.Labels
}

// TestOwner_LabelSetAtCreate: every create sets the owner and managed
// labels in the CreateCryptoKey call itself.
func TestOwner_LabelSetAtCreate(t *testing.T) {
	ctx := context.Background()
	b, client, _ := tenantCheckBackend(t)
	var sent []map[string]string
	client.CreateCryptoKeyFunc = func(ctx context.Context, req *kmspb.CreateCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
		sent = append(sent, maps.Clone(req.CryptoKey.Labels))
		inner := &MockKMSClient{keys: client.keys, versions: client.versions}
		key, err := inner.CreateCryptoKey(ctx, req)
		client.keys, client.versions = inner.keys, inner.versions
		return key, err
	}
	if _, err := b.GenerateRSA(ctx, tenantAttrs("rsa", "tenant-a")); err != nil {
		t.Fatalf("GenerateRSA error = %v", err)
	}
	ec := tenantAttrs("ec", "tenant-a")
	ec.KeyAlgorithm = x509.ECDSA
	if _, err := b.GenerateECDSA(ctx, ec); err != nil {
		t.Fatalf("GenerateECDSA error = %v", err)
	}
	sym := &types.KeyAttributes{CN: "sym", TenantID: "tenant-a", KeyType: backend.KEY_TYPE_ENCRYPTION, StoreType: backend.STORE_GCPKMS, SymmetricAlgorithm: types.SymmetricAES256GCM}
	if _, err := b.GenerateSymmetricKey(ctx, sym); err != nil {
		t.Fatalf("GenerateSymmetricKey error = %v", err)
	}
	if len(sent) != 3 {
		t.Fatalf("CreateCryptoKey called %d times, want 3", len(sent))
	}
	for i, labels := range sent {
		if err := checkOwnerLabels("key", labels, "tenant-a"); err != nil {
			t.Errorf("create %d sent labels %v: %v", i, labels, err)
		}
		if len(labels[ownerLabel]) != 32 {
			t.Errorf("owner label %q is not 32 characters", labels[ownerLabel])
		}
	}
}

// TestTenantCheck_AnotherTenantIsRefused: get, sign, rotate and delete of a
// tenant's key by another tenant, or by the system tenant, are refused with
// ErrKeyTenantMismatch, and a refused delete leaves the key and its record;
// the owner keeps every operation.
func TestTenantCheck_AnotherTenantIsRefused(t *testing.T) {
	b, client, config := tenantCheckBackend(t)
	createTenantKey(t, b, "owned", "tenant-a")

	destroys := 0
	client.DestroyCryptoKeyVersionFunc = func(ctx context.Context, req *kmspb.DestroyCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
		destroys++
		return &kmspb.CryptoKeyVersion{Name: req.Name, State: kmspb.CryptoKeyVersion_DESTROY_SCHEDULED}, nil
	}
	for _, caller := range []string{"tenant-b", ""} {
		refusedEverywhere(t, b, tenantAttrs("owned", caller))
	}
	if destroys != 0 {
		t.Errorf("refused deletes destroyed %d key versions, want 0", destroys)
	}
	if !recordExists(t, config, "owned") {
		t.Fatal("a refused delete removed tenant-a's metadata record")
	}

	allowedEverywhere(t, b, tenantAttrs("owned", "tenant-a"))
	if recordExists(t, config, "owned") {
		t.Error("the owner's DeleteKey left the metadata record")
	}
}

// TestTenantCheck_SystemKey: a key the system tenant created is the system
// tenant's alone.
func TestTenantCheck_SystemKey(t *testing.T) {
	b, _, _ := tenantCheckBackend(t)
	createTenantKey(t, b, "system", "")
	refusedEverywhere(t, b, tenantAttrs("system", "tenant-a"))
	allowedEverywhere(t, b, tenantAttrs("system", ""))
}

// TestOwner_ForeignKeyOfTheName: a CryptoKey of the caller's name whose
// label names another tenant is refused for every use, and the caller cannot
// create over it.
func TestOwner_ForeignKeyOfTheName(t *testing.T) {
	b, client, _ := tenantCheckBackend(t)
	plantKey(b, client, "k", ownerLabels(nil, "tenant-b"))
	refusedEverywhere(t, b, tenantAttrs("k", "tenant-a"))
	if _, err := b.GenerateRSA(context.Background(), tenantAttrs("k", "tenant-a")); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Errorf("GenerateRSA over another tenant's key error = %v, want ErrKeyAlreadyExists", err)
	}
	if err := checkOwnerLabels("k", labelsOf(t, b, client, "k"), "tenant-b"); err != nil {
		t.Errorf("the foreign key's labels changed: %v", err)
	}
	allowedEverywhere(t, b, tenantAttrs("k", "tenant-b"))
}

// TestOwner_UnlabelledKeyRefused: a CryptoKey without our labels is refused
// for every caller, the system tenant included, whatever the metadata
// record says.
func TestOwner_UnlabelledKeyRefused(t *testing.T) {
	b, client, config := tenantCheckBackend(t)
	plantKey(b, client, "bare", nil)
	plantKey(b, client, "created-by-only", map[string]string{"created-by": "go-xkms"})
	plantKey(b, client, "owner-only", map[string]string{ownerLabel: ownerHash("tenant-a")})
	record, err := json.Marshal(map[string]interface{}{"cn": "bare", "tenant_id": "tenant-a", "tenant_bound": true})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveKey(context.Background(), config.KeyStorage, "bare", record); err != nil {
		t.Fatal(err)
	}
	for _, cn := range []string{"bare", "created-by-only", "owner-only"} {
		for _, caller := range []string{"tenant-a", ""} {
			refusedEverywhere(t, b, tenantAttrs(cn, caller))
		}
	}
}

// TestOwner_RecordNeverDecides: a record that names another tenant, or no
// record at all, does not move a labelled key.
func TestOwner_RecordNeverDecides(t *testing.T) {
	ctx := context.Background()
	b, _, config := tenantCheckBackend(t)
	createTenantKey(t, b, "owned", "tenant-a")
	forged, err := json.Marshal(map[string]interface{}{"cn": "owned", "tenant_id": "tenant-b", "tenant_bound": true})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveKey(ctx, config.KeyStorage, "owned", forged); err != nil {
		t.Fatal(err)
	}
	refusedEverywhere(t, b, tenantAttrs("owned", "tenant-b"))
	if err := storage.DeleteKey(ctx, config.KeyStorage, "owned"); err != nil {
		t.Fatal(err)
	}
	refusedEverywhere(t, b, tenantAttrs("owned", ""))
	allowedEverywhere(t, b, tenantAttrs("owned", "tenant-a"))
}

// TestOwner_TwoWriters: create is create-only. A second create of a name,
// by the owner, another tenant or the system tenant, gets
// ErrKeyAlreadyExists and leaves the first writer's labels.
func TestOwner_TwoWriters(t *testing.T) {
	ctx := context.Background()
	b, client, _ := tenantCheckBackend(t)
	createTenantKey(t, b, "shared", "tenant-a")
	for _, caller := range []string{"tenant-a", "tenant-b", ""} {
		if _, err := b.GenerateRSA(ctx, tenantAttrs("shared", caller)); !errors.Is(err, ErrKeyAlreadyExists) {
			t.Errorf("second GenerateRSA by %q error = %v, want ErrKeyAlreadyExists", caller, err)
		}
		sym := &types.KeyAttributes{CN: "shared", TenantID: caller, KeyType: backend.KEY_TYPE_ENCRYPTION, StoreType: backend.STORE_GCPKMS, SymmetricAlgorithm: types.SymmetricAES256GCM}
		if _, err := b.GenerateSymmetricKey(ctx, sym); !errors.Is(err, ErrKeyAlreadyExists) {
			t.Errorf("GenerateSymmetricKey over the key by %q error = %v, want ErrKeyAlreadyExists", caller, err)
		}
	}
	if err := checkOwnerLabels("shared", labelsOf(t, b, client, "shared"), "tenant-a"); err != nil {
		t.Errorf("a refused create changed the labels: %v", err)
	}
	refusedEverywhere(t, b, tenantAttrs("shared", "tenant-b"))
	allowedEverywhere(t, b, tenantAttrs("shared", "tenant-a"))
}

// TestOwner_Import: an import into another tenant's key, or into a key
// without our labels, is refused with ErrKeyTenantMismatch before Cloud KMS
// is asked; the owner may import.
func TestOwner_Import(t *testing.T) {
	b, client, config := tenantCheckBackend(t)
	createTenantKey(t, b, "owned", "tenant-a")
	plantKey(b, client, "outside", nil)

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
		{"outside", ""},
	} {
		if err := importKey(refused.cn, refused.tenant); !errors.Is(err, ErrKeyTenantMismatch) {
			t.Errorf("ImportKey(%q) by tenant %q = %v, want ErrKeyTenantMismatch", refused.cn, refused.tenant, err)
		}
	}
	if imports != 0 {
		t.Fatalf("refused imports reached Cloud KMS %d times, want 0", imports)
	}
	if recordExists(t, config, "outside") {
		t.Fatal("a refused import wrote a metadata record")
	}
	if err := importKey("owned", "tenant-a"); err != nil {
		t.Errorf("ImportKey(owned) by its owner error = %v", err)
	}
	if imports != 1 {
		t.Errorf("the owner's import reached Cloud KMS %d times, want 1", imports)
	}
}

// TestOwner_Adopt: AdoptKey, the system administrator's call naming the
// tenant, writes that tenant's labels on an unlabelled key with an update
// mask on labels; a key that already carries a label of ours is refused.
func TestOwner_Adopt(t *testing.T) {
	ctx := context.Background()
	b, client, _ := tenantCheckBackend(t)
	plantKey(b, client, "external", map[string]string{"team": "pki"})
	var masks [][]string
	client.UpdateCryptoKeyFunc = func(ctx context.Context, req *kmspb.UpdateCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
		masks = append(masks, req.GetUpdateMask().GetPaths())
		client.UpdateCryptoKeyFunc = nil
		defer func() { client.UpdateCryptoKeyFunc = nil }()
		return client.UpdateCryptoKey(ctx, req)
	}

	owner := tenantAttrs("external", "tenant-a")
	if err := b.AdoptKey(ctx, owner, nil); err != nil {
		t.Fatalf("AdoptKey error = %v", err)
	}
	if len(masks) != 1 || len(masks[0]) != 1 || masks[0][0] != "labels" {
		t.Errorf("UpdateCryptoKey masks = %v, want one [labels]", masks)
	}
	labels := labelsOf(t, b, client, "external")
	if err := checkOwnerLabels("external", labels, "tenant-a"); err != nil {
		t.Errorf("adopted key labels: %v", err)
	}
	if labels["team"] != "pki" {
		t.Errorf("adoption dropped the key's own labels: %v", labels)
	}
	for op, err := range useKey(b, owner) {
		if err != nil {
			t.Errorf("%s by the adopting tenant error = %v", op, err)
		}
	}
	refusedEverywhere(t, b, tenantAttrs("external", "tenant-b"))
	refusedEverywhere(t, b, tenantAttrs("external", ""))

	for _, caller := range []string{"", "tenant-a", "tenant-b"} {
		if err := b.AdoptKey(ctx, tenantAttrs("external", caller), nil); !errors.Is(err, ErrKeyTenantMismatch) {
			t.Errorf("AdoptKey of a labelled key for %q error = %v, want ErrKeyTenantMismatch", caller, err)
		}
	}
	createTenantKey(t, b, "made", "tenant-a")
	if err := b.AdoptKey(ctx, tenantAttrs("made", "tenant-b"), nil); !errors.Is(err, ErrKeyTenantMismatch) {
		t.Errorf("AdoptKey of a created key error = %v, want ErrKeyTenantMismatch", err)
	}
	if err := checkOwnerLabels("made", labelsOf(t, b, client, "made"), "tenant-a"); err != nil {
		t.Errorf("a refused adoption changed the labels: %v", err)
	}
}

// TestOwner_RotationKeepsTheLabels: a new CryptoKeyVersion leaves the
// CryptoKey's labels as they are, and the key stays its owner's alone.
func TestOwner_RotationKeepsTheLabels(t *testing.T) {
	ctx := context.Background()
	b, client, _ := tenantCheckBackend(t)
	createTenantKey(t, b, "rotated", "tenant-a")
	before := maps.Clone(labelsOf(t, b, client, "rotated"))
	if err := b.RotateKey(ctx, tenantAttrs("rotated", "tenant-a")); err != nil {
		t.Fatalf("RotateKey error = %v", err)
	}
	if n := len(client.versions[b.cryptoKeyName("rotated")]); n != 2 {
		t.Fatalf("the key has %d versions after rotation, want 2", n)
	}
	if after := labelsOf(t, b, client, "rotated"); !maps.Equal(before, after) {
		t.Errorf("rotation changed the labels from %v to %v", before, after)
	}
	refusedEverywhere(t, b, tenantAttrs("rotated", "tenant-b"))
	allowedEverywhere(t, b, tenantAttrs("rotated", "tenant-a"))
}

// TestOwner_DestroyScheduledKeyRefused: a key whose versions are all
// scheduled for destruction keeps its CryptoKey and labels: every other
// caller is refused with ErrKeyTenantMismatch, the owner gets no usable key,
// and nobody creates over the name.
func TestOwner_DestroyScheduledKeyRefused(t *testing.T) {
	ctx := context.Background()
	b, client, _ := tenantCheckBackend(t)
	createTenantKey(t, b, "gone", "tenant-a")
	owner := tenantAttrs("gone", "tenant-a")
	if err := b.DeleteKey(ctx, owner); err != nil {
		t.Fatalf("DeleteKey error = %v", err)
	}
	for _, v := range client.versions[b.cryptoKeyName("gone")] {
		if v.State != kmspb.CryptoKeyVersion_DESTROY_SCHEDULED {
			t.Fatalf("version %s is %s after delete, want DESTROY_SCHEDULED", v.Name, v.State)
		}
	}
	if err := checkOwnerLabels("gone", labelsOf(t, b, client, "gone"), "tenant-a"); err != nil {
		t.Fatalf("the destroyed key lost its labels: %v", err)
	}

	for _, caller := range []string{"tenant-b", ""} {
		refusedEverywhere(t, b, tenantAttrs("gone", caller))
		if _, err := b.GenerateRSA(ctx, tenantAttrs("gone", caller)); !errors.Is(err, ErrKeyAlreadyExists) {
			t.Errorf("GenerateRSA over a destroyed key by %q error = %v, want ErrKeyAlreadyExists", caller, err)
		}
	}
	if _, err := b.GetKey(ctx, owner); !errors.Is(err, backenderr.ErrKeyDestroyed) {
		t.Errorf("GetKey by the owner error = %v, want ErrKeyDestroyed", err)
	}
	if _, err := b.Signer(ctx, owner); err == nil {
		t.Error("Signer by the owner of a destroyed key succeeded")
	}
	digest := sha256.Sum256([]byte("destroyed"))
	if _, err := b.Sign(owner, digest[:], crypto.SHA256); err == nil {
		t.Error("Sign by the owner of a destroyed key succeeded")
	}
	if err := b.DeleteKey(ctx, owner); !errors.Is(err, backenderr.ErrKeyDestroyed) {
		t.Errorf("second DeleteKey by the owner error = %v, want ErrKeyDestroyed", err)
	}
}
