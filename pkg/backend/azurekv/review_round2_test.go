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

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// TestSave_TenantRecordNeedsTheTenantsKey: a tenant cannot write a metadata
// record for a name it holds no key of, and a record whose storage name does
// not follow from the CN and tenant it carries is never listed, so no record
// a tenant wrote can list as another tenant's, or the system's, key
// (go-xkms#3292).
func TestSave_TenantRecordNeedsTheTenantsKey(t *testing.T) {
	b, _, _ := tenantCheckBackend(t)
	ctx := context.Background()

	forged := []byte(`{"cn":"root-ca","key_type":"SIGNING","algorithm":"RSA"}`)
	err := b.Save(tenantAttrs("forged", "tenant-b"), forged, backend.FSEXT_PRIVATE_BLOB, true)
	if !errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("tenant Save of a record for a name it holds no key of error = %v, want ErrKeyNotFound", err)
	}

	// A record already in the store (written before this check) lists as
	// nothing: its storage name is the tenant's, its fields claim the
	// system's root-ca.
	if err := storage.SaveKey(ctx, b.config.KeyStorage, vaultName(tenantAttrs("forged", "tenant-b")), forged); err != nil {
		t.Fatalf("SaveKey() error = %v", err)
	}
	// The owner rewriting its own record under another CN lists as nothing
	// either.
	own := tenantAttrs("own", "tenant-b")
	if _, err := b.CreateKey(own); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}
	renamed := []byte(`{"cn":"root-ca","key_type":"SIGNING","algorithm":"RSA","tenant_id":"tenant-b","tenant_bound":true}`)
	if err := b.Save(own, renamed, backend.FSEXT_PRIVATE_BLOB, true); err != nil {
		t.Fatalf("owner Save() error = %v", err)
	}

	listed, err := b.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	for _, ka := range listed {
		if ka.CN == "root-ca" {
			t.Errorf("ListKeys reports root-ca under tenant %q from a record that does not follow from it", ka.TenantID)
		}
	}
}

// TestCreate_SecretOfTheNameBlocksAKey: a key create of a name a secret
// already holds, a pre-upgrade secret with no owner tag or the caller's own,
// is refused like one a key holds; no key appears beside the secret.
func TestCreate_SecretOfTheNameBlocksAKey(t *testing.T) {
	b, mock, secrets := tenantCheckBackend(t)
	ctx := context.Background()

	if _, err := secrets.SetSecret(ctx, "legacy", azsecrets.SetSecretParameters{Value: ptrString("c2VjcmV0")}, nil); err != nil {
		t.Fatalf("SetSecret() error = %v", err)
	}
	if _, err := b.CreateKey(tenantAttrs("legacy", "")); !errors.Is(err, ErrKeyNotAdopted) {
		t.Errorf("CreateKey over a pre-upgrade secret error = %v, want ErrKeyNotAdopted", err)
	}
	if _, err := b.CreateSecretKey(tenantAttrs("legacy", ""), 2048); !errors.Is(err, ErrKeyNotAdopted) {
		t.Errorf("CreateSecretKey over a pre-upgrade secret error = %v, want ErrKeyNotAdopted", err)
	}

	sym := symmetricTenantAttrs("shared", "tenant-a")
	if _, err := b.GenerateSymmetricKey(ctx, sym); err != nil {
		t.Fatalf("GenerateSymmetricKey() error = %v", err)
	}
	if err := storage.DeleteKey(ctx, b.config.KeyStorage, vaultName(sym)); err != nil {
		t.Fatalf("DeleteKey(metadata) error = %v", err)
	}
	if _, err := b.CreateKey(tenantAttrs("shared", "tenant-a")); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Errorf("CreateKey over the tenant's own secret, its record lost, error = %v, want ErrKeyAlreadyExists", err)
	}
	for _, name := range []string{"legacy", vaultName(sym)} {
		if keyInVault(t, mock, name) {
			t.Errorf("a key was created beside the secret %q", name)
		}
	}
}

// TestAdopt_MigratesThePreUpgradeRecord: adopting a pre-upgrade secret for
// a tenant replaces the record stored under its bare CN, so the key lists
// once, under its owner, and after Delete under no tenant.
func TestAdopt_MigratesThePreUpgradeRecord(t *testing.T) {
	ctx := context.Background()
	b, _, secrets := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("legacy-listed", "tenant-a")
	value := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	secrets.SetSecretValue(attrs.CN, &value)
	bare := []byte(`{"cn":"legacy-listed","algorithm":"aes256-gcm","key_size":256,"symmetric":true}`)
	if err := storage.SaveKey(ctx, b.config.KeyStorage, attrs.CN, bare); err != nil {
		t.Fatalf("SaveKey(bare) error = %v", err)
	}

	listedUnder := func() map[string]int {
		t.Helper()
		listed, err := b.ListKeys(ctx)
		if err != nil {
			t.Fatalf("ListKeys() error = %v", err)
		}
		seen := map[string]int{}
		for _, ka := range listed {
			if ka.CN == attrs.CN {
				seen[ka.TenantID]++
			}
		}
		return seen
	}
	if seen := listedUnder(); seen[""] != 1 || len(seen) != 1 {
		t.Fatalf("before adoption ListKeys = %v, want the pre-upgrade key once under the system tenant", seen)
	}

	if err := b.AdoptKey(ctx, attrs, nil); err != nil {
		t.Fatalf("AdoptKey() error = %v", err)
	}
	if seen := listedUnder(); seen["tenant-a"] != 1 || len(seen) != 1 {
		t.Errorf("after adoption ListKeys = %v, want the key once under tenant-a", seen)
	}

	if err := b.Delete(attrs); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if seen := listedUnder(); len(seen) != 0 {
		t.Errorf("after Delete ListKeys = %v, want nothing", seen)
	}
}

// TestGetSymmetricKey_SecretWithNoValue: an owned secret that answers no
// value is a retrieval failure, never ErrKeyNotFound, so a get-or-create
// caller (EnsureSealKey) never takes it as provisioned.
func TestGetSymmetricKey_SecretWithNoValue(t *testing.T) {
	b, _, secrets := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("seal-empty", "")
	secrets.SetSecretValue(vaultName(attrs), nil)
	secrets.SetSecretTags(vaultName(attrs), withOwnerTags(nil, attrs.TenantID))

	_, err := b.GetSymmetricKey(context.Background(), attrs)
	if !errors.Is(err, ErrKeyRetrievalFailed) || errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("GetSymmetricKey of a secret with no value error = %v, want ErrKeyRetrievalFailed and not ErrKeyNotFound", err)
	}
}

// A rotation whose owner tags fail to be written leaves a new version with no
// owner. The owner's retry tags that exact version, so the key is usable
// again, and no other tenant may finish it.
func TestRotateKey_RetryTagsTheUntaggedVersion(t *testing.T) {
	ctx := context.Background()
	b, mock, _ := tenantCheckBackend(t)
	owner := tenantAttrs("half-rotated", "tenant-a")
	if _, err := b.CreateKey(owner); err != nil {
		t.Fatalf("CreateKey error = %v", err)
	}
	mock.SetUpdateError(errors.New("vault unavailable"))
	if err := b.RotateKey(ctx, owner); err == nil {
		t.Fatal("RotateKey with a failing tag write: want an error")
	}
	mock.SetUpdateError(nil)

	if err := b.RotateKey(ctx, tenantAttrs("half-rotated", "tenant-b")); err == nil {
		t.Error("RotateKey by another tenant: want an error")
	}
	if err := b.RotateKey(ctx, owner); err != nil {
		t.Fatalf("RotateKey retry by the owner error = %v", err)
	}
	resp, err := mock.GetKey(ctx, vaultName(owner), "", nil)
	if err != nil {
		t.Fatalf("GetKey error = %v", err)
	}
	if err := checkOwnerTags("key", vaultName(owner), resp.Tags, owner); err != nil {
		t.Errorf("rotated key tags after retry: %v", err)
	}
	if _, err := b.Signer(ctx, owner); err != nil {
		t.Errorf("Signer after the retried rotation error = %v", err)
	}
}
