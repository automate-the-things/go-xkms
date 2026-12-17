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
	"encoding/json"
	"errors"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// TestTenantCheck_SaveWritesNoRecord: Save never writes the metadata record
// every tenant check trusts, for any caller.
func TestTenantCheck_SaveWritesNoRecord(t *testing.T) {
	b, _, config := tenantCheckBackend(t, nil)
	createTenantKey(t, b, "owned", "tenant-a")
	before, err := storage.GetKey(context.Background(), config.KeyStorage, "owned")
	if err != nil {
		t.Fatal(err)
	}
	forged := []byte(`{"tenant_id":"tenant-b","tenant_bound":true}`)
	for _, cn := range []string{"owned", "new-name"} {
		for _, caller := range []string{"tenant-b", "tenant-a", ""} {
			if err := b.Save(tenantAttrs(cn, caller), forged, backend.FSEXT_PRIVATE_BLOB, true); !errors.Is(err, backend.ErrOperationNotSupported) {
				t.Errorf("Save(%q) by %q = %v, want ErrOperationNotSupported", cn, caller, err)
			}
		}
	}
	if after, _ := storage.GetKey(context.Background(), config.KeyStorage, "owned"); string(after) != string(before) {
		t.Errorf("Save changed the record of owned to %s", after)
	}
	if recordExists(t, config, "new-name") {
		t.Error("Save wrote a record for new-name")
	}
}

// TestTenantCheck_DeleteKeyKeepsTheRecordOnFailure: a DeleteKey whose destroy
// fails leaves the key's record, so the key stays bound to its tenant.
func TestTenantCheck_DeleteKeyKeepsTheRecordOnFailure(t *testing.T) {
	b, client, config := tenantCheckBackend(t, nil)
	createTenantKey(t, b, "owned", "tenant-a")
	client.DestroyCryptoKeyVersionFunc = func(ctx context.Context, req *kmspb.DestroyCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
		return nil, errors.New("destroy failed")
	}
	if err := b.DeleteKey(context.Background(), tenantAttrs("owned", "tenant-a")); err == nil {
		t.Fatal("DeleteKey with a failing destroy succeeded")
	}
	if !recordExists(t, config, "owned") {
		t.Fatal("a failed DeleteKey removed the metadata record")
	}
	refusedEverywhere(t, b, tenantAttrs("owned", "tenant-b"), true)
}

// TestTenantCheck_SystemImportKeepsTheAssignment: the system tenant's import
// into a key Config.LegacyTenantKeys assigns to a tenant records that
// tenant, so the assignment is not dropped.
func TestTenantCheck_SystemImportKeepsTheAssignment(t *testing.T) {
	b, client, config := tenantCheckBackend(t, map[string]string{"assigned": "tenant-a"})
	client.ImportCryptoKeyVersionFunc = func(ctx context.Context, req *kmspb.ImportCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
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
	if err := b.ImportKey(context.Background(), tenantAttrs("assigned", ""), wrapped); err != nil {
		t.Fatalf("ImportKey(assigned) by the system tenant error = %v", err)
	}
	data, err := storage.GetKey(context.Background(), config.KeyStorage, "assigned")
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]interface{}
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	if record[tenantIDField] != "tenant-a" {
		t.Errorf("record of assigned names tenant %v, want tenant-a", record[tenantIDField])
	}
}

// TestTenantCheck_TenantBoundFalse: a record whose tenant_bound is not true
// was not bound to a tenant; with no tenant_id it is the tenant
// Config.LegacyTenantKeys assigns it to.
func TestTenantCheck_TenantBoundFalse(t *testing.T) {
	b, _, config := tenantCheckBackend(t, map[string]string{"assigned": "tenant-a"})
	record, _ := json.Marshal(map[string]interface{}{"cn": "assigned", "store_type": backend.STORE_GCPKMS, "tenant_bound": false})
	if err := storage.SaveKey(context.Background(), config.KeyStorage, "assigned", record); err != nil {
		t.Fatal(err)
	}
	refusedEverywhere(t, b, tenantAttrs("assigned", "tenant-b"), true)
	allowedEverywhere(t, b, tenantAttrs("assigned", "tenant-a"), true)
}

// TestListKeys_LegacyTenantKeys: a key with no tenant recorded (no record,
// or a record written before keys were bound to their tenant) lists under
// the tenant Config.LegacyTenantKeys assigns it to.
func TestListKeys_LegacyTenantKeys(t *testing.T) {
	b, client, config := tenantCheckBackend(t, map[string]string{"no-record": "tenant-a", "old-record": "tenant-a"})
	record, _ := json.Marshal(map[string]interface{}{"cn": "old-record", "store_type": backend.STORE_GCPKMS})
	if err := storage.SaveKey(context.Background(), config.KeyStorage, "old-record", record); err != nil {
		t.Fatal(err)
	}
	client.ListCryptoKeysFunc = func(ctx context.Context, req *kmspb.ListCryptoKeysRequest, opts ...interface{}) ([]*kmspb.CryptoKey, error) {
		var keys []*kmspb.CryptoKey
		for _, cn := range []string{"no-record", "old-record", "outside"} {
			keys = append(keys, &kmspb.CryptoKey{Name: config.KeyRingName() + "/cryptoKeys/" + cn, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN})
		}
		return keys, nil
	}
	listed, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	got := map[string]string{}
	for _, attrs := range listed {
		got[attrs.CN] = attrs.TenantID
	}
	want := map[string]string{"no-record": "tenant-a", "old-record": "tenant-a", "outside": ""}
	for cn, tenant := range want {
		if tenant2, ok := got[cn]; !ok || tenant2 != tenant {
			t.Errorf("ListKeys listed %q under %q (listed %v), want %q", cn, tenant2, ok, tenant)
		}
	}
}
