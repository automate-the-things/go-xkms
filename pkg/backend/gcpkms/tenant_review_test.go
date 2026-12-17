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
	b, _, config := tenantCheckBackend(t)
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
	b, client, config := tenantCheckBackend(t)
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
	refusedEverywhere(t, b, tenantAttrs("owned", "tenant-b"))
}

// TestListKeys_ByOwnerLabel: ListKeys lists a key under the tenant its
// record names only when the CryptoKey's owner label agrees; a key whose
// labels name another tenant, or that carries no label of ours, is left out.
func TestListKeys_ByOwnerLabel(t *testing.T) {
	ctx := context.Background()
	b, client, config := tenantCheckBackend(t)
	createTenantKey(t, b, "owned", "tenant-a")
	createTenantKey(t, b, "system", "")
	createTenantKey(t, b, "forged", "tenant-a")
	record, err := json.Marshal(map[string]interface{}{"cn": "forged", "store_type": backend.STORE_GCPKMS, "tenant_id": "tenant-b", "tenant_bound": true})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveKey(ctx, config.KeyStorage, "forged", record); err != nil {
		t.Fatal(err)
	}
	plantKey(b, client, "outside", nil)

	listed, err := b.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	got := map[string]string{}
	for _, attrs := range listed {
		got[attrs.CN] = attrs.TenantID
	}
	want := map[string]string{"owned": "tenant-a", "system": ""}
	for cn, tenant := range want {
		if tenant2, ok := got[cn]; !ok || tenant2 != tenant {
			t.Errorf("ListKeys listed %q under %q (listed %v), want %q", cn, tenant2, ok, tenant)
		}
	}
	for _, cn := range []string{"forged", "outside"} {
		if tenant, ok := got[cn]; ok {
			t.Errorf("ListKeys listed %q under %q, want it left out", cn, tenant)
		}
	}
}
