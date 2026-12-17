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
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// readRecord returns cn's decoded metadata record, or nil when it has none.
func readRecord(t *testing.T, b *Backend, cn string) map[string]interface{} {
	t.Helper()
	data, err := storage.GetKey(context.Background(), b.config.KeyStorage, cn)
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	if err != nil {
		t.Fatalf("storage.GetKey(%q) error = %v", cn, err)
	}
	var record map[string]interface{}
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatalf("record of %q is not JSON: %v", cn, err)
	}
	return record
}

// TestTenantCheck_GenerateSymmetricOverSecret: a vault secret with no
// metadata record is not a free name either: a tenant's symmetric key of
// that name is refused (go-xkms#3292).
func TestTenantCheck_GenerateSymmetricOverSecret(t *testing.T) {
	b, _ := tenantCheckBackend(t, nil)
	value := "c2VjcmV0"
	b.secretsClient.(*MockSecretsClient).SetSecretValue("sec-only", &value)

	attrs := symmetricTenantAttrs("sec-only", "tenant-b")
	if _, err := b.GenerateSymmetricKey(context.Background(), attrs); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Errorf("GenerateSymmetricKey(sec-only) by tenant-b error = %v, want ErrKeyAlreadyExists", err)
	}
	if readRecord(t, b, "sec-only") != nil {
		t.Error("the refused GenerateSymmetricKey wrote a metadata record")
	}
}

// TestTenantCheck_Save: Save writes the record whose tenant fields every
// tenant check trusts. It refuses a caller the key does not allow, a write
// that sets or changes tenant_id or tenant_bound, and a tenant's write that
// is not a JSON object (which would make every later check of the name fail).
func TestTenantCheck_Save(t *testing.T) {
	b, mock := tenantCheckBackend(t, nil)
	ctx := context.Background()
	if _, err := b.CreateKey(tenantAttrs("a-key", "tenant-a")); err != nil {
		t.Fatalf("CreateKey(tenant-a) error = %v", err)
	}
	createOutsideXKMS(t, b, mock, "outside")
	original, err := storage.GetKey(ctx, b.config.KeyStorage, "a-key")
	if err != nil {
		t.Fatal(err)
	}
	asJSON := func(m map[string]interface{}) []byte {
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	refused := []struct {
		name, cn, tenant string
		data             []byte
	}{
		{"another tenant takes the record", "a-key", "tenant-b", asJSON(map[string]interface{}{"tenant_id": "tenant-b", "tenant_bound": true})},
		{"another tenant corrupts the record", "a-key", "tenant-b", []byte("not json")},
		{"the system tenant rewrites a tenant's record", "a-key", "", asJSON(map[string]interface{}{"tenant_bound": true})},
		{"the owner drops its tenant", "a-key", "tenant-a", asJSON(map[string]interface{}{"cn": "a-key"})},
		{"the owner hands the key over", "a-key", "tenant-a", asJSON(map[string]interface{}{"tenant_id": "tenant-b", "tenant_bound": true})},
		{"the owner corrupts its record", "a-key", "tenant-a", []byte("not json")},
		{"a tenant records a vault key with no record", "outside", "tenant-b", asJSON(map[string]interface{}{"cn": "outside"})},
		{"a tenant binds a new name", "new-name", "tenant-b", asJSON(map[string]interface{}{"tenant_id": "tenant-b", "tenant_bound": true})},
		{"a tenant writes a new name that is not JSON", "new-name", "tenant-b", []byte("not json")},
	}
	for _, tc := range refused {
		if err := b.Save(tenantAttrs(tc.cn, tc.tenant), tc.data, backend.FSEXT_PRIVATE_BLOB, true); err == nil {
			t.Errorf("%s: Save(%s) by %q succeeded", tc.name, tc.cn, tc.tenant)
		}
	}
	if got, _ := storage.GetKey(ctx, b.config.KeyStorage, "a-key"); string(got) != string(original) {
		t.Errorf("refused Saves changed tenant-a's record to %s", got)
	}
	for _, cn := range []string{"outside", "new-name"} {
		if readRecord(t, b, cn) != nil {
			t.Errorf("a refused Save wrote a record for %q", cn)
		}
	}

	// The owner may rewrite its record when the tenant fields are unchanged.
	record := readRecord(t, b, "a-key")
	record["note"] = "rewritten"
	if err := b.Save(tenantAttrs("a-key", "tenant-a"), asJSON(record), backend.FSEXT_PRIVATE_BLOB, true); err != nil {
		t.Errorf("Save by the owner with its tenant fields unchanged error = %v", err)
	}
	if got := readRecord(t, b, "a-key"); got["note"] != "rewritten" || got[tenantIDField] != "tenant-a" {
		t.Errorf("the owner's Save left record %v", got)
	}
}

// TestTenantCheck_VaultLookupFails: only an HTTP 404 means the vault has no
// key of a name. Any other failed lookup (throttling, a 403, the network)
// fails the create or import, never binds the name to the caller.
func TestTenantCheck_VaultLookupFails(t *testing.T) {
	for _, fault := range []error{
		&azcore.ResponseError{StatusCode: http.StatusForbidden, ErrorCode: "Forbidden"},
		&azcore.ResponseError{StatusCode: http.StatusTooManyRequests, ErrorCode: "Throttled"},
		errors.New("dial tcp: connection refused"),
	} {
		b, mock := tenantCheckBackend(t, nil)
		ctx := context.Background()
		importAttrs := tenantAttrs("imported", "tenant-b")
		wrapped := wrapForImport(t, b, importAttrs)
		mock.SetGetError(fault)

		calls := map[string]func() error{
			"CreateKey":       func() error { _, err := b.CreateKey(tenantAttrs("created", "tenant-b")); return err },
			"CreateSecretKey": func() error { _, err := b.CreateSecretKey(tenantAttrs("secret", "tenant-b"), 32); return err },
			"GenerateSymmetricKey": func() error {
				_, err := b.GenerateSymmetricKey(ctx, symmetricTenantAttrs("symmetric", "tenant-b"))
				return err
			},
			"ImportKey": func() error { return b.ImportKey(ctx, importAttrs, wrapped) },
		}
		for name, call := range calls {
			if err := call(); err == nil || errors.Is(err, backend.ErrKeyNotFound) {
				t.Errorf("%s with a failed vault lookup (%v) error = %v, want the lookup failure", name, fault, err)
			}
		}
		for _, cn := range []string{"created", "secret", "symmetric", "imported"} {
			if readRecord(t, b, cn) != nil {
				t.Errorf("a failed vault lookup (%v) bound %q to the caller", fault, cn)
			}
		}
	}
}

// TestTenantCheck_SystemKeepsTheAssignment: a key the system tenant writes
// into a name Config.LegacyTenantKeys assigns to a tenant stays that
// tenant's, never becomes the system tenant's alone.
func TestTenantCheck_SystemKeepsTheAssignment(t *testing.T) {
	b, mock := tenantCheckBackend(t, map[string]string{"assigned": "tenant-a"})
	createOutsideXKMS(t, b, mock, "assigned")
	if _, err := b.GenerateSymmetricKey(context.Background(), symmetricTenantAttrs("assigned", "")); err != nil {
		t.Fatalf("GenerateSymmetricKey(assigned) by the system tenant error = %v", err)
	}
	if got := readRecord(t, b, "assigned")[tenantIDField]; got != "tenant-a" {
		t.Errorf("record of assigned names tenant %v, want tenant-a", got)
	}
}

// TestTenantCheck_TenantBoundFalse: a record whose tenant_bound is not true
// was not bound to a tenant; with no tenant_id it is the tenant
// Config.LegacyTenantKeys assigns it to.
func TestTenantCheck_TenantBoundFalse(t *testing.T) {
	b, mock := tenantCheckBackend(t, map[string]string{"old-a": "tenant-a"})
	createOutsideXKMS(t, b, mock, "old-a")
	record, _ := json.Marshal(map[string]interface{}{"cn": "old-a", "algorithm": "RSA", "key_type": "SIGNING", "tenant_bound": false})
	if err := storage.SaveKey(context.Background(), b.config.KeyStorage, "old-a", record); err != nil {
		t.Fatal(err)
	}
	if path, err := useKey(b, tenantAttrs("old-a", "tenant-a")); err != nil {
		t.Errorf("%s(old-a) by tenant-a error = %v", path, err)
	}
}

// TestListKeys_LegacyTenantKeys: a record with no tenant lists under the
// tenant Config.LegacyTenantKeys assigns it to.
func TestListKeys_LegacyTenantKeys(t *testing.T) {
	b, _ := tenantCheckBackend(t, map[string]string{"old-a": "tenant-a"})
	for _, cn := range []string{"old-a", "old-op"} {
		record, _ := json.Marshal(map[string]interface{}{"cn": cn, "algorithm": "RSA", "key_type": "SIGNING"})
		if err := storage.SaveKey(context.Background(), b.config.KeyStorage, cn, record); err != nil {
			t.Fatal(err)
		}
	}
	listed, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	got := map[string]string{}
	for _, attrs := range listed {
		got[attrs.CN] = attrs.TenantID
	}
	if got["old-a"] != "tenant-a" || got["old-op"] != "" {
		t.Errorf("ListKeys tenants = %v, want old-a under tenant-a and old-op under the system tenant", got)
	}
}
