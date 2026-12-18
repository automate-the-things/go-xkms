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
