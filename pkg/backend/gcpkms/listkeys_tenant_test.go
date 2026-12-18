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
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestListKeys_ReportsTheTenantEachKeyWasCreatedFor: the tenant-scoped view
// of a backend (xkms.TenantScopedBackend) keeps only the keys whose TenantID
// is the caller's, so ListKeys must report the tenant a key was created for.
// Without it every GCP KMS key was invisible to every tenant, and a tenant's
// repository signing key bound to an existing key never resolved.
func TestListKeys_ReportsTheTenantEachKeyWasCreatedFor(t *testing.T) {
	config := &Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}
	mockClient := &MockKMSClient{}
	b, err := NewBackendWithClient(config, mockClient)
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}

	want := map[string]string{"tenant-a-signer": "tenant-a", "tenant-b-signer": "tenant-b"}
	for cn, tenant := range want {
		attrs := &types.KeyAttributes{
			CN:           cn,
			TenantID:     tenant,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_GCPKMS,
			KeyAlgorithm: x509.RSA,
		}
		if _, err := b.GenerateRSA(context.Background(), attrs); err != nil {
			t.Fatalf("GenerateRSA(%s) error = %v", cn, err)
		}
	}

	listed, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	got := map[string]string{}
	for _, ka := range listed {
		got[ka.CN] = ka.TenantID
	}
	for cn, tenant := range want {
		if got[cn] != tenant {
			t.Errorf("ListKeys reported %q under tenant %q, want %q", cn, got[cn], tenant)
		}
	}
}
