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
	"errors"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"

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
	mockClient := &MockKMSClient{
		CreateCryptoKeyFunc: func(ctx context.Context, req *kmspb.CreateCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
			return &kmspb.CryptoKey{
				Name:    req.Parent + "/cryptoKeys/" + req.CryptoKeyId,
				Purpose: req.CryptoKey.Purpose,
				Primary: &kmspb.CryptoKeyVersion{
					Name:      req.Parent + "/cryptoKeys/" + req.CryptoKeyId + "/cryptoKeyVersions/1",
					State:     kmspb.CryptoKeyVersion_ENABLED,
					Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
				},
			}, nil
		},
	}
	b, err := NewBackendWithClient(config, mockClient)
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}

	want := map[string]string{"tenant-a-signer": "tenant-a", "tenant-b-signer": "tenant-b"}
	var listedKeys []*kmspb.CryptoKey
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
		listedKeys = append(listedKeys, &kmspb.CryptoKey{
			Name:    config.KeyRingName() + "/cryptoKeys/" + cn,
			Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
		})
	}
	mockClient.ListCryptoKeysFunc = func(ctx context.Context, req *kmspb.ListCryptoKeysRequest, opts ...interface{}) ([]*kmspb.CryptoKey, error) {
		return listedKeys, nil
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

// TestGenerateRSA_RefusesANameAnotherTenantOwns: a key ring has one namespace
// of crypto key names, so a create of a name another tenant's key already has
// is refused before Cloud KMS is asked, the owner's record is left bound to
// it, and the operator (no tenant) is refused the same way (go-xkms#3292).
func TestGenerateRSA_RefusesANameAnotherTenantOwns(t *testing.T) {
	config := newCoverageTestConfig()
	mockClient := &MockKMSClient{}
	b, err := NewBackendWithClient(config, mockClient)
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}
	attrs := func(tenant string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:           "shared",
			TenantID:     tenant,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_GCPKMS,
			KeyAlgorithm: x509.RSA,
		}
	}
	if _, err := b.GenerateRSA(context.Background(), attrs("tenant-a")); err != nil {
		t.Fatalf("GenerateRSA(tenant-a) error = %v", err)
	}

	creates := 0
	mockClient.CreateCryptoKeyFunc = func(ctx context.Context, req *kmspb.CreateCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
		creates++
		return &kmspb.CryptoKey{
			Name: req.Parent + "/cryptoKeys/" + req.CryptoKeyId,
			Primary: &kmspb.CryptoKeyVersion{
				Name:  req.Parent + "/cryptoKeys/" + req.CryptoKeyId + "/cryptoKeyVersions/1",
				State: kmspb.CryptoKeyVersion_ENABLED,
			},
		}, nil
	}
	for _, caller := range []string{"tenant-b", ""} {
		if signer, err := b.GenerateRSA(context.Background(), attrs(caller)); !errors.Is(err, ErrKeyAlreadyExists) || signer != nil {
			t.Errorf("GenerateRSA(%q) of tenant-a's key = %v, %v; want ErrKeyAlreadyExists and no signer", caller, signer, err)
		}
	}
	if creates != 0 {
		t.Errorf("Cloud KMS was asked to create tenant-a's key name %d times, want 0", creates)
	}

	mockClient.ListCryptoKeysFunc = func(ctx context.Context, req *kmspb.ListCryptoKeysRequest, opts ...interface{}) ([]*kmspb.CryptoKey, error) {
		return []*kmspb.CryptoKey{{Name: config.KeyRingName() + "/cryptoKeys/shared", Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN}}, nil
	}
	listed, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	if len(listed) != 1 || listed[0].TenantID != "tenant-a" {
		t.Errorf("after the refused creates, ListKeys = %v, want shared under tenant-a", listed)
	}
}
