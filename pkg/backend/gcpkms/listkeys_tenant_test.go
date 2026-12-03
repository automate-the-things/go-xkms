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
	"sync"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ringClient is a MockKMSClient whose key ring holds the keys created in it,
// refusing a second key under a name already taken, as Cloud KMS does.
func ringClient() (*MockKMSClient, func() []string) {
	var mu sync.Mutex
	keys := map[string]*kmspb.CryptoKey{}
	var order []string
	client := &MockKMSClient{}
	client.CreateCryptoKeyFunc = func(_ context.Context, req *kmspb.CreateCryptoKeyRequest, _ ...interface{}) (*kmspb.CryptoKey, error) {
		mu.Lock()
		defer mu.Unlock()
		name := req.Parent + "/cryptoKeys/" + req.CryptoKeyId
		if _, taken := keys[name]; taken {
			return nil, status.Error(codes.AlreadyExists, name)
		}
		key := &kmspb.CryptoKey{
			Name:            name,
			Purpose:         req.CryptoKey.Purpose,
			VersionTemplate: req.CryptoKey.VersionTemplate,
			Labels:          req.CryptoKey.Labels,
			Primary: &kmspb.CryptoKeyVersion{
				Name:      name + "/cryptoKeyVersions/1",
				State:     kmspb.CryptoKeyVersion_ENABLED,
				Algorithm: req.CryptoKey.VersionTemplate.GetAlgorithm(),
			},
		}
		keys[name] = key
		order = append(order, name)
		return key, nil
	}
	client.ListCryptoKeysFunc = func(context.Context, *kmspb.ListCryptoKeysRequest, ...interface{}) ([]*kmspb.CryptoKey, error) {
		mu.Lock()
		defer mu.Unlock()
		out := make([]*kmspb.CryptoKey, 0, len(order))
		for _, name := range order {
			out = append(out, keys[name])
		}
		return out, nil
	}
	client.GetCryptoKeyFunc = func(_ context.Context, req *kmspb.GetCryptoKeyRequest, _ ...interface{}) (*kmspb.CryptoKey, error) {
		mu.Lock()
		defer mu.Unlock()
		key, ok := keys[req.Name]
		if !ok {
			return nil, status.Error(codes.NotFound, req.Name)
		}
		return key, nil
	}
	names := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), order...)
	}
	return client, names
}

// Two tenants, and the system tenant, each hold a key under the same key ID:
// each is created as its own Cloud KMS key, and the listing reports each
// under its own tenant and the shared key ID.
func TestListKeys_KeepsEachTenantsKey(t *testing.T) {
	client, names := ringClient()
	b, err := NewBackendWithClient(&Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)

	tenants := []string{"tenant-a", "tenant-b", ""}
	for _, tenant := range tenants {
		_, err := b.GenerateRSA(context.Background(), &types.KeyAttributes{
			CN:           "release-signing",
			TenantID:     tenant,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_GCPKMS,
			KeyAlgorithm: x509.RSA,
		})
		require.NoError(t, err, "tenant %q", tenant)
	}
	assert.Len(t, names(), len(tenants), "each tenant's key is its own Cloud KMS key")

	listed, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	var got []string
	for _, ka := range listed {
		assert.Equal(t, "release-signing", ka.CN)
		got = append(got, ka.TenantID)
	}
	assert.ElementsMatch(t, tenants, got)
}

// A key ring upgraded from the layout that stored every key under its bare
// common name may hold a system key whose literal name happens to match the
// tenant encoding. It carries no owner mark, so it stays a system key: no
// tenant lists it or signs with it.
func TestUpgrade_UnmarkedKeyNamedLikeATenantsIsSystem(t *testing.T) {
	client, _ := ringClient()
	b, err := NewBackendWithClient(&Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)

	legacy := backend.ProviderKeyID("tenant-a", "release-signing")
	_, err = client.CreateCryptoKey(context.Background(), &kmspb.CreateCryptoKeyRequest{
		Parent:      b.config.KeyRingName(),
		CryptoKeyId: legacy,
		CryptoKey: &kmspb.CryptoKey{
			Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{
				Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
			},
		},
	})
	require.NoError(t, err)

	listed, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Empty(t, listed[0].TenantID, "an unmarked key is a system key")
	assert.Equal(t, legacy, listed[0].CN)

	_, err = b.Signer(context.Background(), &types.KeyAttributes{
		CN:           "release-signing",
		TenantID:     "tenant-a",
		KeyType:      backend.KEY_TYPE_SIGNING,
		StoreType:    backend.STORE_GCPKMS,
		KeyAlgorithm: x509.RSA,
	})
	assert.ErrorIs(t, err, backend.ErrKeyNotFound, "the tenant may not use an unmarked key")
}

// The owner label is checked on every new handle: a cached primary version
// does not let a tenant keep using a key whose owner mark was removed.
func TestSigner_CachedVersionRechecksOwner(t *testing.T) {
	client, _ := ringClient()
	b, err := NewBackendWithClient(&Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)

	attrs := &types.KeyAttributes{
		CN:           "release-signing",
		TenantID:     "tenant-a",
		KeyType:      backend.KEY_TYPE_SIGNING,
		StoreType:    backend.STORE_GCPKMS,
		KeyAlgorithm: x509.RSA,
	}
	_, err = b.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)
	_, err = b.Signer(context.Background(), attrs)
	require.NoError(t, err, "the owner signs while the key carries its mark")

	key, err := client.GetCryptoKey(context.Background(), &kmspb.GetCryptoKeyRequest{
		Name: b.cryptoKeyName(backend.ProviderKeyID("tenant-a", "release-signing")),
	})
	require.NoError(t, err)
	key.Labels = nil

	_, err = b.Signer(context.Background(), attrs)
	assert.ErrorIs(t, err, backend.ErrKeyNotFound, "a cached version does not skip the owner check")
}
