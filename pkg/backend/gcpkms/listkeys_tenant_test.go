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
