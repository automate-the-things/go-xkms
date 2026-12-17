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

var errMetadataRead = errors.New("metadata read failed")

// failingGetStorage fails every read once failGet is set.
type failingGetStorage struct {
	storage.Backend
	failGet bool
}

func (s *failingGetStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if s.failGet {
		return nil, errMetadataRead
	}
	return s.Backend.Get(ctx, key)
}

// TestListKeys_MetadataFailureIsAnError proves ListKeys never reports a key
// whose owning tenant it could not read: a metadata read failure and an
// undecodable metadata record are both errors, not a key with no owner.
func TestListKeys_MetadataFailureIsAnError(t *testing.T) {
	keyStorage := &failingGetStorage{Backend: storage.New()}
	config := newCoverageTestConfig()
	config.KeyStorage = keyStorage
	mockClient := &MockKMSClient{}
	b, err := NewBackendWithClient(config, mockClient)
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}
	attrs := &types.KeyAttributes{
		CN:           "owned-key",
		TenantID:     "tenant-a",
		KeyType:      backend.KEY_TYPE_SIGNING,
		StoreType:    backend.STORE_GCPKMS,
		KeyAlgorithm: x509.RSA,
	}
	if _, err := b.GenerateRSA(context.Background(), attrs); err != nil {
		t.Fatalf("GenerateRSA() error = %v", err)
	}
	mockClient.ListCryptoKeysFunc = func(ctx context.Context, req *kmspb.ListCryptoKeysRequest, opts ...interface{}) ([]*kmspb.CryptoKey, error) {
		created := make([]*kmspb.CryptoKey, 0, len(mockClient.keys))
		for _, k := range mockClient.keys {
			created = append(created, k)
		}
		return created, nil
	}

	keyStorage.failGet = true
	if listed, err := b.ListKeys(context.Background()); !errors.Is(err, errMetadataRead) {
		t.Fatalf("ListKeys() with a failing metadata read = %v, %v; want errMetadataRead", listed, err)
	}
	keyStorage.failGet = false

	if err := storage.SaveKey(context.Background(), keyStorage, attrs.CN, []byte("not json")); err != nil {
		t.Fatalf("SaveKey() error = %v", err)
	}
	if listed, err := b.ListKeys(context.Background()); err == nil {
		t.Fatalf("ListKeys() with undecodable metadata = %v, nil; want an error", listed)
	}
}
