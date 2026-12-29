//go:build gcpkms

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

package xkms

import (
	"context"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// A lookup that fails does not say that there is no default sealing key, so
// Seal reports it and creates none.
func TestSeal_GCPKMSFailedLookupCreatesNoKey(t *testing.T) {
	created := 0
	provider, err := gcpkms.NewBackendWithClient(&gcpkms.Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, &gcpkms.MockKMSClient{
		CreateCryptoKeyFunc: func(context.Context, *kmspb.CreateCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error) {
			created++
			return &kmspb.CryptoKey{}, nil
		},
		GetCryptoKeyFunc: func(context.Context, *kmspb.GetCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error) {
			return nil, status.Error(codes.Unavailable, "try again")
		},
	})
	require.NoError(t, err)

	_, err = sealDefault(cloudSealService(t, provider), "", "secret")
	require.ErrorContains(t, err, "try again")
	assert.Zero(t, created)
}

// A first Seal without a key ID creates an AES-256 key in GCP KMS (#3970).
func TestSeal_GCPKMSDefaultKey(t *testing.T) {
	var ring []*kmspb.CryptoKey
	client := &gcpkms.MockKMSClient{
		CreateCryptoKeyFunc: func(_ context.Context, req *kmspb.CreateCryptoKeyRequest, _ ...interface{}) (*kmspb.CryptoKey, error) {
			key := &kmspb.CryptoKey{
				Name:            req.Parent + "/cryptoKeys/" + req.CryptoKeyId,
				Purpose:         req.CryptoKey.Purpose,
				VersionTemplate: req.CryptoKey.VersionTemplate,
			}
			if key.Purpose == kmspb.CryptoKey_ENCRYPT_DECRYPT {
				key.Primary = &kmspb.CryptoKeyVersion{
					Name:      key.Name + "/cryptoKeyVersions/1",
					State:     kmspb.CryptoKeyVersion_ENABLED,
					Algorithm: req.CryptoKey.VersionTemplate.Algorithm,
				}
			}
			ring = append(ring, key)
			return key, nil
		},
		GetCryptoKeyFunc: func(_ context.Context, req *kmspb.GetCryptoKeyRequest, _ ...interface{}) (*kmspb.CryptoKey, error) {
			for _, key := range ring {
				if key.Name == req.Name {
					return key, nil
				}
			}
			return nil, status.Error(codes.NotFound, "no such key")
		},
		ListCryptoKeysFunc: func(context.Context, *kmspb.ListCryptoKeysRequest, ...interface{}) ([]*kmspb.CryptoKey, error) {
			return ring, nil
		},
	}
	provider, err := gcpkms.NewBackendWithClient(&gcpkms.Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)

	requireDefaultKeySeals(t, cloudSealService(t, provider), func() int { return len(ring) })
	require.Len(t, ring, 1)
	assert.Equal(t, kmspb.CryptoKey_ENCRYPT_DECRYPT, ring[0].Purpose)
}
