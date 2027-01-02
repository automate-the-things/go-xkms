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

package xkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/pem"
	"sync/atomic"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	SignEncodingCases = append(SignEncodingCases, SignEncodingCase{
		Backend:  "gcpkms",
		Provider: newSignEncodingGCPKMS,
	})
}

// newSignEncodingGCPKMS is the Google Cloud KMS backend over a key ring whose
// one signing key is on P-256. The ring is empty until that key is created.
func newSignEncodingGCPKMS(t *testing.T) types.KeyProvider {
	t.Helper()
	key, der := NewSignEncodingKey(t)
	config := &gcpkms.Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}
	const algorithm = kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256
	name := config.KeyRingName() + "/cryptoKeys/" + SignEncodingKeyID
	cryptoKey := &kmspb.CryptoKey{
		Name: name, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
		VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: algorithm},
	}
	var created atomic.Bool
	requireCreated := func() error {
		if !created.Load() {
			return status.Errorf(codes.NotFound, "%s not found", name)
		}
		return nil
	}
	b, err := gcpkms.NewBackendWithClient(config, &gcpkms.MockKMSClient{
		CreateCryptoKeyFunc: func(context.Context, *kmspb.CreateCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error) {
			if !created.CompareAndSwap(false, true) {
				return nil, status.Errorf(codes.AlreadyExists, "%s already exists", name)
			}
			return cryptoKey, nil
		},
		ListCryptoKeysFunc: func(context.Context, *kmspb.ListCryptoKeysRequest, ...interface{}) ([]*kmspb.CryptoKey, error) {
			if !created.Load() {
				return nil, nil
			}
			return []*kmspb.CryptoKey{cryptoKey}, nil
		},
		GetCryptoKeyFunc: func(context.Context, *kmspb.GetCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error) {
			if err := requireCreated(); err != nil {
				return nil, err
			}
			return cryptoKey, nil
		},
		ListCryptoKeyVersionsFunc: func(context.Context, *kmspb.ListCryptoKeyVersionsRequest, ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
			if err := requireCreated(); err != nil {
				return nil, err
			}
			return []*kmspb.CryptoKeyVersion{{
				Name: name + "/cryptoKeyVersions/1", State: kmspb.CryptoKeyVersion_ENABLED, Algorithm: algorithm,
			}}, nil
		},
		GetPublicKeyFunc: func(_ context.Context, req *kmspb.GetPublicKeyRequest, _ ...interface{}) (*kmspb.PublicKey, error) {
			if err := requireCreated(); err != nil {
				return nil, err
			}
			public := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
			return &kmspb.PublicKey{Name: req.Name, Pem: public, Algorithm: algorithm}, nil
		},
		AsymmetricSignFunc: func(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
			if err := requireCreated(); err != nil {
				return nil, err
			}
			sig, err := ecdsa.SignASN1(rand.Reader, key, req.GetDigest().GetSha256())
			return &kmspb.AsymmetricSignResponse{Signature: sig}, err
		},
	})
	require.NoError(t, err)
	return b
}
