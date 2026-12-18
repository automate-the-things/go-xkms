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
	"errors"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// A signing key whose version or public key cannot be read is not listed
// with a signature algorithm: the read failure fails ListKeys with
// ErrKeyRetrievalFailed, so no caller takes an algorithm for a key whose
// scheme was never read.
func TestListKeys_SigningKeyReadFailureRefused(t *testing.T) {
	config := &Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}
	keyName := config.KeyRingName() + "/cryptoKeys/signer"
	versionName := keyName + "/cryptoKeyVersions/1"

	for name, tc := range map[string]struct {
		getKeyErr error
		pubErr    error
		nilPub    bool
	}{
		"public key read denied":      {pubErr: errors.New("permission denied")},
		"public key read unavailable": {pubErr: status.Error(codes.Unavailable, "try again")},
		"public key read empty":       {nilPub: true},
		"key read unavailable":        {getKeyErr: status.Error(codes.Unavailable, "try again")},
	} {
		t.Run(name, func(t *testing.T) {
			mockClient := &MockKMSClient{
				ListCryptoKeysFunc: func(ctx context.Context, req *kmspb.ListCryptoKeysRequest, opts ...interface{}) ([]*kmspb.CryptoKey, error) {
					return []*kmspb.CryptoKey{{Name: keyName, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN}}, nil
				},
				GetCryptoKeyFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
					if tc.getKeyErr != nil {
						return nil, tc.getKeyErr
					}
					return &kmspb.CryptoKey{Name: req.Name, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN}, nil
				},
				ListCryptoKeyVersionsFunc: func(ctx context.Context, req *kmspb.ListCryptoKeyVersionsRequest, opts ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
					return []*kmspb.CryptoKeyVersion{{Name: versionName, State: kmspb.CryptoKeyVersion_ENABLED, Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256}}, nil
				},
				GetPublicKeyFunc: func(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...interface{}) (*kmspb.PublicKey, error) {
					if tc.pubErr != nil || tc.nilPub {
						return nil, tc.pubErr
					}
					return &kmspb.PublicKey{Name: req.Name, Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256}, nil
				},
			}
			b, err := NewBackendWithClient(config, mockClient)
			if err != nil {
				t.Fatalf("NewBackendWithClient() error = %v", err)
			}
			listed, err := b.ListKeys(context.Background())
			if !errors.Is(err, ErrKeyRetrievalFailed) {
				for _, attrs := range listed {
					t.Logf("listed %s with %v", attrs.CN, attrs.SignatureAlgorithm)
				}
				t.Fatalf("ListKeys() error = %v, want ErrKeyRetrievalFailed", err)
			}
		})
	}
}
