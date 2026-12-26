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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// A signing key whose version or public key cannot be read is not listed
// with a signature algorithm: it is listed as
// types.UnsupportedSignatureAlgorithm, so no caller takes an algorithm for a
// key whose scheme was never read, and the read failure is returned, as
// ErrKeyRetrievalFailed, when the key is used. The listing itself does not
// fail (#3468): one unreadable key never hides its siblings.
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
					return []*kmspb.CryptoKey{{Name: keyName, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN, Labels: ownerLabels(nil, "")}}, nil
				},
				GetCryptoKeyFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
					if tc.getKeyErr != nil {
						return nil, tc.getKeyErr
					}
					return &kmspb.CryptoKey{Name: req.Name, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN, Labels: ownerLabels(nil, "")}, nil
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
			if err != nil {
				t.Fatalf("ListKeys() error = %v, want the key listed unsupported", err)
			}
			if len(listed) != 1 || listed[0].SignatureAlgorithm != types.UnsupportedSignatureAlgorithm {
				for _, attrs := range listed {
					t.Logf("listed %s with %v", attrs.CN, attrs.SignatureAlgorithm)
				}
				t.Fatalf("ListKeys() listed %d keys, want signer listed as unsupported", len(listed))
			}
			if _, err := b.Signer(context.Background(), &types.KeyAttributes{CN: "signer", KeyAlgorithm: x509.RSA}); !errors.Is(err, ErrKeyRetrievalFailed) {
				t.Fatalf("Signer() error = %v, want the read failure as ErrKeyRetrievalFailed", err)
			}
		})
	}
}
