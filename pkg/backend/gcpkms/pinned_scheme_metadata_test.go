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

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The unsupported marker is what Cloud KMS states about a key: no enabled
// version. A version name Cloud KMS reports malformed is metadata that could
// not be read, returned as ErrKeyRetrievalFailed, never the marker (#3468).
func TestPinnedSignatureAlgorithm_MalformedVersionNameIsARetrievalFailure(t *testing.T) {
	config := &Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}
	keyName := config.KeyRingName() + "/cryptoKeys/signer"

	for name, tc := range map[string]struct {
		versions []*kmspb.CryptoKeyVersion
		want     x509.SignatureAlgorithm
		wantErr  error
	}{
		"malformed version name": {
			versions: []*kmspb.CryptoKeyVersion{{Name: keyName + "/cryptoKeyVersions/not-a-number", State: kmspb.CryptoKeyVersion_ENABLED}},
			want:     x509.UnknownSignatureAlgorithm,
			wantErr:  ErrKeyRetrievalFailed,
		},
		"no enabled version": {
			versions: []*kmspb.CryptoKeyVersion{{Name: keyName + "/cryptoKeyVersions/1", State: kmspb.CryptoKeyVersion_DISABLED}},
			want:     types.UnsupportedSignatureAlgorithm,
		},
	} {
		t.Run(name, func(t *testing.T) {
			mockClient := &MockKMSClient{
				GetCryptoKeyFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
					return &kmspb.CryptoKey{Name: req.Name, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN}, nil
				},
				ListCryptoKeyVersionsFunc: func(ctx context.Context, req *kmspb.ListCryptoKeyVersionsRequest, opts ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
					return tc.versions, nil
				},
			}
			b, err := NewBackendWithClient(config, mockClient)
			if err != nil {
				t.Fatalf("NewBackendWithClient() error = %v", err)
			}
			got, err := b.pinnedSignatureAlgorithm(context.Background(), "signer")
			if got != tc.want {
				t.Errorf("pinnedSignatureAlgorithm() = %v, want %v", got, tc.want)
			}
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("pinnedSignatureAlgorithm() error = %v, want none", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("pinnedSignatureAlgorithm() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
