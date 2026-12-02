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

	"cloud.google.com/go/kms/apiv1/kmspb"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestListKeys_ReportsSignatureAlgorithm checks that ListKeys reports the
// x509 signature algorithm of each signing key, from the primary version's
// algorithm or, when the primary is absent, the version template. Callers
// such as the release repository signer select the padding scheme from it.
func TestListKeys_ReportsSignatureAlgorithm(t *testing.T) {
	tests := []struct {
		name      string
		algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		purpose   kmspb.CryptoKey_CryptoKeyPurpose
		primary   bool
		want      x509.SignatureAlgorithm
	}{
		{"rsa-pkcs1-2048-sha256", kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256, kmspb.CryptoKey_ASYMMETRIC_SIGN, true, x509.SHA256WithRSA},
		{"rsa-pkcs1-template", kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256, kmspb.CryptoKey_ASYMMETRIC_SIGN, false, x509.SHA256WithRSA},
		{"rsa-pkcs1-4096-sha512", kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA512, kmspb.CryptoKey_ASYMMETRIC_SIGN, true, x509.SHA512WithRSA},
		{"rsa-pss-2048-sha256", kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256, kmspb.CryptoKey_ASYMMETRIC_SIGN, true, x509.SHA256WithRSAPSS},
		{"rsa-pss-template", kmspb.CryptoKeyVersion_RSA_SIGN_PSS_3072_SHA256, kmspb.CryptoKey_ASYMMETRIC_SIGN, false, x509.SHA256WithRSAPSS},
		{"rsa-pss-4096-sha512", kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA512, kmspb.CryptoKey_ASYMMETRIC_SIGN, true, x509.SHA512WithRSAPSS},
		{"ec-p256-sha256", kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256, kmspb.CryptoKey_ASYMMETRIC_SIGN, true, x509.ECDSAWithSHA256},
		{"ec-p256-template", kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256, kmspb.CryptoKey_ASYMMETRIC_SIGN, false, x509.ECDSAWithSHA256},
		{"ec-p384-sha384", kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384, kmspb.CryptoKey_ASYMMETRIC_SIGN, true, x509.ECDSAWithSHA384},
		{"rsa-oaep-decrypt", kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256, kmspb.CryptoKey_ASYMMETRIC_DECRYPT, true, x509.UnknownSignatureAlgorithm},
		{"symmetric", kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION, kmspb.CryptoKey_ENCRYPT_DECRYPT, true, x509.UnknownSignatureAlgorithm},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				ProjectID:   "test-project",
				LocationID:  "us-central1",
				KeyRingID:   "test-keyring",
				KeyStorage:  storage.New(),
				CertStorage: storage.New(),
			}
			key := &kmspb.CryptoKey{
				Name:    config.KeyRingName() + "/cryptoKeys/" + tt.name,
				Purpose: tt.purpose,
				VersionTemplate: &kmspb.CryptoKeyVersionTemplate{
					Algorithm: tt.algorithm,
				},
			}
			if tt.primary {
				// A template that disagrees with the primary proves the
				// primary wins when both are present.
				key.VersionTemplate.Algorithm = kmspb.CryptoKeyVersion_CRYPTO_KEY_VERSION_ALGORITHM_UNSPECIFIED
				key.Primary = &kmspb.CryptoKeyVersion{
					State:     kmspb.CryptoKeyVersion_ENABLED,
					Algorithm: tt.algorithm,
				}
			}
			mockClient := &MockKMSClient{
				ListCryptoKeysFunc: func(ctx context.Context, req *kmspb.ListCryptoKeysRequest, opts ...interface{}) ([]*kmspb.CryptoKey, error) {
					return []*kmspb.CryptoKey{key}, nil
				},
			}
			b, err := NewBackendWithClient(config, mockClient)
			if err != nil {
				t.Fatalf("NewBackendWithClient() error = %v", err)
			}

			listed, err := b.ListKeys(context.Background())
			if err != nil {
				t.Fatalf("ListKeys() error = %v", err)
			}
			var found *types.KeyAttributes
			for _, ka := range listed {
				if ka.CN == tt.name {
					found = ka
				}
			}
			if found == nil {
				t.Fatalf("ListKeys did not report %q", tt.name)
			}
			if found.SignatureAlgorithm != tt.want {
				t.Errorf("SignatureAlgorithm = %v, want %v", found.SignatureAlgorithm, tt.want)
			}
		})
	}
}
