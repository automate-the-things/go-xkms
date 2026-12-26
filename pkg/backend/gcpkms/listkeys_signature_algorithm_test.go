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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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
				Labels:  ownerLabels(nil, ""),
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
				// The active version, the one Signer pins, has the case's
				// algorithm.
				GetPublicKeyFunc: func(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...interface{}) (*kmspb.PublicKey, error) {
					return &kmspb.PublicKey{Name: req.Name, Algorithm: tt.algorithm}, nil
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

// The listed signature algorithm is the one of the version Signer pins, read
// from its public key, not the version template: a PSS template over an
// active PKCS#1 v1.5 version is reported as PKCS#1 v1.5.
func TestListKeys_SignatureAlgorithmFollowsThePinnedVersion(t *testing.T) {
	config := &Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}
	key := &kmspb.CryptoKey{
		Name:    config.KeyRingName() + "/cryptoKeys/release",
		Labels:  ownerLabels(nil, ""),
		Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
		VersionTemplate: &kmspb.CryptoKeyVersionTemplate{
			Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256,
		},
	}
	var asked string
	mockClient := &MockKMSClient{
		ListCryptoKeysFunc: func(ctx context.Context, req *kmspb.ListCryptoKeysRequest, opts ...interface{}) ([]*kmspb.CryptoKey, error) {
			return []*kmspb.CryptoKey{key}, nil
		},
		GetCryptoKeyFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
			return key, nil
		},
		ListCryptoKeyVersionsFunc: func(ctx context.Context, req *kmspb.ListCryptoKeyVersionsRequest, opts ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
			return []*kmspb.CryptoKeyVersion{{
				Name:      req.Parent + "/cryptoKeyVersions/1",
				State:     kmspb.CryptoKeyVersion_ENABLED,
				Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
			}}, nil
		},
	}
	b, err := NewBackendWithClient(config, mockClient)
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}
	mockClient.GetPublicKeyFunc = func(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...interface{}) (*kmspb.PublicKey, error) {
		asked = req.Name
		return &kmspb.PublicKey{Name: req.Name, Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256}, nil
	}

	listed, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("ListKeys() = %d keys, want 1", len(listed))
	}
	if got := listed[0].SignatureAlgorithm; got != x509.SHA256WithRSA {
		t.Errorf("SignatureAlgorithm = %v, want %v (the active version, not the template)", got, x509.SHA256WithRSA)
	}
	if want := key.Name + "/cryptoKeyVersions/1"; asked != want {
		t.Errorf("public key read from %q, want the pinned version %q", asked, want)
	}
}

// One signing key that cannot be used does not fail the listing of the ring:
// a destroyed key, a key whose pinned version Cloud KMS reports is no longer
// enabled and a key
// whose fixed scheme x509 has no name for (raw PKCS#1) are each listed with
// types.UnsupportedSignatureAlgorithm, never with an empty scheme, and a
// healthy sibling is listed with its own scheme and still signs.
func TestListKeys_BrokenKeyLeavesSiblingsUsable(t *testing.T) {
	config := &Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	keyName := func(id string) string { return config.KeyRingName() + "/cryptoKeys/" + id }
	signingKey := func(id string) *kmspb.CryptoKey {
		return &kmspb.CryptoKey{Name: keyName(id), Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN, Labels: ownerLabels(nil, "")}
	}
	versions := map[string]*kmspb.CryptoKeyVersion{
		"healthy":    {Name: keyName("healthy") + "/cryptoKeyVersions/1", State: kmspb.CryptoKeyVersion_ENABLED, Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256},
		"destroyed":  {Name: keyName("destroyed") + "/cryptoKeyVersions/1", State: kmspb.CryptoKeyVersion_DESTROYED, Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256},
		"unreadable": {Name: keyName("unreadable") + "/cryptoKeyVersions/1", State: kmspb.CryptoKeyVersion_ENABLED, Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256},
		"raw":        {Name: keyName("raw") + "/cryptoKeyVersions/1", State: kmspb.CryptoKeyVersion_ENABLED, Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_RAW_PKCS1_2048},
	}
	ring := []*kmspb.CryptoKey{signingKey("destroyed"), signingKey("healthy"), signingKey("unreadable"), signingKey("raw")}
	mockClient := &MockKMSClient{
		ListCryptoKeysFunc: func(ctx context.Context, req *kmspb.ListCryptoKeysRequest, opts ...interface{}) ([]*kmspb.CryptoKey, error) {
			return ring, nil
		},
		GetCryptoKeyFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
			return &kmspb.CryptoKey{Name: req.Name, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN, Labels: ownerLabels(nil, "")}, nil
		},
		ListCryptoKeyVersionsFunc: func(ctx context.Context, req *kmspb.ListCryptoKeyVersionsRequest, opts ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
			return []*kmspb.CryptoKeyVersion{versions[req.Parent[len(config.KeyRingName()+"/cryptoKeys/"):]]}, nil
		},
		GetPublicKeyFunc: func(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...interface{}) (*kmspb.PublicKey, error) {
			switch req.Name {
			case versions["unreadable"].Name:
				// Cloud KMS's answer for a version that is no longer
				// enabled: a fact about the version, not a failed read.
				return nil, status.Error(codes.FailedPrecondition, "version is not enabled")
			case versions["raw"].Name:
				return &kmspb.PublicKey{Name: req.Name, Pem: pubPEM, Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_RAW_PKCS1_2048}, nil
			case versions["healthy"].Name:
				return &kmspb.PublicKey{Name: req.Name, Pem: pubPEM, Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256}, nil
			}
			return nil, fmt.Errorf("unexpected public key read of %s", req.Name)
		},
		AsymmetricSignFunc: func(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
			if req.Name != versions["healthy"].Name {
				return nil, fmt.Errorf("unexpected sign with %s", req.Name)
			}
			sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, req.GetDigest().GetSha256())
			if err != nil {
				return nil, err
			}
			return &kmspb.AsymmetricSignResponse{Signature: sig}, nil
		},
	}
	b, err := NewBackendWithClient(config, mockClient)
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}

	listed, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys() error = %v; one broken key must not fail the ring", err)
	}
	want := map[string]x509.SignatureAlgorithm{
		"healthy":    x509.SHA256WithRSA,
		"destroyed":  types.UnsupportedSignatureAlgorithm,
		"unreadable": types.UnsupportedSignatureAlgorithm,
		"raw":        types.UnsupportedSignatureAlgorithm,
	}
	got := make(map[string]x509.SignatureAlgorithm, len(listed))
	for _, attrs := range listed {
		got[attrs.CN] = attrs.SignatureAlgorithm
	}
	for id, alg := range want {
		if g, ok := got[id]; !ok || g != alg {
			t.Errorf("key %s listed = %v (present %v), want %v", id, g, ok, alg)
		}
	}

	signer, err := b.Signer(context.Background(), &types.KeyAttributes{CN: "healthy", KeyAlgorithm: x509.RSA})
	if err != nil {
		t.Fatalf("Signer(healthy) error = %v", err)
	}
	digest := sha256.Sum256([]byte("sibling still signs"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign(healthy) error = %v", err)
	}
	if err := rsa.VerifyPKCS1v15(&rsaKey.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("healthy sibling signature does not verify: %v", err)
	}
}
