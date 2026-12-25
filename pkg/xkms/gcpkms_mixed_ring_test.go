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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// A key ring where the caller may read one key's public key and not
// another's still signs with the readable key through the service: the
// denied key fails only its own use, with the read failure (#3468).
func TestSign_GCPKMSMixedPermissionRingSignsTheReadableKey(t *testing.T) {
	config := &gcpkms.Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	require.NoError(t, err)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	keyName := func(id string) string { return config.KeyRingName() + "/cryptoKeys/" + id }
	versionName := func(id string) string { return keyName(id) + "/cryptoKeyVersions/1" }
	keyID := func(name string) string {
		id := strings.TrimPrefix(name, config.KeyRingName()+"/cryptoKeys/")
		return strings.Split(id, "/")[0]
	}
	signingKey := func(id string) *kmspb.CryptoKey {
		return &kmspb.CryptoKey{
			Name: keyName(id), Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
			Labels:          systemOwnerLabels(),
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256},
		}
	}
	mockClient := &gcpkms.MockKMSClient{
		ListCryptoKeysFunc: func(ctx context.Context, req *kmspb.ListCryptoKeysRequest, opts ...interface{}) ([]*kmspb.CryptoKey, error) {
			return []*kmspb.CryptoKey{signingKey("denied"), signingKey("allowed")}, nil
		},
		GetCryptoKeyFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
			return signingKey(keyID(req.Name)), nil
		},
		ListCryptoKeyVersionsFunc: func(ctx context.Context, req *kmspb.ListCryptoKeyVersionsRequest, opts ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
			return []*kmspb.CryptoKeyVersion{{
				Name: versionName(keyID(req.Parent)), State: kmspb.CryptoKeyVersion_ENABLED,
				Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256,
			}}, nil
		},
		GetPublicKeyFunc: func(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...interface{}) (*kmspb.PublicKey, error) {
			if keyID(req.Name) == "denied" {
				return nil, status.Error(codes.PermissionDenied, "cloudkms.cryptoKeyVersions.viewPublicKey denied")
			}
			return &kmspb.PublicKey{Name: req.Name, Pem: pubPEM, Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256}, nil
		},
		AsymmetricSignFunc: func(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
			if keyID(req.Name) != "allowed" {
				return nil, status.Error(codes.PermissionDenied, "cloudkms.cryptoKeyVersions.useToSign denied")
			}
			sig, err := ecdsa.SignASN1(rand.Reader, ecKey, req.GetDigest().GetSha256())
			if err != nil {
				return nil, err
			}
			return &kmspb.AsymmetricSignResponse{Signature: sig}, nil
		},
	}
	gcp, err := gcpkms.NewBackendWithClient(config, mockClient)
	require.NoError(t, err)

	Reset()
	t.Cleanup(Reset)
	b, err := New(&BackendConfig{Backend: gcp, CertStorage: storage.New()})
	require.NoError(t, err)
	require.NoError(t, Initialize(&ServiceConfig{KeyUseAudit: audittest.Discard{}, Backends: map[string]Backend{"gcp": b}, DefaultBackend: "gcp"}))
	svc, err := Get()
	require.NoError(t, err)
	wireKeyVersionStore(t)

	digest := sha256.Sum256([]byte("payload"))
	sign := func(id, scheme string) (*transport.SignResponse, error) {
		return svc.Sign(context.Background(), &transport.SignRequest{
			Backend: "gcp", KeyID: id, Data: digest[:], Hash: "SHA-256", DataIsDigest: true,
			SignatureAlgorithm: scheme,
		})
	}
	for _, scheme := range []string{"", "ECDSA-SHA256"} {
		resp, err := sign("allowed", scheme)
		require.NoError(t, err, "the readable key signs beside a denied sibling (scheme %q)", scheme)
		assert.True(t, ecdsa.VerifyASN1(&ecKey.PublicKey, digest[:], resp.Signature))
	}

	resp, err := sign("denied", "")
	require.ErrorIs(t, err, gcpkms.ErrKeyRetrievalFailed, "the denied key fails its own use with the read failure")
	assert.Nil(t, resp)
}

// systemOwnerLabels returns the labels gcpkms puts on a CryptoKey the
// system tenant owns (go-xkms#3292): a CryptoKey without them is refused
// as not adopted.
func systemOwnerLabels() map[string]string {
	sum := sha256.Sum256([]byte("go-xkms-tenant\x00"))
	return map[string]string{"xkms-owner": hex.EncodeToString(sum[:16]), "xkms-managed": "go-xkms"}
}
