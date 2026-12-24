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

package gcpkms_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/image"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSigner_IsAnImageKMSSigner proves the crypto.Signer the GCP KMS backend
// returns names the GCP KMS store, so pkg/image signs with it as it is: the
// image signer's KMS check accepts it and stops only at the next missing
// field, never at image.ErrSoftwareKey.
func TestSigner_IsAnImageKMSSigner(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	client := &gcpkms.MockKMSClient{
		GetCryptoKeyFunc: func(_ context.Context, req *kmspb.GetCryptoKeyRequest, _ ...interface{}) (*kmspb.CryptoKey, error) {
			return &kmspb.CryptoKey{
				Name:    req.Name,
				Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
				Primary: &kmspb.CryptoKeyVersion{
					Name:      req.Name + "/cryptoKeyVersions/1",
					State:     kmspb.CryptoKeyVersion_ENABLED,
					Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256,
				},
			}, nil
		},
		GetPublicKeyFunc: func(context.Context, *kmspb.GetPublicKeyRequest, ...interface{}) (*kmspb.PublicKey, error) {
			return &kmspb.PublicKey{Pem: pubPEM, Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256}, nil
		},
	}
	b, err := gcpkms.NewBackendWithClient(&gcpkms.Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)

	signer, err := b.Signer(context.Background(), &types.KeyAttributes{CN: "image-signer", KeyAlgorithm: x509.ECDSA})
	require.NoError(t, err)

	held, ok := signer.(image.KMSSigner)
	require.True(t, ok, "%T names the store that holds its key", signer)
	require.Equal(t, types.StoreGCPKMS, held.KMSKey().Store())
	_, err = image.NewSigner(&image.SignerConfig{Signer: signer})
	require.ErrorIs(t, err, image.ErrCertificateRequired, "a GCP KMS key passes the image signer's KMS check")
}
