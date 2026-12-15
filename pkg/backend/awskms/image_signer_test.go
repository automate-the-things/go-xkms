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

//go:build awskms

package awskms_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/image"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSigner_IsAnImageKMSSigner proves the crypto.Signer the AWS KMS backend
// returns names the AWS KMS store, so pkg/image signs with it as it is: the
// image signer's KMS check accepts it and stops only at the next missing
// field, never at image.ErrSoftwareKey.
func TestSigner_IsAnImageKMSSigner(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	client := &awskms.MockKMSClient{
		GetPublicKeyFunc: func(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
			return &kms.GetPublicKeyOutput{KeyId: aws.String("image-signer"), PublicKey: der}, nil
		},
	}
	b, err := awskms.NewBackendWithClient(&awskms.Config{
		Region:      "us-east-1",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)

	signer, err := b.Signer(context.Background(), &types.KeyAttributes{
		CN:           "image-signer",
		KeyAlgorithm: x509.ECDSA,
		KeyType:      backend.KEY_TYPE_SIGNING,
		StoreType:    backend.STORE_AWSKMS,
	})
	require.NoError(t, err)

	held, ok := signer.(image.KMSSigner)
	require.True(t, ok, "%T names the store that holds its key", signer)
	require.Equal(t, types.StoreAWSKMS, held.KMSKey().Store())
	_, err = image.NewSigner(&image.SignerConfig{Signer: signer})
	require.ErrorIs(t, err, image.ErrCertificateRequired, "an AWS KMS key passes the image signer's KMS check")
}
