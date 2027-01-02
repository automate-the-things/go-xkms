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

//go:build awskms

package xkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	SignEncodingCases = append(SignEncodingCases, SignEncodingCase{
		Backend:  "awskms",
		HoldsKey: true,
		Provider: newSignEncodingAWSKMS,
	})
}

// newSignEncodingAWSKMS is the AWS KMS backend over an account that holds one
// P-256 signing key.
func newSignEncodingAWSKMS(t *testing.T) types.KeyProvider {
	t.Helper()
	key, der := NewSignEncodingKey(t)
	keys := storage.New()
	require.NoError(t, storage.SaveKey(context.Background(), keys, SignEncodingKeyID, []byte(
		`{"key_id":"id-1","key_spec":"ECC_NIST_P256","key_usage":"SIGN_VERIFY","key_type":"SIGNING","cn":"`+SignEncodingKeyID+`"}`)))
	b, err := awskms.NewBackendWithClient(
		&awskms.Config{Region: "us-east-1", KeyStorage: keys, CertStorage: storage.New()},
		&awskms.MockKMSClient{
			GetPublicKeyFunc: func(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
				return &kms.GetPublicKeyOutput{PublicKey: der}, nil
			},
			SignFunc: func(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
				sig, err := ecdsa.SignASN1(rand.Reader, key, in.Message)
				return &kms.SignOutput{Signature: sig}, err
			},
		})
	require.NoError(t, err)
	return b
}
