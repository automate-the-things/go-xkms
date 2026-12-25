//go:build awskms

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
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// awsSealClient is an AWS KMS client that creates keys id-1, id-2, ... and
// binds each ciphertext to the key that made it. specs holds the key spec of
// every key created.
func awsSealClient(specs *[]kmstypes.KeySpec) *awskms.MockKMSClient {
	prefix := func(keyID *string) []byte { return []byte(aws.ToString(keyID) + ":") }
	return &awskms.MockKMSClient{
		CreateKeyFunc: func(_ context.Context, in *kms.CreateKeyInput, _ ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			*specs = append(*specs, in.KeySpec)
			return &kms.CreateKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String(fmt.Sprintf("id-%d", len(*specs)))}}, nil
		},
		GetPublicKeyFunc: func(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
			return nil, &kmstypes.UnsupportedOperationException{Message: aws.String("a symmetric key has no public key")}
		},
		EncryptFunc: func(_ context.Context, in *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
			return &kms.EncryptOutput{KeyId: in.KeyId, CiphertextBlob: append(prefix(in.KeyId), in.Plaintext...)}, nil
		},
		DecryptFunc: func(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
			plaintext, ok := bytes.CutPrefix(in.CiphertextBlob, prefix(in.KeyId))
			if !ok {
				return nil, &kmstypes.IncorrectKeyException{Message: aws.String("sealed under another key")}
			}
			return &kms.DecryptOutput{KeyId: in.KeyId, Plaintext: plaintext}, nil
		},
	}
}

// awsSealService returns a service on an AWS KMS backend whose key records
// are in keys, and the specs of the keys it creates.
func awsSealService(t *testing.T, keys storage.Backend) (*XKMSService, *[]kmstypes.KeySpec) {
	t.Helper()
	specs := &[]kmstypes.KeySpec{}
	provider, err := awskms.NewBackendWithClient(
		&awskms.Config{Region: "us-east-1", KeyStorage: keys, CertStorage: storage.New()}, awsSealClient(specs))
	require.NoError(t, err)
	return cloudSealService(t, provider), specs
}

// A first Seal without a key ID creates an AES-256 key in AWS KMS (#3970).
func TestSeal_AWSKMSDefaultKey(t *testing.T) {
	svc, specs := awsSealService(t, storage.New())
	requireDefaultKeySeals(t, svc, func() int { return len(*specs) })
	assert.Equal(t, []kmstypes.KeySpec{kmstypes.KeySpecSymmetricDefault}, *specs)
}

// Each tenant's default sealing key is its own key: another tenant's sealed
// data does not unseal under it.
func TestSeal_AWSKMSDefaultKeyPerTenant(t *testing.T) {
	svc, specs := awsSealService(t, storage.New())
	sealed, err := sealDefault(svc, "tenant-a", "a's secret")
	require.NoError(t, err)
	other, err := sealDefault(svc, "tenant-b", "b's secret")
	require.NoError(t, err)
	assert.Len(t, *specs, 2)
	requireUnseals(t, svc, "tenant-a", "a's secret", sealed)
	requireUnseals(t, svc, "tenant-b", "b's secret", other)

	_, err = svc.Unseal(ctxFor("tenant-b"), unsealOf("tenant-b", sealed))
	require.Error(t, err)
}

// A default sealing key recorded before the default became symmetric is an
// AES key in AWS KMS: it is used, not replaced.
func TestSeal_AWSKMSUsesTheRecordedDefaultKey(t *testing.T) {
	keys := storage.New()
	cn := defaultSealingKeyAttributes(types.BackendTypeAWSKMS).CN
	require.NoError(t, storage.SaveKey(context.Background(), keys, cn, fmt.Appendf(nil,
		`{"key_id":"earlier","key_spec":"SYMMETRIC_DEFAULT","key_type":"ENCRYPTION","algorithm":"ECDSA","cn":%q}`, cn)))
	svc, specs := awsSealService(t, keys)

	sealed, err := sealDefault(svc, "", "secret")
	require.NoError(t, err)
	assert.Empty(t, *specs, "no key is created beside the recorded one")
	assert.True(t, bytes.HasPrefix(sealed.Ciphertext, []byte("earlier:")))
	requireUnseals(t, svc, "", "secret", sealed)
}
