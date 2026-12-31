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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestRotateKey_AWSTLSKeyNeedsAlias requires a rotation of the TLS server key
// in AWS KMS to give the new version its alias, or to fail, keep the version
// before it current and remove the key it made (go-xkms#3061).
func TestRotateKey_AWSTLSKeyNeedsAlias(t *testing.T) {
	keys, aliases := map[string][]byte{}, map[string]string{}
	var removed []string
	var aliasErr error
	client := &awskms.MockKMSClient{
		CreateKeyFunc: func(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, err
			}
			id := fmt.Sprintf("key-%d", len(keys)+1)
			if keys[id], err = x509.MarshalPKIXPublicKey(key.Public()); err != nil {
				return nil, err
			}
			return &kms.CreateKeyOutput{KeyMetadata: &awstypes.KeyMetadata{KeyId: aws.String(id)}}, nil
		},
		CreateAliasFunc: func(_ context.Context, in *kms.CreateAliasInput, _ ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
			if aliasErr != nil {
				return nil, aliasErr
			}
			aliases[aws.ToString(in.AliasName)] = aws.ToString(in.TargetKeyId)
			return &kms.CreateAliasOutput{}, nil
		},
		GetPublicKeyFunc: func(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
			id := aws.ToString(in.KeyId)
			if target, ok := aliases[id]; ok {
				id = target
			}
			if keys[id] == nil {
				return nil, &awstypes.NotFoundException{Message: aws.String("no such key")}
			}
			return &kms.GetPublicKeyOutput{KeyId: aws.String(id), PublicKey: keys[id]}, nil
		},
		DescribeKeyFunc: func(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
			id := aws.ToString(in.KeyId)
			if target, ok := aliases[id]; ok {
				id = target
			}
			if keys[id] == nil {
				return nil, &awstypes.NotFoundException{Message: aws.String("no such key")}
			}
			return &kms.DescribeKeyOutput{KeyMetadata: &awstypes.KeyMetadata{KeyId: aws.String(id), KeyState: awstypes.KeyStateEnabled}}, nil
		},
		ScheduleKeyDeletionFunc: func(_ context.Context, in *kms.ScheduleKeyDeletionInput, _ ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
			removed = append(removed, aws.ToString(in.KeyId))
			return &kms.ScheduleKeyDeletionOutput{KeyId: in.KeyId}, nil
		},
	}
	provider, err := awskms.NewBackendWithClient(&awskms.Config{Region: "us-east-1", KeyStorage: storage.New(), CertStorage: storage.New()}, client)
	require.NoError(t, err)
	b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	_, err = b.GenerateECDSA(t.Context(), &types.KeyAttributes{
		CN: "server", KeyType: types.KeyTypeTLS, StoreType: types.StoreAWSKMS, KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()}, Custody: types.KeyCustodyModeExternal,
	})
	require.NoError(t, err)
	svc := schedulerService(t, b)
	rotate := func() error {
		_, err := svc.RotateKey(t.Context(), &transport.RotateKeyRequest{Backend: "software", KeyID: "server"})
		return err
	}

	aliasErr = errors.New("no kms:CreateAlias")
	require.ErrorIs(t, rotate(), aliasErr)
	require.Equal(t, []string{"key-2"}, removed, "the key without an alias is removed")
	require.Equal(t, uint32(1), currentVersion(t, svc, "server"))

	aliasErr = nil
	require.NoError(t, rotate())
	current := currentVersion(t, svc, "server")
	require.NotEqual(t, uint32(1), current)
	require.Equal(t, "key-3", aliases[fmt.Sprintf("alias/server--v%d", current)])
	require.Equal(t, []string{"key-2"}, removed)
}
