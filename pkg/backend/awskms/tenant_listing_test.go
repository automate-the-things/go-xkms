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

package awskms

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Two tenants may each hold a key with the same common name. Each key is its
// own AWS KMS key, and the listing names the tenant that owns it, so a
// tenant-scoped lookup finds the tenant's key and only that key.
func TestListKeys_TenantsSharingACommonNameKeepTheirOwnKeys(t *testing.T) {
	mem, err := storage.NewMemoryBackend()
	require.NoError(t, err)
	created := 0
	var aliases []string
	client := &MockKMSClient{
		CreateKeyFunc: func(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			created++
			return &kms.CreateKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String(fmt.Sprintf("key-%d", created))}}, nil
		},
		CreateAliasFunc: func(_ context.Context, in *kms.CreateAliasInput, _ ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
			aliases = append(aliases, aws.ToString(in.AliasName))
			return &kms.CreateAliasOutput{}, nil
		},
	}
	b, err := NewBackendWithClient(&Config{Region: "us-east-1", KeyStorage: mem, CertStorage: storage.New()}, client)
	require.NoError(t, err)

	attrs := func(tenant string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN: "release-signing", TenantID: tenant, KeyType: backend.KEY_TYPE_SIGNING,
			StoreType: backend.STORE_AWSKMS, KeyAlgorithm: x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		}
	}
	_, err = b.CreateKey(attrs("tenant-a"))
	require.NoError(t, err)
	_, err = b.CreateKey(attrs("tenant-b"))
	require.NoError(t, err, "a second tenant's key of the same name is its own key")
	require.Len(t, aliases, 2)
	assert.NotEqual(t, aliases[0], aliases[1])

	keys, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	owners := map[string]string{}
	for _, k := range keys {
		owners[k.TenantID] = k.CN
	}
	assert.Equal(t, map[string]string{"tenant-a": "release-signing", "tenant-b": "release-signing"}, owners)
}
