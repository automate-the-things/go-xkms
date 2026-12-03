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
	"encoding/json"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// A tenant's key resolves only when its metadata carries the tenant's owner
// mark: a system key stored under the tenant's encoded name before the
// tenant encoding, or a bare alias with no metadata at all, never signs for
// the tenant and is never deleted on its behalf.
func TestTenantKey_OwnerMustBeVerified(t *testing.T) {
	ctx := context.Background()
	mem, err := storage.NewMemoryBackend()
	require.NoError(t, err)
	touched := 0
	client := &MockKMSClient{
		GetPublicKeyFunc: func(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
			touched++
			return nil, assert.AnError
		},
		ScheduleKeyDeletionFunc: func(context.Context, *kms.ScheduleKeyDeletionInput, ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
			touched++
			return &kms.ScheduleKeyDeletionOutput{}, nil
		},
	}
	b, err := NewBackendWithClient(&Config{Region: "us-east-1", KeyStorage: mem, CertStorage: storage.New()}, client)
	require.NoError(t, err)
	attrs := func(cn string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN: cn, TenantID: "tenant-a", KeyType: backend.KEY_TYPE_SIGNING,
			StoreType: backend.STORE_AWSKMS, KeyAlgorithm: x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		}
	}

	// The pre-upgrade system key: metadata under the literal name, no owner.
	legacy := attrs("release-signing")
	meta, err := json.Marshal(map[string]interface{}{"key_id": "system-key", "key_spec": "ECC_NIST_P256"})
	require.NoError(t, err)
	require.NoError(t, storage.SaveKey(ctx, mem, keyName(legacy), meta))

	_, err = b.Signer(ctx, legacy)
	assert.ErrorIs(t, err, backend.ErrKeyNotFound, "an unmarked system key never signs for the tenant")
	assert.ErrorIs(t, b.DeleteKey(ctx, legacy), backend.ErrKeyNotFound, "nor is it deleted for the tenant")

	// No metadata: the alias alone proves no owner.
	_, err = b.Signer(ctx, attrs("alias-only"))
	assert.ErrorIs(t, err, backend.ErrKeyNotFound, "a bare alias never signs for the tenant")

	assert.Zero(t, touched, "KMS is never asked to use or delete an unowned key")
	_, err = storage.GetKey(ctx, mem, keyName(legacy))
	assert.NoError(t, err, "the system key's metadata stays")
}
