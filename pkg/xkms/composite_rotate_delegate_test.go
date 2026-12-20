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

package xkms_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	backmocks "github.com/jeremyhahn/go-xkms/pkg/backend/mocks"
	storagemocks "github.com/jeremyhahn/go-xkms/pkg/storage/mocks"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/require"
)

// nonRotatingCaps are the capabilities of a key provider without key
// rotation, on which the composite deletes and generates.
func nonRotatingCaps() types.Capabilities {
	return types.Capabilities{Keys: true, Signing: true, Decryption: true}
}

func rotateRSAAttrs(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:            cn,
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     backend.STORE_SW,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
}

// TestCompositeRotateKey_DelegatesToRotatingBackend checks that a backend
// that rotates keys is asked to rotate, and the active key is never deleted
// first (go-xkms#3292).
func TestCompositeRotateKey_DelegatesToRotatingBackend(t *testing.T) {
	ctx := context.Background()
	provider := backmocks.NewMockBackend()
	// Only the Azure and GCP providers rotate in place (go-xkms#3292).
	provider.TypeFunc = func() types.BackendType { return types.BackendTypeAzureKV }
	ks, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storagemocks.NewMockCertStorage()})
	require.NoError(t, err)

	attrs := rotateRSAAttrs("rotate-rsa")
	generated, err := ks.GenerateRSA(ctx, attrs)
	require.NoError(t, err)

	rotated, err := ks.RotateKey(ctx, attrs)
	require.NoError(t, err)
	require.Empty(t, provider.DeleteKeyCalls, "rotation deleted the active key")
	require.Equal(t, []string{"rotate-rsa"}, provider.RotateKeyCalls)
	require.Len(t, provider.GenerateKeyCalls, 1, "rotation generated a second key")

	// The mock's rotation keeps the key: the rotated key is the backend's.
	pub := rotated.(crypto.Signer).Public()
	require.True(t, pub.(interface{ Equal(crypto.PublicKey) bool }).Equal(generated.(crypto.Signer).Public()))
}

// TestCompositeRotateKey_NonRotatingBackendRegenerates checks that a backend
// without key rotation keeps the delete-then-generate path.
func TestCompositeRotateKey_NonRotatingBackendRegenerates(t *testing.T) {
	ctx := context.Background()
	provider := backmocks.NewMockBackend()
	provider.CapabilitiesFunc = nonRotatingCaps
	ks, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storagemocks.NewMockCertStorage()})
	require.NoError(t, err)

	attrs := rotateRSAAttrs("rotate-rsa-plain")
	_, err = ks.GenerateRSA(ctx, attrs)
	require.NoError(t, err)

	rotated, err := ks.RotateKey(ctx, attrs)
	require.NoError(t, err)
	require.NotNil(t, rotated)
	require.Len(t, provider.DeleteKeyCalls, 1)
	require.Empty(t, provider.RotateKeyCalls)
	require.Len(t, provider.GenerateKeyCalls, 2)
}

// TestCompositeRotateKey_SymmetricUnsupportedDeletesNothing checks that a
// symmetric rotation on a backend that holds no symmetric keys is refused
// before anything is deleted or rotated.
func TestCompositeRotateKey_SymmetricUnsupportedDeletesNothing(t *testing.T) {
	ctx := context.Background()
	for _, rotates := range []bool{true, false} {
		provider := backmocks.NewMockBackend()
		provider.CapabilitiesFunc = func() types.Capabilities {
			return types.Capabilities{Keys: true, KeyRotation: rotates}
		}
		ks, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storagemocks.NewMockCertStorage()})
		require.NoError(t, err)

		attrs := &types.KeyAttributes{
			CN:                 "rotate-aes",
			KeyType:            backend.KEY_TYPE_SECRET,
			StoreType:          backend.STORE_SW,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
		}
		_, err = ks.RotateKey(ctx, attrs)
		require.ErrorIs(t, err, xkms.ErrSymmetricNotSupported)
		require.Empty(t, provider.DeleteKeyCalls, "KeyRotation=%v", rotates)
		require.Empty(t, provider.RotateKeyCalls, "KeyRotation=%v", rotates)
	}
}
