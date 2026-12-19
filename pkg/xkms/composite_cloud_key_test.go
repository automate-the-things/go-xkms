// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

// cloudKeyBackend behaves as the AWS KMS, Azure Key Vault and GCP KMS
// providers do: the private key never leaves the service, so GenerateKey and
// GetKey return no key and the public key is only read through the signer.
type cloudKeyBackend struct {
	*backmocks.MockBackend
}

func (b *cloudKeyBackend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if _, err := b.MockBackend.GenerateKey(ctx, attrs); err != nil {
		return nil, err
	}
	return nil, nil
}

func (b *cloudKeyBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if _, err := b.MockBackend.GetKey(ctx, attrs); err != nil {
		return nil, err
	}
	return nil, nil
}

// TestCompositeGetKey_CloudKeyReturnsPublicKey checks that GenerateRSA and
// GetKey over a cloud provider return a key whose public half is the one the
// provider's signer holds.
func TestCompositeGetKey_CloudKeyReturnsPublicKey(t *testing.T) {
	ctx := context.Background()
	provider := &cloudKeyBackend{MockBackend: backmocks.NewMockBackend()}
	ks, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storagemocks.NewMockCertStorage()})
	require.NoError(t, err)

	attrs := &types.KeyAttributes{
		CN:            "cloud-rsa",
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     backend.STORE_SW,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
	generated, err := ks.GenerateRSA(ctx, attrs)
	require.NoError(t, err)

	signer, err := provider.Signer(ctx, attrs)
	require.NoError(t, err)
	want := signer.Public()

	got, err := ks.GetKey(ctx, attrs)
	require.NoError(t, err)

	for name, key := range map[string]crypto.PrivateKey{"GenerateRSA": generated, "GetKey": got} {
		s, ok := key.(crypto.Signer)
		require.True(t, ok, "%s returned %T", name, key)
		pub, ok := s.Public().(interface{ Equal(x crypto.PublicKey) bool })
		require.True(t, ok, "%s public key %T", name, s.Public())
		require.True(t, pub.Equal(want), "%s returned another public key", name)
	}
}

// TestCompositeGetKey_CloudKeyEqual checks that Equal on a key the cloud
// composite returns ends, and compares the public keys: the key behind it is
// another opaque key of the same composite, which must not be looked up
// again and again.
func TestCompositeGetKey_CloudKeyEqual(t *testing.T) {
	ctx := context.Background()
	provider := &cloudKeyBackend{MockBackend: backmocks.NewMockBackend()}
	ks, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storagemocks.NewMockCertStorage()})
	require.NoError(t, err)

	newAttrs := func(cn string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:            cn,
			KeyType:       backend.KEY_TYPE_SIGNING,
			StoreType:     backend.STORE_SW,
			KeyAlgorithm:  x509.RSA,
			RSAAttributes: &types.RSAAttributes{KeySize: 2048},
		}
	}
	generated, err := ks.GenerateRSA(ctx, newAttrs("cloud-equal"))
	require.NoError(t, err)
	other, err := ks.GenerateRSA(ctx, newAttrs("cloud-other"))
	require.NoError(t, err)
	got, err := ks.GetKey(ctx, newAttrs("cloud-equal"))
	require.NoError(t, err)

	key, ok := got.(interface{ Equal(crypto.PrivateKey) bool })
	require.True(t, ok, "GetKey returned %T", got)
	require.True(t, key.Equal(generated), "the same cloud key must be equal")
	require.False(t, key.Equal(other), "another cloud key must not be equal")
}
