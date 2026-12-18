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

//go:build azurekv || gcpkms

package ca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// generateCountingBackend counts key generation on a cloud backend and
// keeps its AdoptKey, so a test sees that a CA adopts and never generates.
type generateCountingBackend struct {
	xkms.Backend
	adopter   types.KeyAdopter
	generates int
}

func (b *generateCountingBackend) AdoptKey(ctx context.Context, attrs *types.KeyAttributes, expected crypto.PublicKey) error {
	return b.adopter.AdoptKey(ctx, attrs, expected)
}

func (b *generateCountingBackend) GenerateRSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.generates++
	return b.Backend.GenerateRSA(ctx, attrs)
}

func (b *generateCountingBackend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.generates++
	return b.Backend.GenerateECDSA(ctx, attrs)
}

func (b *generateCountingBackend) GenerateEd25519(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.generates++
	return b.Backend.GenerateEd25519(ctx, attrs)
}

// assertCAAdoptsConfiguredKey (go-xkms#3292) runs the CA key path over a
// cloud backend holding two keys made before keys carried their owner:
// configuredCN, which the CA's configuration names, and otherCN, which it
// does not. The configured key is adopted and used; the other is refused
// with ErrKeyNotAdopted; nothing is generated.
func assertCAAdoptsConfiguredKey(t *testing.T, raw types.KeyProvider, store types.StoreType, configuredCN, otherCN string) {
	t.Helper()
	ctx := context.Background()
	cloud, err := xkms.New(&xkms.BackendConfig{Backend: raw, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	adopter, ok := cloud.(types.KeyAdopter)
	require.True(t, ok)
	counting := &generateCountingBackend{Backend: cloud, adopter: adopter}
	ca := &CA{
		config: &MultiIdentityCAConfig{Identity: []Identity{{Subject: Subject{CommonName: configuredCN}}}},
		identityKeystores: map[string]map[types.StoreType]xkms.Backend{
			configuredCN: {store: counting},
			otherCN:      {store: counting},
		},
	}
	attrs := func(cn string) *types.KeyAttributes {
		return &types.KeyAttributes{CN: cn, KeyType: types.KeyTypeCA, StoreType: store, KeyAlgorithm: x509.RSA}
	}

	_, err = cloud.GetKey(ctx, attrs(configuredCN))
	require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted, "the key exists without our owner")

	// A key that is not the pinned or certified one is refused before
	// anything is written: it keeps no owner, so its rightful tenant can
	// still adopt it (go-xkms#3292, #3409, #3411).
	wrong, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pin, err := RootSPKIPin(&wrong.PublicKey)
	require.NoError(t, err)
	ca.config.ExpectedRootSPKI = pin
	_, err = ca.getPinnedCAKey(ctx, attrs(configuredCN))
	var mismatch *RootMismatchError
	require.ErrorAs(t, err, &mismatch, "a key that is not the pinned one is refused")
	_, err = cloud.GetKey(ctx, attrs(configuredCN))
	require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted, "a key refused by the pin keeps no owner")
	ca.config.ExpectedRootSPKI = ""
	otherCert := &x509.Certificate{PublicKey: &wrong.PublicKey, Subject: pkix.Name{CommonName: configuredCN}}
	_, err = ca.adoptStoredCAKey(ctx, counting, attrs(configuredCN), backendpkg.ErrKeyNotAdopted,
		expectKey(expectCert(attrs(configuredCN), otherCert)))
	require.ErrorIs(t, err, ErrKeyCertMismatch, "a key that is not the certificate's is refused")
	_, err = cloud.GetKey(ctx, attrs(configuredCN))
	require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted, "a key refused by the certificate keeps no owner")

	key, err := ca.getOrGenerateCAKey(ctx, attrs(configuredCN))
	require.NoError(t, err, "the CA adopts the key its configuration names")
	signer, ok := key.(crypto.Signer)
	require.True(t, ok)
	_, err = signer.Sign(nil, make([]byte, 32), crypto.SHA256)
	require.NoError(t, err, "the adopted key signs")
	_, err = cloud.GetKey(ctx, attrs(configuredCN))
	require.NoError(t, err, "the key now carries our owner")

	_, err = ca.getOrGenerateCAKey(ctx, attrs(otherCN))
	require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted, "a key the configuration does not name is refused")
	_, err = ca.getPinnedCAKey(ctx, attrs(otherCN))
	require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted)
	_, err = cloud.GetKey(ctx, attrs(otherCN))
	require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted, "a refused key is not adopted")

	require.False(t, ca.configuresKey(""))
	require.Zero(t, counting.generates, "nothing is generated")
}
