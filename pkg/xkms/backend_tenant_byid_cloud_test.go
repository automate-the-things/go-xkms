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

package xkms

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// assertScopedByIDLookups proves that a tenant-scoped view resolves a Key ID
// in its own tenant: it gets a signer and a key for its own key by ID, and a
// system key of another name is not reachable from it by ID.
func assertScopedByIDLookups(t *testing.T, kp types.KeyProvider, prefix string) {
	t.Helper()
	ownID, systemID := prefix+"tenant-own", prefix+"system-only"
	ctx := context.Background()
	base, err := New(&BackendConfig{Backend: kp, CertStorage: storage.New()})
	require.NoError(t, err)

	rsaAttrs := func(cn string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:            cn,
			KeyType:       types.KeyTypeSigning,
			KeyAlgorithm:  x509.RSA,
			Hash:          crypto.SHA256,
			RSAAttributes: &types.RSAAttributes{KeySize: 2048},
		}
	}
	_, err = base.GenerateRSA(ctx, rsaAttrs("system-only"))
	require.NoError(t, err)

	scoped := NewTenantScopedBackend(base, "tenant-a")
	_, err = scoped.GenerateRSA(ctx, rsaAttrs("tenant-own"))
	require.NoError(t, err)

	_, err = scoped.GetSignerByID(ctx, systemID)
	require.Error(t, err, "a tenant must not get a signer for a system key by ID")
	_, err = scoped.GetKeyByID(ctx, systemID)
	require.Error(t, err, "a tenant must not get a system key by ID")

	want, err := scoped.Signer(ctx, rsaAttrs("tenant-own"))
	require.NoError(t, err)
	signer, err := scoped.GetSignerByID(ctx, ownID)
	require.NoError(t, err, "a tenant gets its own key by ID")
	pub, ok := signer.Public().(*rsa.PublicKey)
	require.True(t, ok)
	require.True(t, pub.Equal(want.Public()), "the ID resolves to the tenant's own key")

	_, err = scoped.GetKeyByID(ctx, ownID)
	require.NoError(t, err)

	// The unscoped view is the system tenant's: the tenant's key is not
	// reachable from it by ID either.
	_, err = base.GetSignerByID(ctx, ownID)
	require.Error(t, err)
}
