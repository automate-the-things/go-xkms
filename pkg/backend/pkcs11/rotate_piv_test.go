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

//go:build pkcs11

package pkcs11_test

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestDiscovery_KeyRotation asks the service, as a client does, whether a token
// rotates keys: a generic token does, a PIV token does not, also when its slots
// could not be read.
func TestDiscovery_KeyRotation(t *testing.T) {
	for name, tc := range map[string]struct {
		provision func(*testing.T, string) *pkcs11.Backend
		rotates   bool
	}{
		"generic": {pkcs11.NewProvisionedBackend, true},
		"piv":     {pkcs11.NewUnreadPIVBackend, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			ks, err := xkms.New(&xkms.BackendConfig{
				Backend: tc.provision(t, "discover-rotation-"+name), CertStorage: storage.New(),
			})
			require.NoError(t, err)
			svc, err := xkms.NewService(&xkms.ServiceConfig{
				Backends: map[string]xkms.Backend{"pkcs11": ks},
			})
			require.NoError(t, err)

			info, err := svc.GetBackend(ctx, "pkcs11")
			require.NoError(t, err)
			require.Equal(t, tc.rotates, info.Capabilities.KeyRotation)
			listed, err := svc.ListBackends(ctx)
			require.NoError(t, err)
			require.Len(t, listed, 1)
			require.Equal(t, tc.rotates, listed[0].Capabilities.KeyRotation)
		})
	}
}

// TestCompositeRotateKey_PIVTokenWithUnreadSlots rotates through the composite
// keystore on a PIV token whose slot inventory failed at login. A key's place
// there is its slot, so nothing may be generated or deleted.
func TestCompositeRotateKey_PIVTokenWithUnreadSlots(t *testing.T) {
	ctx := context.Background()
	token := pkcs11.NewUnreadPIVBackend(t, "rotate-unread-piv")
	pkcs11.GenerateForeignSecretKey(t, token, "held", "held")
	before, err := token.ListKeys(ctx)
	require.NoError(t, err)
	ks, err := xkms.New(&xkms.BackendConfig{Backend: token, CertStorage: storage.New()})
	require.NoError(t, err)

	for name, attrs := range map[string]*types.KeyAttributes{
		"AES": {
			CN: "aes", KeyType: types.KeyTypeSecret, StoreType: types.StorePKCS11,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
		},
		"ECDSA": {
			CN: "ecdsa", KeyType: types.KeyTypeSigning, StoreType: types.StorePKCS11,
			KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ks.RotateKey(ctx, attrs)
			require.ErrorIs(t, err, backend.ErrOperationNotSupported)
			require.ErrorContains(t, err, "rotate key in a PIV slot")
			after, err := token.ListKeys(ctx)
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}
