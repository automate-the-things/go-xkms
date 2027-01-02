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
	"errors"
	"testing"

	p11 "github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestDiscovery_KeyRotation asks the service, as a client does, whether a token
// rotates keys: neither a generic token nor a PIV token does.
func TestDiscovery_KeyRotation(t *testing.T) {
	for name, provision := range map[string]func(*testing.T, string) *pkcs11.Backend{
		"generic": pkcs11.NewProvisionedBackend,
		"piv":     pkcs11.NewUnreadPIVBackend,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			ks, err := xkms.New(&xkms.BackendConfig{
				Backend: provision(t, "discover-rotation-"+name), CertStorage: storage.New(),
			})
			require.NoError(t, err)
			svc, err := xkms.NewService(&xkms.ServiceConfig{
				Backends: map[string]xkms.Backend{"pkcs11": ks},
			})
			require.NoError(t, err)

			info, err := svc.GetBackend(ctx, "pkcs11")
			require.NoError(t, err)
			require.False(t, info.Capabilities.KeyRotation)
			listed, err := svc.ListBackends(ctx)
			require.NoError(t, err)
			require.Len(t, listed, 1)
			require.False(t, listed[0].Capabilities.KeyRotation)
		})
	}
}

// TestGenerateKey_VersionNameOnAFixedPIVSlot generates into the one slot of a
// PIV backend. A version name is refused before the token is called, as the new
// key would replace the older version. Every other name, and a version name in
// another slot, goes to the token, which here refuses the login that generates.
func TestGenerateKey_VersionNameOnAFixedPIVSlot(t *testing.T) {
	ctx := context.Background()
	token := pkcs11.NewUnreadPIVBackend(t, "generate-fixed-slot")
	slot := 0x9a
	token.Config().Slot = &slot

	for name, tt := range map[string]struct {
		cn, pivSlot string
		refused     bool
	}{
		"first generation or replacement": {cn: "held"},
		"next version":                    {cn: "held--v2", refused: true},
		"next version, slot named":        {cn: "held--v2", pivSlot: "9a", refused: true},
		"next version in another slot":    {cn: "held--v2", pivSlot: "9c"},
		"not a version name":              {cn: "held--v1"},
	} {
		for algorithm, attrs := range map[string]types.KeyAttributes{
			"ECDSA": {KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()}},
			"RSA":   {KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 2048}},
		} {
			t.Run(name+"/"+algorithm, func(t *testing.T) {
				attrs.CN, attrs.PIVSlot = tt.cn, tt.pivSlot
				attrs.KeyType, attrs.StoreType = types.KeyTypeSigning, types.StorePKCS11
				_, err := token.GenerateKey(ctx, &attrs)
				var answer p11.Error
				if tt.refused {
					require.ErrorIs(t, err, backend.ErrOperationNotSupported)
					require.False(t, errors.As(err, &answer), "the token was called: %v", err)
					return
				}
				require.NotErrorIs(t, err, backend.ErrOperationNotSupported)
				require.ErrorAs(t, err, &answer)
			})
		}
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

	for name, tt := range map[string]struct {
		attrs  *types.KeyAttributes
		reason string
	}{
		"AES": {&types.KeyAttributes{
			CN: "aes", KeyType: types.KeyTypeSecret, StoreType: types.StorePKCS11,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
		}, "rotate symmetric key"},
		"ECDSA": {&types.KeyAttributes{
			CN: "ecdsa", KeyType: types.KeyTypeSigning, StoreType: types.StorePKCS11,
			KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		}, "rotate key in a PIV slot"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ks.RotateKey(ctx, tt.attrs)
			require.ErrorIs(t, err, backend.ErrOperationNotSupported)
			require.ErrorContains(t, err, tt.reason)
			after, err := token.ListKeys(ctx)
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}
