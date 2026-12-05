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

//go:build azurekv

package azurekv

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// A Key Vault key stored before the tenant encoding may carry, as its literal
// name, the encoded name of a tenant's key. It carries no owner mark, so the
// tenant neither imports a new version over it, rotates it nor deletes it.
func TestVaultKey_PreUpgradeKeyAtTenantNameIsNotTheTenants(t *testing.T) {
	ctx := context.Background()
	b, client := testBackend(t)
	attrs := &types.KeyAttributes{
		CN: "release-signing", TenantID: "tenant-a", KeyType: backend.KEY_TYPE_SIGNING,
		StoreType: backend.STORE_AZUREKV, KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	name := providerKeyID(attrs)
	kty, crv := azkeys.KeyTypeEC, azkeys.CurveNameP256
	_, err := client.CreateKey(ctx, name, azkeys.CreateKeyParameters{Kty: &kty, Curve: &crv}, nil)
	require.NoError(t, err)
	before, err := client.GetKey(ctx, name, "", nil)
	require.NoError(t, err)

	params, err := b.GetImportParameters(ctx, attrs, backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(ecKey)
	require.NoError(t, err)
	wrapped, err := b.WrapKey(ctx, der, params)
	require.NoError(t, err)
	assert.ErrorIs(t, b.ImportKey(ctx, attrs, wrapped), backend.ErrKeyAlreadyExists, "the tenant never imports over an unmarked key")
	imported, _ := client.LastImportKey()
	assert.Empty(t, imported, "Key Vault is never asked to import at that name")

	assert.ErrorIs(t, b.RotateKey(ctx, attrs), backend.ErrKeyNotFound, "the tenant never rotates an unmarked key")
	assert.ErrorIs(t, b.Delete(attrs), backend.ErrKeyNotFound, "the tenant never deletes an unmarked key")

	after, err := client.GetKey(ctx, name, "", nil)
	require.NoError(t, err, "the key stays in the vault")
	assert.Equal(t, *before.Key.KID, *after.Key.KID, "and keeps its current version")
}
