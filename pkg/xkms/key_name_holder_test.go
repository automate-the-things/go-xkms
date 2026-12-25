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

package xkms

import (
	"context"
	"crypto/x509"
	"slices"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// orderedKeysBackend lists keys in the order given.
type orderedKeysBackend struct {
	Backend
	keys []*types.KeyAttributes
}

func (b *orderedKeysBackend) ListKeys(context.Context) ([]*types.KeyAttributes, error) {
	return b.keys, nil
}

// TestKeyPairKeepsItsNameFromASecretKey resolves a name that a key pair and
// secret keys share, in both listing orders: it is the key pair's, and no
// version of the secret key is taken for one of its versions. A secret key
// another tenant holds, or one alone under its name, is resolved as before.
func TestKeyPairKeepsItsNameFromASecretKey(t *testing.T) {
	ctx := context.Background()
	secret := func(cn, tenant string) *types.KeyAttributes {
		return &types.KeyAttributes{CN: cn, TenantID: tenant, KeyType: types.KeyTypeSecret, SymmetricAlgorithm: types.SymmetricAES256GCM}
	}
	pair := &types.KeyAttributes{CN: "shared", KeyType: types.KeyTypeSigning, KeyAlgorithm: x509.ECDSA}
	// A secret key that is not AES is listed without an algorithm.
	generic := &types.KeyAttributes{CN: "shared", KeyType: types.KeyTypeSecret}
	alone, other := secret("alone", ""), secret("shared", "tenant-a")

	keys := []*types.KeyAttributes{secret("shared", ""), generic, pair, secret("shared--v2", ""), nil, alone, other}
	backward := slices.Clone(keys)
	slices.Reverse(backward)

	svc := &XKMSService{}
	for name, order := range map[string][]*types.KeyAttributes{"forward": keys, "backward": backward} {
		t.Run(name, func(t *testing.T) {
			b := &orderedKeysBackend{keys: order}

			k, err := svc.resolveKey(ctx, b, "hsm", "shared")
			require.NoError(t, err)
			assert.Equal(t, map[uint32]*types.KeyAttributes{1: pair}, k.present)

			for keyID, want := range map[string]*types.KeyAttributes{"shared": pair, "alone": alone} {
				found, err := findKeyAttrs(ctx, b, keyID)
				require.NoError(t, err)
				assert.Same(t, want, found)
				found, err = FindKeyAttributes(ctx, b, keyID)
				require.NoError(t, err)
				assert.Same(t, want, found)
			}

			listed, err := svc.appendPagedKeys(ctx, nil, b, "hsm", order)
			require.NoError(t, err)
			var attrs []*types.KeyAttributes
			for _, key := range listed {
				attrs = append(attrs, key.attrs)
				assert.Equal(t, uint32(1), key.version)
			}
			assert.ElementsMatch(t, []*types.KeyAttributes{pair, alone, other}, attrs)
		})
	}
}

// TestSecretKeyOfAnotherOwnerIsNoServiceKey lists the node's wrapping keys and
// a token's foreign secret key beside the service's keys: none of the three is
// resolved, listed, rotated or counted. A key pair of a wrapping key's name,
// and a tenant's own secret key of it, are the service's as before.
func TestSecretKeyOfAnotherOwnerIsNoServiceKey(t *testing.T) {
	ctx := context.Background()
	secret := func(cn, tenant string, store types.StoreType, algorithm types.SymmetricAlgorithm) *types.KeyAttributes {
		return &types.KeyAttributes{CN: cn, TenantID: tenant, KeyType: types.KeyTypeSecret, StoreType: store, SymmetricAlgorithm: algorithm}
	}
	own := secret("aes", "", types.StorePKCS11, types.SymmetricAES256GCM)
	hidden := []*types.KeyAttributes{
		secret(seal.SealKeyCN, "", types.StorePKCS11, types.SymmetricAES256GCM),
		secret(seal.SealKeyCN+"--v2", "", types.StoreSoftware, types.SymmetricAES256GCM),
		secret(frostWrapKeyCN, qrdbsdk.SystemTenantID, types.StoreSoftware, types.SymmetricAES256GCM),
		secret("foreign", "", types.StorePKCS11, ""),
	}
	b := &orderedKeysBackend{keys: append(slices.Clone(hidden), own)}
	svc := &XKMSService{backends: map[string]Backend{"hsm": b}}

	for _, attrs := range hidden {
		_, err := findKeyAttrs(ctx, b, attrs.CN)
		require.ErrorIs(t, err, ErrKeyNotFound, attrs.CN)
		name := keyversion.BaseKeyID(attrs.CN)
		_, err = FindKeyAttributes(ctx, b, name)
		require.ErrorIs(t, err, ErrKeyNotFound, attrs.CN)
		_, err = svc.resolveKeySelected(ctx, b, "hsm", name, "", kidSelector(attrs))
		require.ErrorIs(t, err, ErrKeyNotFound, attrs.CN)
	}
	listed, err := svc.appendPagedKeys(ctx, nil, b, "hsm", b.keys)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Same(t, own, listed[0].attrs)
	assert.Equal(t, []string{"aes"}, tenantKeyIDs(b.keys, ""))
	assert.Equal(t, []*types.KeyAttributes{own}, serviceKeys(b.keys))
	count, err := svc.tenantKeyCount(ctx, "")
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)

	pair := &types.KeyAttributes{CN: seal.SealKeyCN, KeyType: types.KeyTypeSigning, KeyAlgorithm: x509.ECDSA}
	tenants := secret(frostWrapKeyCN, "tenant-a", types.StoreSoftware, types.SymmetricAES256GCM)
	kept := []*types.KeyAttributes{pair, tenants}
	assert.Equal(t, kept, keyNameHolders(kept))
}

// TestWrappingKeyIsRefusedByAttributes names the wrapping keys in the calls
// that take key attributes or a key ID and skip the listing.
func TestWrappingKeyIsRefusedByAttributes(t *testing.T) {
	aes := types.SymmetricAES256GCM
	for name, attrs := range map[string]*types.KeyAttributes{
		"barrier":            {CN: seal.SealKeyCN, SymmetricAlgorithm: aes},
		"FROST":              {CN: frostWrapKeyCN, SymmetricAlgorithm: aes},
		"a version":          {CN: seal.SealKeyCN + "--v2", SymmetricAlgorithm: aes},
		"no algorithm named": {CN: seal.SealKeyCN},
		"a tenant":           {CN: frostWrapKeyCN, TenantID: "tenant-a", SymmetricAlgorithm: aes},
	} {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, refuseReservedDestination(attrs), errReservedKey)
			_, err := generateKeyWithAttributes(context.Background(), nil, "hsm", attrs)
			assert.ErrorIs(t, err, errReservedKey)
		})
	}
	assert.NoError(t, refuseReservedDestination(&types.KeyAttributes{CN: seal.SealKeyCN, KeyAlgorithm: x509.ECDSA}))
	assert.NoError(t, refuseReservedDestination(&types.KeyAttributes{CN: "aes", SymmetricAlgorithm: aes}))
}
