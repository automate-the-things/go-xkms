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
	"errors"
	"slices"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// orderedKeysBackend lists keys in the order given, beside err when a key
// could not be read.
type orderedKeysBackend struct {
	Backend
	keys []*types.KeyAttributes
	err  error
}

func (b *orderedKeysBackend) ListKeys(context.Context) ([]*types.KeyAttributes, error) {
	return b.keys, b.err
}

// orderedKeysProvider is orderedKeysBackend as a key provider.
type orderedKeysProvider struct {
	types.KeyProvider
	*orderedKeysBackend
}

func (p orderedKeysProvider) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	return p.orderedKeysBackend.ListKeys(ctx)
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

// TestLookupUsesTheReadableKeysOfAnIncompleteListing resolves keys on a
// backend that cannot read one of its objects, through the composite backend
// and a tenant's view of it. A key that was read is found. A name, or a
// recorded version, that is not among the keys read may be the unreadable one,
// so its lookup returns the listing error and not "not found".
func TestLookupUsesTheReadableKeysOfAnIncompleteListing(t *testing.T) {
	ctx := context.Background()
	const tenant = "tenant-a"
	unreadable := errors.New("object cannot be read")
	pair := func(cn, tenantID string) *types.KeyAttributes {
		return &types.KeyAttributes{CN: cn, TenantID: tenantID, KeyType: types.KeyTypeSigning, KeyAlgorithm: x509.ECDSA}
	}
	listing := &orderedKeysBackend{err: unreadable, keys: []*types.KeyAttributes{
		pair("k", ""), pair("k", tenant), pair("rotated", ""), pair("rotated", tenant),
	}}
	system := &compositeBackend{backend: orderedKeysProvider{orderedKeysBackend: listing}}
	scoped, err := ScopeBackendToTenant(system, tenant)
	require.NoError(t, err)

	store, err := keyversion.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	for _, owner := range []string{"", tenant} {
		rec := keyversion.Implicit("rotated", "hsm")
		rec.AddCurrent(2, time.Now(), "")
		require.NoError(t, store.CompareAndPut(ctx, owner, "", nil, rec))
	}
	svc := &XKMSService{backends: map[string]Backend{"hsm": system}}
	svc.SetKeyVersionStore(store)

	lookups := map[string]func(b Backend, keyID string) error{
		"findKeyAttrs":      func(b Backend, keyID string) error { _, err := findKeyAttrs(ctx, b, keyID); return err },
		"FindKeyAttributes": func(b Backend, keyID string) error { _, err := FindKeyAttributes(ctx, b, keyID); return err },
		"resolveKey":        func(b Backend, keyID string) error { _, err := svc.resolveKey(ctx, b, "hsm", keyID); return err },
	}
	for view, b := range map[string]Backend{"system": system, "tenant": scoped} {
		for name, lookup := range lookups {
			t.Run(view+" "+name, func(t *testing.T) {
				listing.err = unreadable
				require.NoError(t, lookup(b, "k"))
				err := lookup(b, "absent")
				require.ErrorIs(t, err, unreadable)
				require.NotErrorIs(t, err, ErrKeyNotFound)

				listing.err = nil
				require.NoError(t, lookup(b, "k"))
				require.ErrorIs(t, lookup(b, "absent"), ErrKeyNotFound)
			})
		}
		t.Run(view+" recorded version", func(t *testing.T) {
			listing.err = unreadable
			require.ErrorIs(t, lookups["resolveKey"](b, "rotated"), unreadable)
			listing.err = nil
			require.NoError(t, lookups["resolveKey"](b, "rotated"))
		})
	}

	// Every other caller needs the whole list.
	listing.err = unreadable
	_, err = svc.ListKeys(systemCtx(), "hsm")
	require.ErrorIs(t, err, unreadable)
	_, err = svc.tenantKeyCount(ctx, "")
	require.ErrorIs(t, err, unreadable)
}

// TestFullKeyIDAndASecretKeyBesideAKeyPair selects by type and algorithm, as a
// full Key ID does, beside a key pair of the name: the secret key of that name
// is reached, and one named like a version of the key pair is not. No name
// reaches the latter, since its own is reserved.
func TestFullKeyIDAndASecretKeyBesideAKeyPair(t *testing.T) {
	ctx := context.Background()
	secret := func(cn string) *types.KeyAttributes {
		return &types.KeyAttributes{CN: cn, KeyType: types.KeyTypeSecret, StoreType: types.StorePKCS11, SymmetricAlgorithm: types.SymmetricAES256GCM}
	}
	pair := &types.KeyAttributes{CN: "shared", KeyType: types.KeyTypeSigning, StoreType: types.StorePKCS11, KeyAlgorithm: x509.ECDSA}
	named, versioned := secret("shared"), secret("shared--v2")
	svc := &XKMSService{}

	b := &orderedKeysBackend{keys: []*types.KeyAttributes{pair, named, versioned}}
	k, err := svc.resolveKeySelected(ctx, b, "hsm", "shared", "", kidSelector(named))
	require.NoError(t, err)
	current, err := k.current()
	require.NoError(t, err)
	assert.Same(t, named, current.attrs)

	b.keys = []*types.KeyAttributes{pair, versioned}
	_, err = svc.resolveKeySelected(ctx, b, "hsm", "shared--v2", "", kidSelector(versioned))
	var reserved *keyversion.ReservedKeyIDError
	require.ErrorAs(t, err, &reserved)
	k, err = svc.resolveKeySelected(ctx, b, "hsm", "shared", "", kidSelector(versioned))
	require.NoError(t, err)
	_, err = k.current()
	require.ErrorIs(t, err, ErrKeyNotFound)
	_, err = k.use(2)
	var unknown *keyversion.VersionNotFoundError
	require.ErrorAs(t, err, &unknown)
}
