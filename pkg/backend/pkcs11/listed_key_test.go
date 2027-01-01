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

//go:build pkcs11

package pkcs11

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/boundkey"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func listedKeyAttrs(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:            cn,
		KeyType:       types.KeyTypeSigning,
		KeyAlgorithm:  x509.ECDSA,
		StoreType:     backend.STORE_PKCS11,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
}

// placeKey generates a key pair and gives both halves the CKA_ID id and the
// CKA_LABEL label, as another program on the token may. It returns the public
// key.
func placeKey(t *testing.T, b *Backend, id, label string) *ecdsa.PublicKey {
	t.Helper()
	attrs := listedKeyAttrs("placed")
	_, err := b.GenerateECDSA(attrs)
	require.NoError(t, err)
	signer, err := b.Signer(context.Background(), attrs)
	require.NoError(t, err)
	public, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
			objects, err := b.findObjectsByClassAndID(session, class, []byte(createKeyID(attrs)))
			if err != nil {
				return err
			}
			require.Len(t, objects, 1)
			if err := b.pool.Ctx().SetAttributeValue(session, objects[0], []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_ID, id),
				pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
			}); err != nil {
				return err
			}
		}
		return nil
	}))
	return public
}

// listedNamed returns the entries of an exact listing named cn.
func listedNamed(t *testing.T, b *Backend, cn string) []*types.KeyAttributes {
	t.Helper()
	all, err := b.ListKeys(boundkey.WithExact(context.Background()))
	require.NoError(t, err)
	var named []*types.KeyAttributes
	for _, entry := range all {
		if entry.CN == cn {
			named = append(named, entry)
		}
	}
	return named
}

// TestSigner_ListedKeysShareALabel: two keys with one label are two entries,
// and each opens the key it was read from.
func TestSigner_ListedKeysShareALabel(t *testing.T) {
	b := newProvisionedBackend(t, "listed-shared-label")
	want := []*ecdsa.PublicKey{placeKey(t, b, "first", "shared.ecdsa"), placeKey(t, b, "second", "shared.ecdsa")}

	entries := listedNamed(t, b, "shared")
	require.Len(t, entries, 2)
	var opened []crypto.PublicKey
	for _, entry := range entries {
		signer, err := b.Signer(boundkey.WithExact(context.Background()), entry)
		require.NoError(t, err)
		opened = append(opened, signer.Public())
	}
	for _, public := range want {
		assert.Condition(t, func() bool {
			return public.Equal(opened[0]) != public.Equal(opened[1])
		}, "one entry opens each key")
	}
}

// TestSigner_ListedKeyWithAnotherID: an entry whose object has another CKA_ID
// than its name derives opens that object, not the one that has the derived
// CKA_ID. A caller that does not ask for the exact object still gets the
// derived one.
func TestSigner_ListedKeyWithAnotherID(t *testing.T) {
	b := newProvisionedBackend(t, "listed-other-id")
	listed := placeKey(t, b, "assigned elsewhere", "publisher.ecdsa")
	derived := placeKey(t, b, "publisher.ecdsa", "stranger.ecdsa")

	entries := listedNamed(t, b, "publisher")
	require.Len(t, entries, 1)
	signer, err := b.Signer(boundkey.WithExact(context.Background()), entries[0])
	require.NoError(t, err)
	assert.True(t, listed.Equal(signer.Public()), "the listed object is opened")

	signer, err = b.Signer(context.Background(), listedKeyAttrs("publisher"))
	require.NoError(t, err)
	assert.True(t, derived.Equal(signer.Public()), "a name alone opens the derived CKA_ID")
}

// TestSigner_ListedKeyNotOneObject: an entry that does not name one object is
// refused, never resolved by its name.
func TestSigner_ListedKeyNotOneObject(t *testing.T) {
	b := newProvisionedBackend(t, "listed-not-one")
	exact := boundkey.WithExact(context.Background())
	placeKey(t, b, "same", "twin.ecdsa")
	placeKey(t, b, "same", "twin.ecdsa")
	placeKey(t, b, "", "nameless.ecdsa")
	placeKey(t, b, "known.ecdsa", "known.ecdsa")

	twins := listedNamed(t, b, "twin")
	require.Len(t, twins, 2)
	nameless := listedNamed(t, b, "nameless")
	require.Len(t, nameless, 1)
	gone := listedKeyAttrs("known")
	boundkey.Mark(gone, []byte("gone"))
	for name, tt := range map[string]struct {
		entry *types.KeyAttributes
		want  error
	}{
		"two objects with one CKA_ID": {twins[0], ErrInvalidKeyAttributes},
		"an object without a CKA_ID":  {nameless[0], ErrInvalidKeyAttributes},
		"an entry without identity":   {listedKeyAttrs("known"), ErrInvalidKeyAttributes},
		"an object that is gone":      {gone, backend.ErrKeyNotFound},
	} {
		signer, err := b.Signer(exact, tt.entry)
		require.ErrorIs(t, err, tt.want, name)
		assert.Nil(t, signer, name)
	}

	plain, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	for _, entry := range plain {
		assert.Nil(t, entry.SealData, "only an exact listing carries an identity")
	}
}
