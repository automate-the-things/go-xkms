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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
