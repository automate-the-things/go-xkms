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

package xkms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

// unmarshalablePublicKey is a public key x509 cannot encode.
type unmarshalablePublicKey struct{ material []byte }

// A repository signer pins a private copy of its public key: a key that
// cannot be copied is refused, never pinned as the backend's own value.
func TestCopyPublicKey_RefusesAKeyItCannotCopy(t *testing.T) {
	backendKey := &unmarshalablePublicKey{material: []byte{1, 2, 3}}
	pub, err := copyPublicKey(backendKey)
	require.Error(t, err)
	require.Nil(t, pub, "no key is pinned when the copy fails")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	copied, err := copyPublicKey(key.Public())
	require.NoError(t, err)
	copiedKey, ok := copied.(*ecdsa.PublicKey)
	require.True(t, ok)
	require.True(t, key.PublicKey.Equal(copiedKey))
	require.NotSame(t, &key.PublicKey, copiedKey, "the pinned key is a copy, not the backend's value")
}
