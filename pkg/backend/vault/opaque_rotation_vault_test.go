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

//go:build vault

package vault

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/opaque"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestOpaqueKey_AcrossARotation holds a handle to a Transit key while the key
// is rotated. The signer Vault gives then is of the new version, whose
// signature the public key of the old handle does not verify: that handle
// refuses to sign, and one taken after the rotation signs.
func TestOpaqueKey_AcrossARotation(t *testing.T) {
	ctx := context.Background()
	b, _ := newVaultTestBackend(t)
	attrs := &types.KeyAttributes{
		CN:           "test-handle-rotation",
		KeyType:      backend.KEY_TYPE_SIGNING,
		StoreType:    backend.STORE_VAULT,
		KeyAlgorithm: x509.RSA,
		Hash:         crypto.SHA256,
	}
	_, err := b.GenerateKey(ctx, attrs)
	require.NoError(t, err)

	digest := sha256.Sum256([]byte("signed by the version shown"))
	handle := func() opaque.OpaqueKey {
		pub, err := b.GetKey(ctx, attrs)
		require.NoError(t, err)
		key, err := opaque.NewOpaqueKey(b, attrs, pub)
		require.NoError(t, err)
		return key
	}
	requireSigns := func(key opaque.OpaqueKey) {
		t.Helper()
		sig, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
		require.NoError(t, err)
		pub, ok := key.Public().(*rsa.PublicKey)
		require.True(t, ok, "got %T", key.Public())
		require.NoError(t, rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig))
	}

	old := handle()
	requireSigns(old)

	require.NoError(t, b.RotateKey(ctx, attrs))
	sig, err := old.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
	require.Nil(t, sig)

	requireSigns(handle())
}
