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

package xkms_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
)

// TestCompositeRotateKey_SecretKeyOnAToken rotates an AES key on a generic
// PKCS#11 token. The token then holds one key, under the old name: neither the
// old object nor a temporary one is left, and what the old key encrypted does
// not decrypt.
func TestCompositeRotateKey_SecretKeyOnAToken(t *testing.T) {
	ctx := context.Background()
	tok := softhsmtest.Provision(t, "rotate-secret-key")
	token, err := pkcs11.NewBackend(&pkcs11.Config{
		Library:     tok.Library,
		TokenLabel:  tok.Label,
		PIN:         secrettest.Literal(t, []byte(tok.UserPIN)),
		SOPIN:       secrettest.Literal(t, []byte(tok.SOPIN)),
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, token.Close()) })
	require.NoError(t, token.Login())

	ks := newRotationKeyStore(t, token)
	attrs := rotationSymmetricAttrs()
	_, err = token.GenerateSymmetricKey(ctx, attrs)
	require.NoError(t, err)
	old, err := token.SymmetricEncrypter(ctx, attrs)
	require.NoError(t, err)
	sealed, err := old.Encrypt([]byte("sealed before the rotation"), nil)
	require.NoError(t, err)

	key, err := ks.RotateKey(ctx, attrs)
	require.NoError(t, err)
	require.NotNil(t, key)
	requireOnlyKey(t, token, attrs.CN)

	current, err := token.SymmetricEncrypter(ctx, attrs)
	require.NoError(t, err)
	_, err = current.Decrypt(sealed, nil)
	require.Error(t, err, "the name still holds the old key")
	sealed, err = current.Encrypt([]byte("sealed after the rotation"), nil)
	require.NoError(t, err)
	opened, err := current.Decrypt(sealed, nil)
	require.NoError(t, err)
	require.Equal(t, "sealed after the rotation", string(opened))
}
