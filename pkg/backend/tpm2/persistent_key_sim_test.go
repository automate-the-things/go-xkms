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

//go:build tpm_simulator

package tpm2

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// persistentKeyAttrs returns the attributes of an ECDSA P-256 CA key kept at
// the owner-hierarchy persistent handle.
func persistentKeyAttrs(cn string, handle tpm2.TPMHandle) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:            cn,
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeCA,
		StoreType:     types.StoreTPM2,
		Hash:          crypto.SHA256,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		TPMAttributes: &types.TPMAttributes{PersistentHandle: handle},
	}
}

// signVerifies signs a digest with signer and reports whether the signature
// verifies against want, so a pass proves the TPM used that very key.
func signVerifies(t *testing.T, signer crypto.Signer, want *ecdsa.PublicKey) bool {
	t.Helper()
	digest := sha256.Sum256([]byte("persistent CA key"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	return ecdsa.VerifyASN1(want, digest[:], sig)
}

// TestGetKey_PersistentHandleOutlivesBlobs: a key kept at a persistent handle
// is found and signs again after every blob of it is deleted, as a wipe of
// the data directory deletes them.
func TestGetKey_PersistentHandleOutlivesBlobs(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	const handle = tpm2.TPMHandle(0x81000110)

	attrs := persistentKeyAttrs("persistent-root", handle)
	key, err := backend.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	first, ok := key.(crypto.Signer).Public().(*ecdsa.PublicKey)
	require.True(t, ok)

	require.NoError(t, backend.keyBackend.Delete(attrs))
	_, err = backend.keyBackend.Get(attrs, store.FSEXT_PRIVATE_BLOB)
	require.ErrorIs(t, err, store.ErrBlobNotFound, "the wipe must delete the key's blobs")

	signer, err := backend.Signer(ctx, persistentKeyAttrs("persistent-root", handle))
	require.NoError(t, err, "the key must be found at its handle without its blobs")
	again, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, first.Equal(again), "the public key must be unchanged")
	assert.True(t, signVerifies(t, signer, first), "the key at the handle must sign")
}

// TestPersist_OccupiedHandleRefused: a handle that already holds an object is
// never overwritten, and the refused key leaves no blobs behind.
func TestPersist_OccupiedHandleRefused(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	const handle = tpm2.TPMHandle(0x81000111)

	key, err := backend.GenerateKey(ctx, persistentKeyAttrs("first", handle))
	require.NoError(t, err)
	first, ok := key.(crypto.Signer).Public().(*ecdsa.PublicKey)
	require.True(t, ok)

	second := persistentKeyAttrs("second", handle)
	_, err = backend.GenerateKey(ctx, second)
	require.ErrorIs(t, err, ErrPersistentHandleOccupied)
	_, err = backend.keyBackend.Get(second, store.FSEXT_PRIVATE_BLOB)
	require.ErrorIs(t, err, store.ErrBlobNotFound, "a refused key must leave no blobs")

	signer, err := backend.Signer(ctx, persistentKeyAttrs("first", handle))
	require.NoError(t, err)
	assert.True(t, signVerifies(t, signer, first), "the first key must still be the one at the handle")
}

// TestGetKey_EmptyPersistentHandleNotFound: a handle holding nothing is a key
// that does not exist yet, which is what lets the CA generate it.
func TestGetKey_EmptyPersistentHandleNotFound(t *testing.T) {
	backend := simSigningBackend(t)
	_, err := backend.GetKey(context.Background(), persistentKeyAttrs("absent", 0x81000112))
	require.ErrorIs(t, err, ErrKeyNotFound)
}

// TestGetKey_PersistentHandleMismatchRefused: an object at the handle that is
// not the key asked for -- another algorithm, or not a signing key at all --
// is refused, and never reported as a missing key a caller may replace.
func TestGetKey_PersistentHandleMismatchRefused(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	const handle = tpm2.TPMHandle(0x81000113)

	_, err := backend.GenerateKey(ctx, persistentKeyAttrs("ecdsa-key", handle))
	require.NoError(t, err)

	t.Run("other algorithm", func(t *testing.T) {
		rsaAttrs := persistentKeyAttrs("ecdsa-key", handle)
		rsaAttrs.KeyAlgorithm = x509.RSA
		rsaAttrs.ECCAttributes = nil
		rsaAttrs.RSAAttributes = &types.RSAAttributes{KeySize: 2048}
		_, err := backend.GetKey(ctx, rsaAttrs)
		require.ErrorIs(t, err, ErrPersistentKeyMismatch)
		assert.False(t, errors.Is(err, ErrKeyNotFound))
	})

	t.Run("other curve", func(t *testing.T) {
		p384 := persistentKeyAttrs("ecdsa-key", handle)
		p384.ECCAttributes = &types.ECCAttributes{Curve: elliptic.P384()}
		_, err := backend.GetKey(ctx, p384)
		require.ErrorIs(t, err, ErrPersistentKeyMismatch)
	})

	t.Run("storage key", func(t *testing.T) {
		srk := backend.SRKAttributes().TPMAttributes.Handle
		_, err := backend.GetKey(ctx, persistentKeyAttrs("srk", srk))
		require.ErrorIs(t, err, ErrPersistentKeyMismatch)
		assert.False(t, errors.Is(err, ErrKeyNotFound))
	})
}

// TestPersistentHandle_TenantRefused: a persistent handle is one slot of the
// whole TPM, so a tenant's key may neither take one nor read one.
func TestPersistentHandle_TenantRefused(t *testing.T) {
	f := newScopedFixture(t)
	const handle = tpm2.TPMHandle(0x81000114)

	attrs := ecKey("tenant-a", "tenant-root", "")
	attrs.TPMAttributes = &types.TPMAttributes{PersistentHandle: handle}
	_, err := f.backend.GenerateKey(f.ctx, attrs)
	require.ErrorIs(t, err, ErrPersistentHandleTenant)

	_, err = f.backend.GetKey(f.ctx, attrs)
	require.ErrorIs(t, err, ErrPersistentHandleTenant)
}
