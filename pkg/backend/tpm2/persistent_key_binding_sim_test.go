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

//go:build tpm_simulator

package tpm2

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// byIDAttrs are the attributes a delete by key ID presents: the key ID
// cannot carry a persistent handle.
func byIDAttrs(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:           cn,
		KeyAlgorithm: x509.ECDSA,
		KeyType:      types.KeyTypeCA,
		StoreType:    types.StoreTPM2,
	}
}

// evictBehindBackend evicts what handle holds without the backend, as a
// delete that stopped part way or an operator's tool would.
func evictBehindBackend(t *testing.T, backend *Backend, cn string, handle tpm2.TPMHandle) {
	t.Helper()
	name, _, err := backend.tpm.ReadHandle(handle)
	require.NoError(t, err)
	attrs := persistentKeyAttrs(cn, handle)
	attrs.Parent = backend.srkAttrs
	require.NoError(t, evictPersistentObject(backend.tpm, attrs, handle, name))
}

// handleEmpty reports whether handle holds no object.
func handleEmpty(t *testing.T, backend *Backend, handle tpm2.TPMHandle) bool {
	t.Helper()
	_, _, err := backend.tpm.ReadHandle(handle)
	if err == nil {
		return false
	}
	require.True(t, pkgtpm2.IsMissingHandle(err), "unexpected ReadHandle error: %v", err)
	return true
}

// TestDeleteKey_PersistentByIDEvicts: a delete whose attributes carry no
// handle (the by-ID path) finds the handle from the key's record and evicts
// the key, so it no longer signs.
func TestDeleteKey_PersistentByIDEvicts(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	const handle = tpm2.TPMHandle(0x81000120)

	_, err := backend.GenerateKey(ctx, persistentKeyAttrs("by-id", handle))
	require.NoError(t, err)

	require.NoError(t, backend.DeleteKey(ctx, byIDAttrs("by-id")))

	assert.True(t, handleEmpty(t, backend, handle), "the key must be evicted, not left signing")
	_, err = backend.GetKey(ctx, persistentKeyAttrs("by-id", handle))
	require.ErrorIs(t, err, ErrKeyNotFound)
	_, err = backend.keyBackend.Get(persistentKeyAttrs("by-id", handle), store.FSEXT_PERSISTENT_HANDLE)
	require.ErrorIs(t, err, store.ErrBlobNotFound, "the record goes with the key")
}

// TestDeleteKey_PersistentReusedSlotRefused: a handle now holding another
// key of the same algorithm is never evicted by a delete of the former one.
func TestDeleteKey_PersistentReusedSlotRefused(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	const handle = tpm2.TPMHandle(0x81000121)

	_, err := backend.GenerateKey(ctx, persistentKeyAttrs("former", handle))
	require.NoError(t, err)
	evictBehindBackend(t, backend, "former", handle)
	_, err = backend.GenerateKey(ctx, persistentKeyAttrs("replacement", handle))
	require.NoError(t, err)

	require.ErrorIs(t, backend.DeleteKey(ctx, persistentKeyAttrs("former", handle)), ErrPersistentKeyMismatch)
	require.ErrorIs(t, backend.DeleteKey(ctx, byIDAttrs("former")), ErrPersistentKeyMismatch)

	_, err = backend.GetKey(ctx, persistentKeyAttrs("replacement", handle))
	require.NoError(t, err, "the replacement must stay in place")
}

// TestDeleteKey_PersistentWithoutRecordRefused: with the record gone (a
// wiped store) what the handle holds cannot be shown to be the key, so it is
// not evicted.
func TestDeleteKey_PersistentWithoutRecordRefused(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	const handle = tpm2.TPMHandle(0x81000122)

	attrs := persistentKeyAttrs("wiped", handle)
	_, err := backend.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	require.NoError(t, backend.keyBackend.Delete(attrs))

	require.ErrorIs(t, backend.DeleteKey(ctx, persistentKeyAttrs("wiped", handle)), ErrPersistentKeyOwnership)
	assert.False(t, handleEmpty(t, backend, handle))
}

// failDeleteOnce fails the first Delete, as storage failing right after the
// evict would.
type failDeleteOnce struct {
	store.KeyBackend
	failed bool
}

var errInjectedDelete = errors.New("injected blob delete failure")

func (f *failDeleteOnce) Delete(attrs *types.KeyAttributes) error {
	if !f.failed {
		f.failed = true
		return errInjectedDelete
	}
	return f.KeyBackend.Delete(attrs)
}

// TestDeleteKey_PersistentResumesAfterEvict: a delete whose blob delete
// fails after the evict is finished by a retry, so no blob that could load
// the key under its parent is left behind.
func TestDeleteKey_PersistentResumesAfterEvict(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	const handle = tpm2.TPMHandle(0x81000123)

	attrs := persistentKeyAttrs("resumed", handle)
	_, err := backend.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	keys := backend.keyBackend
	backend.keyBackend = &failDeleteOnce{KeyBackend: keys}

	require.ErrorIs(t, backend.DeleteKey(ctx, persistentKeyAttrs("resumed", handle)), errInjectedDelete)
	require.True(t, handleEmpty(t, backend, handle), "the first delete evicted the key")

	require.NoError(t, backend.DeleteKey(ctx, byIDAttrs("resumed")), "a retry must finish the delete")
	_, err = keys.Get(attrs, store.FSEXT_PRIVATE_BLOB)
	require.ErrorIs(t, err, store.ErrBlobNotFound, "the private blob must be gone")
	_, err = keys.Get(attrs, store.FSEXT_PERSISTENT_HANDLE)
	require.ErrorIs(t, err, store.ErrBlobNotFound, "the record must be gone")
}

// TestKeyCustody_PersistentReusedSlotRefused: custody is never answered from
// another object than the one the key was made persistent as.
func TestKeyCustody_PersistentReusedSlotRefused(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	const handle = tpm2.TPMHandle(0x81000124)

	_, err := backend.GenerateKey(ctx, persistentKeyAttrs("custody-former", handle))
	require.NoError(t, err)
	evictBehindBackend(t, backend, "custody-former", handle)
	_, err = backend.GenerateKey(ctx, persistentKeyAttrs("custody-replacement", handle))
	require.NoError(t, err)

	custody, err := backend.KeyCustody(ctx, persistentKeyAttrs("custody-former", handle))
	require.ErrorIs(t, err, ErrPersistentKeyMismatch)
	assert.Equal(t, types.KeyCustodyReport{}, custody)
}

// TestDeriveKeyECDH_PersistentHandleRefused: ECDH would load the key from its
// blobs, not the object custody judges, so it is refused.
func TestDeriveKeyECDH_PersistentHandleRefused(t *testing.T) {
	backend := simSigningBackend(t)
	_, err := backend.DeriveKeyECDH(context.Background(), persistentKeyAttrs("ecdh", tpm2.TPMHandle(0x81000125)), []byte{0x04}, nil)
	require.ErrorIs(t, err, ErrPersistentKeyECDH)
}

// TestGenerateKey_PersistentNonSigningKeyRefused: a key lookup and deletion
// could never accept is refused before any blob is made or the handle taken.
func TestGenerateKey_PersistentNonSigningKeyRefused(t *testing.T) {
	backend := simSigningBackend(t)
	for i, kt := range []types.KeyType{types.KeyTypeEncryption, types.KeyTypeLAK} {
		handle := tpm2.TPMHandle(0x81000126 + i)
		attrs := persistentKeyAttrs("non-signing", handle)
		attrs.KeyType = kt

		_, err := backend.GenerateKey(context.Background(), attrs)
		require.ErrorIs(t, err, ErrPersistentKeyUsage, "%v", kt)
		assert.True(t, handleEmpty(t, backend, handle), "%v: the handle must stay free", kt)
		_, err = backend.keyBackend.Get(attrs, store.FSEXT_PRIVATE_BLOB)
		require.ErrorIs(t, err, store.ErrBlobNotFound, "%v: no blob may be made", kt)
	}
}
