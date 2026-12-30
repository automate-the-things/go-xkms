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
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestKeyCustody_PersistentHandleWithoutBlobs: the custody of a key kept at a
// persistent handle is read from the object at that handle, so a CA that
// requires a non-exportable key still starts after its blobs are wiped.
func TestKeyCustody_PersistentHandleWithoutBlobs(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	const handle = tpm2.TPMHandle(0x81000115)

	attrs := persistentKeyAttrs("persistent-custody", handle)
	_, err := backend.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	before, err := backend.KeyCustody(ctx, persistentKeyAttrs("persistent-custody", handle))
	require.NoError(t, err)

	require.NoError(t, backend.keyBackend.Delete(attrs))

	after, err := backend.KeyCustody(ctx, persistentKeyAttrs("persistent-custody", handle))
	require.NoError(t, err, "custody must be read from the handle without the blobs")
	assert.Equal(t, before, after)
	assert.Equal(t, types.KeyNonExportable, after.Exportability, "a TPM-generated key is not exportable")
}

// TestKeyCustody_EmptyPersistentHandleFails: no object at the handle is no
// custody answer, never a default one.
func TestKeyCustody_EmptyPersistentHandleFails(t *testing.T) {
	backend := simSigningBackend(t)
	custody, err := backend.KeyCustody(context.Background(), persistentKeyAttrs("absent", tpm2.TPMHandle(0x81000117)))
	require.ErrorIs(t, err, ErrKeyNotFound)
	assert.Equal(t, types.KeyCustodyReport{}, custody)
}

// TestDeleteKey_PersistentHandleEvicted: deleting a key kept at a persistent
// handle evicts it from the TPM, so it is gone and the handle can be used
// again; deleting the blobs alone would leave the key signing.
func TestDeleteKey_PersistentHandleEvicted(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	const handle = tpm2.TPMHandle(0x81000116)

	_, err := backend.GenerateKey(ctx, persistentKeyAttrs("persistent-delete", handle))
	require.NoError(t, err)

	require.NoError(t, backend.DeleteKey(ctx, persistentKeyAttrs("persistent-delete", handle)))

	_, err = backend.GetKey(ctx, persistentKeyAttrs("persistent-delete", handle))
	require.ErrorIs(t, err, ErrKeyNotFound, "the evicted key must be gone")
	_, err = backend.GenerateKey(ctx, persistentKeyAttrs("persistent-delete", handle))
	require.NoError(t, err, "the freed handle must take a new key")
}

// TestDeleteKey_PersistentHandleTenantRefused: a tenant cannot evict what a
// persistent handle holds.
func TestDeleteKey_PersistentHandleTenantRefused(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	const handle = tpm2.TPMHandle(0x81000118)

	_, err := backend.GenerateKey(ctx, persistentKeyAttrs("system-key", handle))
	require.NoError(t, err)

	attrs := persistentKeyAttrs("system-key", handle)
	attrs.TenantID = "tenant-a"
	require.ErrorIs(t, backend.DeleteKey(ctx, attrs), ErrPersistentHandleTenant)

	_, err = backend.GetKey(ctx, persistentKeyAttrs("system-key", handle))
	require.NoError(t, err, "the refused delete must leave the key in place")
}
