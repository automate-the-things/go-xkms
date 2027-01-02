//go:build tpm_simulator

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
	"crypto"
	"crypto/elliptic"
	"crypto/x509"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestNewTPM2KeyProvider_KeyStorageWithoutGuardedWritesFails proves a
// key_storage that cannot make the guarded writes the TPM blob store needs
// refuses the first blob write with a typed error rather than writing it
// unguarded. The refusal comes from the first write made while the TPM is
// provisioned, so the test needs the in-memory simulator.
func TestNewTPM2KeyProvider_KeyStorageWithoutGuardedWritesFails(t *testing.T) {
	unguarded := struct{ storage.Backend }{storage.NewMemory()}
	_, err := newTPM2KeyProvider(map[string]interface{}{
		"key_storage":   unguarded,
		"use_simulator": true,
	})
	var writeErr *store.BlobWriteError
	require.ErrorAs(t, err, &writeErr)
}

// newSimulatorTPM2 builds a TPM 2.0 backend through its factory and closes it
// with the test.
func newSimulatorTPM2(t *testing.T, config map[string]interface{}) *tpm2backend.Backend {
	t.Helper()
	kp, err := newTPM2KeyProvider(config)
	require.NoError(t, err)
	backend, ok := kp.(*tpm2backend.Backend)
	require.True(t, ok, "the factory must return a *tpm2.Backend, got %T", kp)
	t.Cleanup(func() { require.NoError(t, backend.Close()) })
	return backend
}

func tpm2SigningKey(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:            cn,
		StoreType:     types.StoreTPM2,
		KeyType:       types.KeyTypeSigning,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		Hash:          crypto.SHA256,
	}
}

// TestTPM2Factory_ReusesHostTPM proves that a factory given the host's open TPM
// and its key blob store runs over them, and that closing its backend leaves
// the TPM open for the host.
func TestTPM2Factory_ReusesHostTPM(t *testing.T) {
	ctx := t.Context()
	host := newSimulatorTPM2(t, map[string]interface{}{
		"key_storage":   storage.NewMemory(),
		"use_simulator": true,
	})
	reused := newSimulatorTPM2(t, map[string]interface{}{
		"tpm":             host.TPM(),
		"tpm_key_backend": host.KeyBackend(),
		"key_storage":     storage.NewMemory(), // stays unused
		"use_simulator":   true,
	})
	require.Same(t, host.TPM(), reused.TPM())
	require.Same(t, host.KeyBackend(), reused.KeyBackend())

	_, err := reused.GenerateKey(ctx, tpm2SigningKey("reused"))
	require.NoError(t, err)
	require.NoError(t, reused.Close())

	_, err = host.GetKey(ctx, tpm2SigningKey("reused"))
	require.NoError(t, err, "the host must find the key in its own store")
	_, err = host.GenerateKey(ctx, tpm2SigningKey("after-close"))
	require.NoError(t, err, "the host's TPM must still be open")

	for key, object := range map[string]interface{}{"tpm": host.TPM(), "tpm_key_backend": host.KeyBackend()} {
		_, err := newTPM2KeyProvider(map[string]interface{}{key: object, "use_simulator": true})
		require.ErrorIs(t, err, ErrInvalidBackendConfigValue, key)
		require.ErrorContains(t, err, "tpm and tpm_key_backend must be given together", key)
	}
}

// TestTPM2Factory_UsesHostDAOs proves the key blobs are kept in the database
// of the host's DAO factory, not in key_storage.
func TestTPM2Factory_UsesHostDAOs(t *testing.T) {
	ctx := t.Context()
	daos := dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore())
	keyStorage := storage.NewMemory()
	backend := newSimulatorTPM2(t, map[string]interface{}{
		"daos":          daos,
		"key_storage":   keyStorage,
		"use_simulator": true,
	})
	_, err := backend.GenerateKey(ctx, tpm2SigningKey("in-the-database"))
	require.NoError(t, err)

	blobs, err := store.NewBlobStore(slog.New(slog.DiscardHandler), daos)
	require.NoError(t, err)
	names, err := blobs.KeyNames(ctx, store.FSEXT_PRIVATE_BLOB)
	require.NoError(t, err)
	require.NotEmpty(t, names)
	kept, err := keyStorage.List(ctx, "")
	require.NoError(t, err)
	require.Empty(t, kept)
}
