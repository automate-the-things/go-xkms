//go:build pkcs11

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

package pkcs11

import (
	"errors"
	"testing"

	p11 "github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/pkcs11module"
	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
)

// otherUser is another part of the program with a hold on the module.
func otherUser(t *testing.T, library string) (*p11.Ctx, *pkcs11module.Hold) {
	t.Helper()
	ctx := p11.New(library)
	require.NotNil(t, ctx)
	t.Cleanup(ctx.Destroy)
	hold, err := pkcs11module.Acquire(library, func() (bool, error) {
		err := ctx.Initialize()
		if errors.Is(err, p11.Error(p11.CKR_CRYPTOKI_ALREADY_INITIALIZED)) {
			return false, nil
		}
		return err == nil, err
	}, ctx.Finalize)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hold.Release()) })
	return ctx, hold
}

// requireFinalized asserts that nothing in the process has the module
// initialized any more.
func requireFinalized(t *testing.T, library string) {
	t.Helper()
	probe := p11.New(library)
	require.NotNil(t, probe)
	defer probe.Destroy()
	require.NoError(t, probe.Initialize(), "the module is still initialized")
	require.NoError(t, probe.Finalize())
}

func openStorage(t *testing.T, tok softhsmtest.Token) *PKCS11CertStorage {
	t.Helper()
	storage, err := New(&pivcert.PKCS11StorageConfig{
		LibraryPath: tok.Library,
		TokenLabel:  tok.Label,
		PIN:         newTestPIN(t, tok.UserPIN),
		SlotID:      -1,
	})
	require.NoError(t, err)
	return storage
}

// TestNew_SharesTheModule: a storage and another part of the program use one
// module, and whichever opened it, the first to leave does not finalize it
// under the other. The last one does.
func TestNew_SharesTheModule(t *testing.T) {
	for name, storageOpensFirst := range map[string]bool{"storage opens first": true, "storage opens second": false} {
		t.Run(name+", closes first", func(t *testing.T) {
			tok := softhsmtest.Provision(t, "piv-shared")
			var storage *PKCS11CertStorage
			if storageOpensFirst {
				storage = openStorage(t, tok)
			}
			other, hold := otherUser(t, tok.Library)
			if !storageOpensFirst {
				storage = openStorage(t, tok)
			}

			require.NoError(t, storage.Close())
			_, err := other.GetSlotList(true)
			require.NoError(t, err, "the storage finalized the other user's module")
			require.NoError(t, hold.Release())
			requireFinalized(t, tok.Library)
		})
		t.Run(name+", closes last", func(t *testing.T) {
			tok := softhsmtest.Provision(t, "piv-shared")
			var storage *PKCS11CertStorage
			if storageOpensFirst {
				storage = openStorage(t, tok)
			}
			_, hold := otherUser(t, tok.Library)
			if !storageOpensFirst {
				storage = openStorage(t, tok)
			}

			require.NoError(t, hold.Release())
			_, err := storage.List()
			require.NoError(t, err, "the other user finalized the storage's module")
			require.NoError(t, storage.Close())
			requireFinalized(t, tok.Library)
		})
	}
}

// TestNew_FailureGivesTheModuleBack: a storage that could not be made keeps no
// hold on the module.
func TestNew_FailureGivesTheModuleBack(t *testing.T) {
	tok := softhsmtest.Provision(t, "piv-failure")
	other, hold := otherUser(t, tok.Library)
	_, err := New(&pivcert.PKCS11StorageConfig{
		LibraryPath: tok.Library,
		TokenLabel:  "no such token",
		SlotID:      -1,
	})
	require.Error(t, err)
	_, err = other.GetSlotList(true)
	require.NoError(t, err, "the failed storage finalized the other user's module")
	require.NoError(t, hold.Release())
	requireFinalized(t, tok.Library)
}
