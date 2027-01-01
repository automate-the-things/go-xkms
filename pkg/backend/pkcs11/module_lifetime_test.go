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
	"crypto/elliptic"
	"os"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/pkcs11module"
	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// requireFinalized asserts that nothing in the process has the module
// initialized any more.
func requireFinalized(t *testing.T, library string) {
	t.Helper()
	probe := pkcs11.New(library)
	require.NotNil(t, probe)
	defer probe.Destroy()
	require.NoError(t, probe.Initialize(), "the module is still initialized")
	require.NoError(t, probe.Finalize())
}

// TestBackend_Close_EitherOrderKeepsTheModule: of two backends on one module,
// the one that initialized it may close first or last. The other keeps
// working, and the last one to close finalizes the module.
func TestBackend_Close_EitherOrderKeepsTheModule(t *testing.T) {
	for name, firstClosesFirst := range map[string]bool{"first closes first": true, "second closes first": false} {
		t.Run(name, func(t *testing.T) {
			token := softhsmtest.Provision(t, "either-order")
			var backends [2]*Backend
			for i := range backends {
				config := testConfig(token.Library, token.Label)
				config.PIN = secrettest.Literal(t, []byte(token.UserPIN))
				b, err := NewBackend(config)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, b.Close()) })
				require.NoError(t, b.Login())
				backends[i] = b
			}
			closed, left := backends[0], backends[1]
			if !firstClosesFirst {
				closed, left = left, closed
			}

			require.NoError(t, closed.Close())
			random, err := left.GenerateRandom(8)
			require.NoError(t, err, "the other backend's Close finalized the module")
			require.Len(t, random, 8)

			require.NoError(t, left.Close())
			requireFinalized(t, token.Library)
		})
	}
}

// TestBackend_RefusesAForeignModule: a module that a part of the program
// initialized which does not share it is refused, and left as it is.
func TestBackend_RefusesAForeignModule(t *testing.T) {
	token := softhsmtest.Provision(t, "foreign")
	foreign := pkcs11.New(token.Library)
	require.NotNil(t, foreign)
	defer foreign.Destroy()
	require.NoError(t, foreign.Initialize())

	config := testConfig(token.Library, token.Label)
	config.PIN = secrettest.Literal(t, []byte(token.UserPIN))
	b, err := NewBackend(config)
	require.NoError(t, err)
	require.ErrorIs(t, b.Login(), pkcs11module.ErrForeign)
	require.Nil(t, b.p11ctx)
	require.NoError(t, foreign.Finalize(), "the refused backend finalized the module")

	require.NoError(t, b.Login())
	require.NoError(t, b.Close())
}

// TestBackend_Close_ReleasesALazilyOpenedModule: each operation that opens the
// module by itself, on a backend without a context, leaves it to Close.
func TestBackend_Close_ReleasesALazilyOpenedModule(t *testing.T) {
	for name, operation := range map[string]func(*testing.T, *Backend, *types.KeyAttributes){
		"custody": func(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
			_, err := b.KeyCustody(context.Background(), attrs)
			require.NoError(t, err)
		},
		"import": func(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
			require.Error(t, b.ImportKey(context.Background(), attrs, &backend.WrappedKeyMaterial{
				WrappedKey:  []byte("not wrapped"),
				ImportToken: []byte(wrappingKeyLabel),
				Algorithm:   backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
			}))
		},
		"export": func(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
			attrs.Exportable = true
			_, err := b.ExportKey(context.Background(), attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
			require.Error(t, err, "the token has no wrapping key")
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newProvisionedBackend(t, "lazily-opened")
			attrs := provisionDerivableECKey(t, b, "lazy-key", elliptic.P256())

			// Without its context the backend opens the module again.
			loggedIn := b.module
			b.p11ctx, b.module = nil, nil
			operation(t, b, attrs)
			require.NotNil(t, b.module, "the operation did not open the module as the backend's own")
			require.NotSame(t, loggedIn, b.module)

			require.NoError(t, b.Close())
			require.Nil(t, b.p11ctx)
			require.NoError(t, loggedIn.close())
			requireFinalized(t, softhsmtest.Library(t))
		})
	}
}

// TestBackend_FailedInitializeUnloadsTheModule: a module that does not
// initialize is unloaded, and no hold on it stays.
func TestBackend_FailedInitializeUnloadsTheModule(t *testing.T) {
	library := buildModuleFixture(t, "refusing_module.c")
	b := &Backend{config: &Config{Library: library}}

	for range 2 {
		err := b.ensureP11Context()
		var wrapped *errs.Wrapped
		require.ErrorAs(t, err, &wrapped)
		require.Equal(t, "failed to initialize PKCS#11", wrapped.Msg)
		require.True(t, isCKR(err, pkcs11.CKR_DEVICE_ERROR))
		require.Nil(t, b.p11ctx)
		require.Nil(t, b.module)

		mapped, err := os.ReadFile("/proc/self/maps")
		require.NoError(t, err)
		require.NotContains(t, string(mapped), library, "the module is still loaded")
	}
	require.NoError(t, b.Close())
}

// TestBackend_InitializeToken_NeedsTheModuleAlone: a token is set up only in a
// module without another user, whoever that user is.
func TestBackend_InitializeToken_NeedsTheModuleAlone(t *testing.T) {
	library := emptyTokenStore(t)
	b, err := NewBackend(testConfig(library, "alone"))
	require.NoError(t, err)
	other, err := NewBackend(testConfig(library, "alone"))
	require.NoError(t, err)

	require.NoError(t, other.ensureP11Context())
	require.ErrorIs(t, b.initializeToken(softhsmtest.SOPIN, softhsmtest.UserPIN), ErrAlreadyInitialized)
	_, err = other.p11ctx.GetSlotList(true)
	require.NoError(t, err, "the refused set-up finalized the other user's module")
	require.NoError(t, other.Close())

	require.NoError(t, b.initializeToken(softhsmtest.SOPIN, softhsmtest.UserPIN))
	requireFinalized(t, library)
}
