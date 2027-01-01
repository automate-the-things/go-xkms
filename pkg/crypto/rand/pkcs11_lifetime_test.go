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

package rand

import (
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/pkcs11module"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// foreignContext initializes the module beside the resolver, which must leave
// it so: the cleanup finalizes it.
func foreignContext(t *testing.T, library string) *pkcs11.Ctx {
	t.Helper()
	ctx := pkcs11.New(library)
	require.NotNil(t, ctx)
	t.Cleanup(ctx.Destroy)
	require.NoError(t, ctx.Initialize(), "the module is still initialized")
	t.Cleanup(func() { require.NoError(t, ctx.Finalize(), "the resolver finalized a module it did not initialize") })
	return ctx
}

// requireFinalized asserts that nothing in the process has the module
// initialized any more.
func requireFinalized(t *testing.T, library string) {
	t.Helper()
	ctx := pkcs11.New(library)
	require.NotNil(t, ctx)
	defer ctx.Destroy()
	require.NoError(t, ctx.Initialize(), "the module is still initialized")
	require.NoError(t, ctx.Finalize())
}

func sessionState(t *testing.T, ctx *pkcs11.Ctx, session pkcs11.SessionHandle) uint {
	t.Helper()
	info, err := ctx.GetSessionInfo(session)
	require.NoError(t, err)
	return info.State
}

// TestPKCS11Resolver_SharesTheModule: of two resolvers on one token, the one
// that initialized the module and logged in may close first or last. The other
// keeps its module and its login, and the last one finalizes the module.
func TestPKCS11Resolver_SharesTheModule(t *testing.T) {
	for name, firstClosesFirst := range map[string]bool{"first closes first": true, "second closes first": false} {
		t.Run(name, func(t *testing.T) {
			library, slot, tok := provisionedSlot(t, "rand-shared")
			var resolvers [2]*pkcs11Resolver
			for i := range resolvers {
				r, err := newPKCS11Resolver(&PKCS11Config{
					Module:      library,
					SlotID:      slot,
					PINRequired: true,
					PIN:         mustSecret(t, tok.UserPIN),
				})
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, r.Close()) })
				resolvers[i] = r.(*pkcs11Resolver)
			}
			closed, left := resolvers[0], resolvers[1]
			if !firstClosesFirst {
				closed, left = left, closed
			}

			require.NoError(t, closed.Close())
			random, err := left.Rand(8)
			require.NoError(t, err, "the other resolver's Close finalized the module")
			require.Len(t, random, 8)
			require.Equal(t, uint(pkcs11.CKS_RW_USER_FUNCTIONS), sessionState(t, left.ctx, left.session),
				"the other resolver's Close ended the login")

			require.NoError(t, left.Close())
			requireFinalized(t, library)
		})
	}
}

// TestPKCS11Resolver_CloseEndsItsLogin: the login ends with the resolver's
// session when nobody else has one, also in a module that stays initialized.
func TestPKCS11Resolver_CloseEndsItsLogin(t *testing.T) {
	library, slot, tok := provisionedSlot(t, "rand-login-ends")
	other := foreignContext(t, library)
	_, err := other.GetSlotList(true)
	require.NoError(t, err)

	r, err := newPKCS11Resolver(&PKCS11Config{
		Module:      library,
		SlotID:      slot,
		PINRequired: true,
		PIN:         mustSecret(t, tok.UserPIN),
	})
	require.NoError(t, err)
	require.NoError(t, r.Close())

	session, err := other.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	require.NoError(t, err, "the resolver finalized a module it did not initialize")
	require.Equal(t, uint(pkcs11.CKS_RW_PUBLIC_SESSION), sessionState(t, other, session))
	require.NoError(t, other.CloseSession(session))
}

// TestPKCS11Resolver_CallsOfAForeignModuleDoNotOverlap: in a module that
// another part of the program initialized, each step of a resolver waits for
// the call that another user has in the module.
func TestPKCS11Resolver_CallsOfAForeignModuleDoNotOverlap(t *testing.T) {
	library, slot, tok := provisionedSlot(t, "rand-foreign")
	foreignContext(t, library)
	hold, err := pkcs11module.Acquire(library, func() (bool, error) { return false, nil }, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hold.Release()) })

	waits := func(name string, step func() error) {
		t.Helper()
		done := make(chan error, 1)
		pkcs11module.Call(hold, func() error {
			go func() { done <- step() }()
			select {
			case <-done:
				t.Fatalf("%s called the module beside another user", name)
			case <-time.After(50 * time.Millisecond):
			}
			return nil
		})
		require.NoError(t, <-done, name)
	}
	var r Resolver
	waits("newPKCS11Resolver", func() (err error) {
		r, err = newPKCS11Resolver(&PKCS11Config{Module: library, SlotID: slot, PINRequired: true, PIN: mustSecret(t, tok.UserPIN)})
		return err
	})
	waits("Rand", func() error {
		_, err := r.Rand(8)
		return err
	})
	waits("Close", r.Close)
}

// TestNewPKCS11Resolver_FailureGivesTheModuleBack: a resolver that could not be
// made keeps no hold on the module, and takes the module from nobody.
func TestNewPKCS11Resolver_FailureGivesTheModuleBack(t *testing.T) {
	for name, breakConfig := range map[string]func(*testing.T, *PKCS11Config){
		"no such slot": func(_ *testing.T, config *PKCS11Config) { config.SlotID = 999999 },
		"PIN does not open": func(t *testing.T, config *PKCS11Config) {
			config.PIN = mustSecret(t, "destroyed")
			config.PIN.Destroy()
		},
		"wrong PIN": func(t *testing.T, config *PKCS11Config) { config.PIN = mustSecret(t, "0000-wrong-pin") },
	} {
		t.Run(name, func(t *testing.T) {
			library, slot, tok := provisionedSlot(t, "rand-failure")
			config := &PKCS11Config{Module: library, SlotID: slot, PINRequired: true, PIN: mustSecret(t, tok.UserPIN)}
			breakConfig(t, config)

			_, err := newPKCS11Resolver(config)
			require.Error(t, err)
			requireFinalized(t, library)

			left, err := newPKCS11Resolver(&PKCS11Config{Module: library, SlotID: slot})
			require.NoError(t, err)
			_, err = newPKCS11Resolver(config)
			require.Error(t, err)
			_, err = left.Rand(8)
			require.NoError(t, err, "the failed resolver finalized the module")
			require.NoError(t, left.Close())
			requireFinalized(t, library)
		})
	}
}

// refusingModule builds a module whose C_Initialize fails, and returns its path.
func refusingModule(t *testing.T) string {
	t.Helper()
	library := filepath.Join(t.TempDir(), "librefusing.so")
	root := filepath.Join("..", "..", "..")
	out, err := exec.Command("cc", "-shared", "-fPIC", "-o", library,
		"-I", filepath.Join(root, "cmd", "pkcs11-module", "include"),
		filepath.Join(root, "pkg", "backend", "pkcs11", "testdata", "refusing_module.c")).CombinedOutput()
	require.NoError(t, err, "building the module: %s", out)
	return library
}

// TestNewPKCS11Resolver_FailedInitialize: the error of a module that does not
// initialize reaches the caller.
func TestNewPKCS11Resolver_FailedInitialize(t *testing.T) {
	library := refusingModule(t)

	_, err := newPKCS11Resolver(&PKCS11Config{Module: library})
	var wrapped *errs.Wrapped
	require.ErrorAs(t, err, &wrapped)
	require.Equal(t, "failed to initialize PKCS#11", wrapped.Msg)
	require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_DEVICE_ERROR))
}
