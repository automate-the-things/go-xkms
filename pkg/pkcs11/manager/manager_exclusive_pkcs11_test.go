//go:build pkcs11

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

package manager

import (
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/pkcs11module"
	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"
)

// acquireBeside takes a hold on the module beside the manager, as another part
// of the program does, and returns it with a context of its own.
func acquireBeside(t *testing.T, library string) (*pkcs11.Ctx, *pkcs11module.Hold) {
	t.Helper()
	ctx := loadBeside(t, library)
	hold, err := pkcs11module.Acquire(library, func() (bool, error) {
		err := ctx.Initialize()
		if errors.Is(err, pkcs11.Error(pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED)) {
			return false, nil
		}
		return err == nil, err
	}, pkcs11module.Finalizer[pkcs11.Error](ctx.Finalize))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hold.Release()) })
	return ctx, hold
}

// requireSessions asserts how many sessions are open in the session module.
func requireSessions(t *testing.T, ctx *pkcs11.Ctx, want uint) {
	t.Helper()
	info, err := ctx.GetTokenInfo(0)
	require.NoError(t, err)
	require.Equal(t, want, info.SessionCount, "open sessions")
}

// managerWithSessionModule registers the session module in a new manager.
func managerWithSessionModule(t *testing.T, library string) (Manager, string) {
	t.Helper()
	mgr := New(WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	moduleID, err := mgr.RegisterModule(library, "session module")
	require.NoError(t, err)
	return mgr, moduleID
}

// TestManager_TestLogin_WhileAUserIsLoggedIn: a token that a user is logged in
// to checks no PIN. TestLogin does not call one valid then, and leaves the
// login as it is.
func TestManager_TestLogin_WhileAUserIsLoggedIn(t *testing.T) {
	mgr, moduleID, slotID := newIsolatedManager(t)
	initToken(t, mgr, moduleID, slotID, "occupied-token")
	slots, err := mgr.RefreshSlots(moduleID)
	require.NoError(t, err)
	slotID = slots[0].SlotID

	other, _ := acquireBeside(t, softhsmLibrary(t))
	session, err := other.OpenSession(slotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	require.NoError(t, err)
	require.NoError(t, other.Login(session, pkcs11.CKU_USER, testUserPIN))

	for name, pin := range map[string]string{"wrong PIN": "9999", "right PIN": testUserPIN} {
		t.Run(name, func(t *testing.T) {
			err := mgr.TestLogin(moduleID, slotID, pin)
			require.ErrorIs(t, err, ErrLoginFailed)
			require.ErrorContains(t, err, "did not check the PIN")

			info, err := other.GetSessionInfo(session)
			require.NoError(t, err)
			require.Equal(t, uint(pkcs11.CKS_RW_USER_FUNCTIONS), info.State, "TestLogin logged the other user out")
		})
	}

	require.NoError(t, other.Logout(session))
	require.NoError(t, mgr.TestLogin(moduleID, slotID, testUserPIN))
	require.NoError(t, other.CloseSession(session))
}

// TestManager_InitializeToken_NeedsTheModuleAlone: a token is not initialized
// while anybody else may be using the module.
func TestManager_InitializeToken_NeedsTheModuleAlone(t *testing.T) {
	requireRefused := func(t *testing.T, mgr Manager, moduleID string, slotID uint) {
		t.Helper()
		err := mgr.InitializeToken(moduleID, slotID, "refused", testSOPIN, testUserPIN)
		require.ErrorIs(t, err, ErrTokenInitFailed)
		slots, err := mgr.RefreshSlots(moduleID)
		require.NoError(t, err)
		for _, slot := range slots {
			require.NotEqual(t, "refused", slot.Label, "the token was initialized")
		}
	}

	t.Run("another holder", func(t *testing.T) {
		mgr, moduleID, slotID := newIsolatedManager(t)
		_, hold := acquireBeside(t, softhsmLibrary(t))
		requireRefused(t, mgr, moduleID, slotID)

		require.NoError(t, hold.Release())
		initToken(t, mgr, moduleID, slotID, "alone")
	})

	t.Run("foreign module", func(t *testing.T) {
		provisioned, moduleID, slotID := newIsolatedManager(t)
		require.NoError(t, provisioned.UnregisterModule(moduleID))
		other := loadBeside(t, softhsmLibrary(t))
		require.NoError(t, other.Initialize())
		t.Cleanup(func() { require.NoError(t, other.Finalize()) })

		mgr := quietManager(t)
		_, err := mgr.RegisterModule(softhsmLibrary(t), "foreign")
		require.NoError(t, err)
		requireRefused(t, mgr, moduleID, slotID)
	})

	t.Run("own connection", func(t *testing.T) {
		mgr, moduleID := managerWithSessionModule(t, buildModule(t, "session_module.c"))
		t.Cleanup(func() { require.NoError(t, mgr.Close()) })
		_, err := mgr.Connect(moduleID, 0, testUserPIN, testSOPIN)
		require.NoError(t, err)
		err = mgr.InitializeToken(moduleID, 0, "refused", testSOPIN, testUserPIN)
		require.ErrorIs(t, err, ErrTokenInitFailed)
		require.ErrorContains(t, err, "connection to slot 0")
	})
}

// TestManager_InitializeToken_KeepsOthersOutUntilTheEnd: a part of the program
// that comes while a token is being initialized waits for the last step.
func TestManager_InitializeToken_KeepsOthersOutUntilTheEnd(t *testing.T) {
	library := buildModule(t, "session_module.c")
	marker := filepath.Join(t.TempDir(), "started")
	t.Setenv("SESSION_MODULE_INIT_MARKER", marker)
	mgr, moduleID := managerWithSessionModule(t, library)
	t.Cleanup(func() { require.NoError(t, mgr.Close()) })

	done := make(chan error, 1)
	go func() { done <- mgr.InitializeToken(moduleID, 0, "label", testSOPIN, testUserPIN) }()
	require.Eventually(t, func() bool { return fileExists(marker) }, 10*time.Second, time.Millisecond)

	other, _ := acquireBeside(t, library)
	info, err := other.GetTokenInfo(0)
	require.NoError(t, err)
	require.NotZero(t, info.Flags&pkcs11.CKF_USER_PIN_INITIALIZED, "another user came in before the PIN was set")
	requireSessions(t, other, 0)
	require.NoError(t, <-done)
}

// TestManager_ForeignModule: the manager's calls in a module that another part
// of the program initialized wait for those of the module's other users, and it
// opens no connection there.
func TestManager_ForeignModule(t *testing.T) {
	library := buildModule(t, "session_module.c")
	foreign := loadBeside(t, library)
	require.NoError(t, foreign.Initialize())
	t.Cleanup(func() { require.NoError(t, foreign.Finalize()) })

	mgr, moduleID := managerWithSessionModule(t, library)
	t.Cleanup(func() { require.NoError(t, mgr.Close()) })
	_, hold := acquireBeside(t, library)
	require.True(t, hold.Foreign())

	t.Run("calls wait", func(t *testing.T) {
		for name, use := range map[string]func() error{
			"RefreshSlots": func() error { _, err := mgr.RefreshSlots(moduleID); return err },
			"TestLogin":    func() error { return mgr.TestLogin(moduleID, 0, testUserPIN) },
		} {
			done := make(chan error, 1)
			early := pkcs11module.Call(hold, func() bool {
				go func() { done <- use() }()
				select {
				case err := <-done:
					done <- err
					return true
				case <-time.After(100 * time.Millisecond):
					return false
				}
			})
			require.NoError(t, <-done, name)
			require.False(t, early, "%s called the module beside another user", name)
		}
	})

	t.Run("no connection", func(t *testing.T) {
		_, err := mgr.Connect(moduleID, 0, testUserPIN, testSOPIN)
		require.ErrorIs(t, err, ErrSessionOpenFailed)
		require.ErrorContains(t, err, pkcs11module.ErrForeign.Error())
		require.Empty(t, mgr.ListConnections())
		requireSessions(t, foreign, 0)
	})
}

// TestManager_ClosesItsSessions: each way to end a connection closes the
// session that the manager opened for it, and returns the error if it cannot.
func TestManager_ClosesItsSessions(t *testing.T) {
	ends := map[string]func(Manager, string) error{
		"Disconnect":       func(mgr Manager, moduleID string) error { return mgr.Disconnect(moduleID, 0) },
		"UnregisterModule": func(mgr Manager, moduleID string) error { return mgr.UnregisterModule(moduleID) },
		"Close":            func(mgr Manager, _ string) error { return mgr.Close() },
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			library := buildModule(t, "session_module.c")
			mgr, moduleID := managerWithSessionModule(t, library)
			t.Cleanup(func() { require.NoError(t, mgr.Close()) })
			// Another user keeps the module initialized, and its sessions open.
			other, _ := acquireBeside(t, library)

			_, err := mgr.Connect(moduleID, 0, testUserPIN, testSOPIN)
			require.NoError(t, err)
			requireSessions(t, other, 1)
			require.NoError(t, end(mgr, moduleID))
			requireSessions(t, other, 0)
		})

		t.Run(name+"/close fails", func(t *testing.T) {
			library := buildModule(t, "session_module.c")
			mgr, moduleID := managerWithSessionModule(t, library)
			_, err := mgr.Connect(moduleID, 0, testUserPIN, testSOPIN)
			require.NoError(t, err)

			t.Setenv("SESSION_MODULE_CLOSE_FAILS", "1")
			require.ErrorIs(t, end(mgr, moduleID), ErrSessionCloseFailed)

			t.Setenv("SESSION_MODULE_CLOSE_FAILS", "")
			if name == "Disconnect" {
				require.NoError(t, mgr.Disconnect(moduleID, 0), "a second try closes the session")
			}
			require.NoError(t, mgr.Close())
			requireFinalized(t, library)
		})
	}
}

// TestManager_FailedUnregisterIsTerminal: after a failed finalize the module
// can only be unregistered again, which reports what it really did.
func TestManager_FailedUnregisterIsTerminal(t *testing.T) {
	library := buildModule(t, "session_module.c")
	loadBeside(t, library)
	mgr, moduleID := managerWithSessionModule(t, library)
	t.Cleanup(func() { require.NoError(t, mgr.Close()) })

	t.Setenv("SESSION_MODULE_FINALIZE_FAILS", "1")
	for range 2 {
		require.ErrorIs(t, mgr.UnregisterModule(moduleID), ErrModuleFinalizeFailed)
		info, err := mgr.GetModule(moduleID)
		require.NoError(t, err)
		require.Equal(t, ModuleStateError, info.State)
	}

	uses := map[string]func() error{
		"RefreshSlots":    func() error { _, err := mgr.RefreshSlots(moduleID); return err },
		"Connect":         func() error { _, err := mgr.Connect(moduleID, 0, testUserPIN, testSOPIN); return err },
		"InitializeToken": func() error { return mgr.InitializeToken(moduleID, 0, "label", testSOPIN, testUserPIN) },
		"TestLogin":       func() error { return mgr.TestLogin(moduleID, 0, testUserPIN) },
	}
	for name, use := range uses {
		require.ErrorIs(t, use(), ErrModuleFinalizeFailed, name)
	}

	t.Setenv("SESSION_MODULE_FINALIZE_FAILS", "")
	require.NoError(t, mgr.UnregisterModule(moduleID))
	require.Empty(t, mgr.ListModules())
	requireFinalized(t, library)
}

// TestManager_Close_ReturnsAFailedFinalize: the caller of Close learns that a
// module is still initialized.
func TestManager_Close_ReturnsAFailedFinalize(t *testing.T) {
	library := buildModule(t, "session_module.c")
	probe := loadBeside(t, library)
	mgr, _ := managerWithSessionModule(t, library)

	t.Setenv("SESSION_MODULE_FINALIZE_FAILS", "1")
	require.ErrorIs(t, mgr.Close(), ErrModuleFinalizeFailed)
	t.Setenv("SESSION_MODULE_FINALIZE_FAILS", "")
	require.NoError(t, probe.Finalize())
}
