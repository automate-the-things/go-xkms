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

package manager

import (
	"io"
	"log/slog"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"
)

func quietManager(t *testing.T) Manager {
	t.Helper()
	mgr := New(WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	t.Cleanup(func() { require.NoError(t, mgr.Close()) })
	return mgr
}

// loadBeside loads the module beside the manager, without initializing it.
func loadBeside(t *testing.T, library string) *pkcs11.Ctx {
	t.Helper()
	ctx := pkcs11.New(library)
	require.NotNil(t, ctx)
	t.Cleanup(ctx.Destroy)
	return ctx
}

// buildModule builds the PKCS#11 module of the source file in testdata and
// returns its path.
func buildModule(t *testing.T, source string) string {
	t.Helper()
	library := filepath.Join(t.TempDir(), "libmodule.so")
	out, err := exec.Command("cc", "-shared", "-fPIC", "-o", library,
		"-I", filepath.Join("..", "..", "..", "cmd", "pkcs11-module", "include"),
		filepath.Join("testdata", source)).CombinedOutput()
	require.NoError(t, err, "building the module: %s", out)
	return library
}

// requireFinalized asserts that nothing in the process has the module
// initialized any more.
func requireFinalized(t *testing.T, library string) {
	t.Helper()
	probe := loadBeside(t, library)
	require.NoError(t, probe.Initialize(), "the module is still initialized")
	require.NoError(t, probe.Finalize())
}

// TestManager_SharesAModule: of two managers with one module, whichever gives
// it back first leaves the other one's working, and the last finalizes it.
func TestManager_SharesAModule(t *testing.T) {
	giveBack := map[string]func(Manager, string) error{
		"unregister": func(mgr Manager, moduleID string) error { return mgr.UnregisterModule(moduleID) },
		"close":      func(mgr Manager, _ string) error { return mgr.Close() },
	}
	for name, give := range giveBack {
		for order, firstGoesFirst := range map[string]bool{"first goes first": true, "second goes first": false} {
			t.Run(name+"/"+order, func(t *testing.T) {
				first, moduleID, _ := newIsolatedManager(t)
				library := softhsmLibrary(t)
				second := quietManager(t)
				_, err := second.RegisterModule(library, "the same module")
				require.NoError(t, err, "a module that is initialized already was refused")

				gone, left := first, second
				if !firstGoesFirst {
					gone, left = second, first
				}
				require.NoError(t, give(gone, moduleID))
				slots, err := left.RefreshSlots(moduleID)
				require.NoError(t, err, "the other manager finalized the module")
				require.NotEmpty(t, slots)

				require.NoError(t, give(left, moduleID))
				requireFinalized(t, library)
			})
		}
	}
}

// TestManager_LeavesAForeignModuleInitialized: a module that another part of
// the program initialized is joined, and not finalized.
func TestManager_LeavesAForeignModuleInitialized(t *testing.T) {
	provisioned, moduleID, _ := newIsolatedManager(t)
	require.NoError(t, provisioned.UnregisterModule(moduleID))

	library := softhsmLibrary(t)
	other := loadBeside(t, library)
	require.NoError(t, other.Initialize())
	t.Cleanup(func() { require.NoError(t, other.Finalize()) })

	mgr := quietManager(t)
	_, err := mgr.RegisterModule(library, "foreign")
	require.NoError(t, err)
	require.NoError(t, mgr.UnregisterModule(moduleID))
	_, err = other.GetSlotList(false)
	require.NoError(t, err, "the manager finalized a module it did not initialize")
}

// TestManager_RegisterModule_GivesBackAModuleWithoutSlots: a module whose slots
// cannot be listed is not registered, and its last user finalizes it.
func TestManager_RegisterModule_GivesBackAModuleWithoutSlots(t *testing.T) {
	library := buildModule(t, "slotless_module.c")
	// It keeps the module loaded, and with it whether it is initialized.
	loadBeside(t, library)

	mgr := quietManager(t)
	for range 2 {
		_, err := mgr.RegisterModule(library, "slotless")
		require.ErrorIs(t, err, ErrModuleLoadFailed)
		require.Empty(t, mgr.ListModules())
		requireFinalized(t, library)
	}
}
