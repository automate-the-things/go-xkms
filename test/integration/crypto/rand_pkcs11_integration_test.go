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

//go:build integration && pkcs11

package crypto_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pkcs11Compiled: this build has PKCS#11 support.
const pkcs11Compiled = true

// pkcs11TokenSlot returns the slot of the token with the given label. It
// finalizes the library again, so the resolver can initialize it.
func pkcs11TokenSlot(library, label string) (slot uint, err error) {
	ctx := pkcs11.New(library)
	if ctx == nil {
		return 0, fmt.Errorf("load PKCS#11 library %s", library)
	}
	defer ctx.Destroy()
	if err := ctx.Initialize(); err != nil {
		return 0, fmt.Errorf("initialize %s: %w", library, err)
	}
	defer func() { err = errors.Join(err, ctx.Finalize()) }()

	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("list the slots of %s: %w", library, err)
	}
	for _, candidate := range slots {
		info, err := ctx.GetTokenInfo(candidate)
		if err != nil {
			continue
		}
		if strings.TrimRight(info.Label, " ") == label {
			return candidate, nil
		}
	}
	return 0, fmt.Errorf("%s has no token labelled %q", library, label)
}

// TestRandPKCS11HardwareRequiresSuppliedToken runs
// TestRandPKCS11HardwareIntegration in a process of its own per case: it must
// use the token of a supplied library in any slot, and fail when there is none.
func TestRandPKCS11HardwareRequiresSuppliedToken(t *testing.T) {
	const ran = "--- PASS: TestRandPKCS11HardwareIntegration/BasicGeneration"
	run := func(t *testing.T, library string) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRandPKCS11HardwareIntegration$", "-test.v")
		cmd.Env = append(os.Environ(), "PKCS11_LIBRARY="+library, "PKCS11_PIN="+softhsmtest.UserPIN)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	emptyStore := func(t *testing.T) {
		t.Helper()
		dir := t.TempDir()
		conf := filepath.Join(dir, "softhsm2.conf")
		require.NoError(t, os.WriteFile(conf, []byte("directories.tokendir = "+dir+"\nobjectstore.backend = file\n"), 0o600))
		t.Setenv("SOFTHSM2_CONF", conf)
	}

	t.Run("a token outside slot 0", func(t *testing.T) {
		tok := softhsmtest.Provision(t, randTokenLabel)
		slot, err := pkcs11TokenSlot(tok.Library, tok.Label)
		require.NoError(t, err)
		require.NotZero(t, slot, "SoftHSM left the token in slot 0: the case proves nothing")

		out, err := run(t, tok.Library)
		require.NoError(t, err, out)
		assert.Contains(t, out, ran)
	})

	t.Run("no token with the label", func(t *testing.T) {
		emptyStore(t)
		out, err := run(t, softhsmtest.Library(t))
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit, out)
		assert.Contains(t, out, "has no token labelled")
	})

	t.Run("a supplied library that does not exist", func(t *testing.T) {
		out, err := run(t, filepath.Join(t.TempDir(), "libsofthsm2.so"))
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit, out)
		assert.Contains(t, out, "does not exist")
	})

	t.Run("no supplied library", func(t *testing.T) {
		emptyStore(t)
		out, err := run(t, "")
		require.NoError(t, err, out)
		assert.NotContains(t, out, ran)
	})
}
