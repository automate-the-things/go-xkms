// Copyright (c) 2026 Jeremy Hahn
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

package slhdsa

import (
	"crypto/fips140"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fipsSubprocessEnv marks the process TestFIPSMode starts.
const fipsSubprocessEnv = "XKMS_FIPS_SUBPROCESS"

// requireFIPSRefusals asserts that nothing in this package hands out a key in
// FIPS mode, for a valid and for an unknown parameter set.
func requireFIPSRefusals(t *testing.T) {
	t.Helper()
	for _, set := range []ParameterSet{SHA2_128s, SHAKE_256f, "unknown"} {
		s, err := New(set)
		require.ErrorIs(t, err, ErrFIPSMode, "New(%q)", set)
		assert.Nil(t, s)

		s, err = Create(set, make([]byte, set.SecretKeySize()))
		require.ErrorIs(t, err, ErrFIPSMode, "Create(%q)", set)
		assert.Nil(t, s)

		key, err := ParsePublicKey(set, make([]byte, set.PublicKeySize()))
		require.ErrorIs(t, err, ErrFIPSMode, "ParsePublicKey(%q)", set)
		assert.Nil(t, key)

		_, err = (&SLHDSA{set: set}).GenerateKeyPair()
		require.ErrorIs(t, err, ErrFIPSMode, "GenerateKeyPair of %q", set)
	}
}

// TestFIPSMode is the compliance assertion for this package.
// crypto/fips140.Enabled is fixed when the process starts, so the refusal is
// driven in a process of its own, under GODEBUG=fips140=on and again under
// the stricter fips140=only.
func TestFIPSMode(t *testing.T) {
	if os.Getenv(fipsSubprocessEnv) == "1" {
		require.True(t, fips140.Enabled(), "the subprocess must run in FIPS mode")
		requireFIPSRefusals(t)
		return
	}
	for _, godebug := range []string{"fips140=on", "fips140=only"} {
		t.Run(godebug, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSMode$", "-test.v")
			cmd.Env = append(os.Environ(), fipsSubprocessEnv+"=1", "GODEBUG="+godebug)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s subprocess:\n%s", godebug, out)
			assert.Contains(t, string(out), "--- PASS: TestFIPSMode", godebug)
		})
	}
}
