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

// verb_helpers_test.go runs a cobra verb the way an operator would, for the
// tests of every build, tagged or not.
package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
)

// verbFlag is one flag assignment; a slice of them allows repeated flags.
type verbFlag struct{ name, value string }

// resetVerbFlags restores every flag of cmd to its default, emptying slice
// flags (resetCmdFlags would leave "[]" in them).
func resetVerbFlags(t *testing.T, cmd *cobra.Command) {
	t.Helper()
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		f.Changed = false
		if isRootFlag(f) {
			return
		}
		if sv, ok := f.Value.(pflag.SliceValue); ok {
			require.NoError(t, sv.Replace(nil))
		} else {
			require.NoError(t, f.Value.Set(f.DefValue))
		}
	})
}

// TestResetFlags_KeepTheGlobalConfig checks that resetting a command's flags
// leaves globalConfig alone. Once a command has run through the root command,
// its flag set also holds the root's flags, which write to globalConfig.
func TestResetFlags_KeepTheGlobalConfig(t *testing.T) {
	versionCmd.InheritedFlags() // merges the root's flags, as Execute does
	require.NotNil(t, versionCmd.Flags().Lookup("key-dir"))

	for name, reset := range map[string]func(*testing.T, *cobra.Command){
		"resetVerbFlags": resetVerbFlags,
		"resetCmdFlags":  resetCmdFlags,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.KeyDir = t.TempDir()
			cfg.OutputFormat = "json"
			withGlobalConfig(t, cfg)

			reset(t, versionCmd)
			require.Equal(t, cfg.KeyDir, globalConfig.KeyDir)
			require.Equal(t, "json", globalConfig.OutputFormat)
		})
	}
}

// runVerb runs cmd as cfg's operator with the given flags and arguments
// and returns stdout, the exit code (-1 when it never exited) and stderr.
func runVerb(t *testing.T, cfg *Config, cmd *cobra.Command, args []string, flags ...verbFlag) (string, int, string) {
	t.Helper()
	withGlobalConfig(t, cfg)
	resetVerbFlags(t, cmd)
	defer resetVerbFlags(t, cmd)
	for _, f := range flags {
		require.NoError(t, cmd.Flags().Set(f.name, f.value))
	}
	saved := cmd.Context()
	cmd.SetContext(context.Background())
	defer cmd.SetContext(saved)

	code := -1
	var stderr string
	stdout := captureStdout(t, func() {
		code, stderr = runKeyExt(t, func() { cmd.Run(cmd, args) })
	})
	return stdout, code, stderr
}

// withSecretStdin substitutes the stdin the secret resolvers read.
func withSecretStdin(t *testing.T, content string) {
	t.Helper()
	original := secretStdin
	secretStdin = strings.NewReader(content)
	t.Cleanup(func() { secretStdin = original })
}

// runVerbJSON runs cmd, requires it to succeed, and decodes its JSON output.
func runVerbJSON(t *testing.T, cfg *Config, cmd *cobra.Command, args []string, flags ...verbFlag) map[string]any {
	t.Helper()
	stdout, code, stderr := runVerb(t, cfg, cmd, args, flags...)
	require.Equal(t, -1, code, "%s failed: %s", cmd.Use, stderr)
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &got), stdout)
	return got
}
