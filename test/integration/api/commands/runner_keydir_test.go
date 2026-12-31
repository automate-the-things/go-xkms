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

package commands

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keyDirArg returns the value of the one --key-dir flag in args.
func keyDirArg(t *testing.T, args []string) string {
	t.Helper()
	i := slices.Index(args, "--key-dir")
	require.GreaterOrEqual(t, i, 0, "no --key-dir in %q", args)
	require.Less(t, i+1, len(args), "--key-dir has no value in %q", args)
	require.NotContains(t, args[i+1:], "--key-dir", "--key-dir is given twice in %q", args)
	return args[i+1]
}

// TestProtocolArgs_EmbeddedAlwaysNamesAKeyDir checks that an embedded command
// of a runner without a key directory never falls back to the CLI's default,
// a path relative to the working directory, which is the source tree here.
func TestProtocolArgs_EmbeddedAlwaysNamesAKeyDir(t *testing.T) {
	r := NewTestRunner()
	dir := keyDirArg(t, r.protocolArgs(ProtocolEmbedded, []string{"backends", "list"}))
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	require.True(t, filepath.IsAbs(dir), "key directory %q is relative", dir)
	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.True(t, info.IsDir())

	wd, err := os.Getwd()
	require.NoError(t, err)
	rel, err := filepath.Rel(wd, dir)
	require.NoError(t, err)
	assert.True(t, rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)),
		"key directory %q is inside the working directory %q", dir, wd)

	assert.Equal(t, dir, keyDirArg(t, r.protocolArgs(ProtocolEmbedded, []string{"key", "list"})),
		"one runner keeps one key directory")

	other := keyDirArg(t, NewTestRunner().protocolArgs(ProtocolEmbedded, []string{"backends", "list"}))
	t.Cleanup(func() { _ = os.RemoveAll(other) })
	assert.NotEqual(t, dir, other, "two runners share a key directory")

	assert.NotContains(t, r.protocolArgs(ProtocolREST, []string{"backends", "list"}), "--key-dir",
		"a remote command takes no key directory")
	assert.Equal(t, "own", keyDirArg(t, r.protocolArgs(ProtocolEmbedded, []string{"--key-dir", "own", "key", "list"})),
		"the command's own key directory wins")
}
