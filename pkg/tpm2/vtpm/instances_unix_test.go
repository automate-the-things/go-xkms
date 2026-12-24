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

//go:build !windows

package vtpm

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunAsAttr_DropsGroupsForAnotherUser(t *testing.T) {
	assert.Nil(t, runAsAttr(nil))
	attr := runAsAttr(&Credential{UID: uint32(os.Getuid()) + 1, GID: uint32(os.Getgid()) + 1})
	require.NotNil(t, attr.Credential)
	assert.Equal(t, uint32(os.Getuid())+1, attr.Credential.Uid)
	assert.Equal(t, uint32(os.Getgid())+1, attr.Credential.Gid)
	assert.Empty(t, attr.Credential.Groups)
	assert.NotNil(t, attr.Credential.Groups, "an empty, non-nil list drops every supplementary group")
	assert.False(t, attr.Credential.NoSetGroups)
}

// TestSearchableBy_RefusesADirectoryTheUserCannotSearch walks from / to the
// directory: a 0700 directory of another owner anywhere on the way refuses
// the user, and 0711 lets it through.
func TestSearchableBy_RefusesADirectoryTheUserCannotSearch(t *testing.T) {
	stranger := Credential{UID: 4242, GID: 4242}
	if uint32(os.Getuid()) == stranger.UID {
		t.Skip("the test's user is the stranger")
	}
	base := t.TempDir()
	// The test's own temporary directories are 0700: open them to search.
	require.NoError(t, os.Chmod(filepath.Dir(base), 0o711))
	require.NoError(t, os.Chmod(base, 0o711))
	closed := filepath.Join(base, "closed")
	require.NoError(t, os.Mkdir(closed, 0o700))
	dir := filepath.Join(closed, "run")
	require.NoError(t, os.Mkdir(dir, 0o711))

	err := searchableBy(dir, stranger)
	require.ErrorIs(t, err, ErrSocketUnreachable)
	assert.Contains(t, err.Error(), closed, "the error names the directory that stops the walk")
	assert.NoError(t, searchableBy(dir, Credential{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}), "the owner searches its own 0700 directory")
	assert.NoError(t, searchableBy(dir, Credential{}), "root searches every directory")

	require.NoError(t, os.Chmod(closed, 0o711))
	assert.NoError(t, searchableBy(dir, stranger))
}

// TestManager_QEMUInstanceWhoseUserCannotReachItsSocketIsRefused proves a
// ModeQEMU start is refused before anything is created when QEMU, running as
// the instance's user, could never reach the control socket.
func TestManager_QEMUInstanceWhoseUserCannotReachItsSocketIsRefused(t *testing.T) {
	stranger := Credential{UID: 4242, GID: 4242}
	if uint32(os.Getuid()) == stranger.UID {
		t.Skip("the test's user is the stranger")
	}
	runDir := filepath.Join(t.TempDir(), "run") // below a 0700 directory
	m, err := NewManager(Config{StateDir: t.TempDir(), RunDir: runDir}, &fixedKeys{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	err = m.StartInstance(context.Background(), InstanceSpec{Name: "vm1", Mode: ModeQEMU, RunAs: &stranger})
	require.ErrorIs(t, err, ErrSocketUnreachable)
	assert.False(t, m.InstanceStatus("vm1").Running)
}
