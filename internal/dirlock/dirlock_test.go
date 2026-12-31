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

package dirlock

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// opened returns a new handle on dir.
func opened(t *testing.T, dir string) *Handle {
	t.Helper()
	l, err := Open(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// TestLock_ExcludesAnotherHandle: a second handle gets the lock only after the
// first has given it up, by Unlock or by Close.
func TestLock_ExcludesAnotherHandle(t *testing.T) {
	for name, giveUp := range map[string]func(*Handle) error{
		"unlock": (*Handle).Unlock,
		"close":  (*Handle).Close,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			first, second := opened(t, dir), opened(t, dir)
			require.NoError(t, first.Lock(context.Background()))

			short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			require.ErrorIs(t, second.Lock(short), context.DeadlineExceeded)

			require.NoError(t, giveUp(first))
			require.NoError(t, second.Lock(context.Background()))
		})
	}
}

// TestLock_FreeLockNeedsNoLiveContext: a lock nobody holds is taken also when
// the context has ended.
// TestLock_EverySpellingOfTheDirectoryIsOneLock: a relative path and a link to
// the directory give the lock of the directory itself.
func TestLock_EverySpellingOfTheDirectoryIsOneLock(t *testing.T) {
	parent := t.TempDir()
	dir, link := filepath.Join(parent, "state"), filepath.Join(parent, "link")
	require.NoError(t, os.Mkdir(dir, 0o700))
	spellings := map[string]string{"relative": "state", "unclean": filepath.Join(parent, "state") + "/../state/"}
	if err := os.Symlink(dir, link); err == nil {
		spellings["link"] = link
	}
	t.Chdir(parent)
	for name, spelling := range spellings {
		t.Run(name, func(t *testing.T) {
			first, second := opened(t, dir), opened(t, spelling)
			require.NoError(t, first.Lock(context.Background()))
			short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			require.ErrorIs(t, second.Lock(short), context.DeadlineExceeded)
		})
	}
}

func TestLock_FreeLockNeedsNoLiveContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, opened(t, t.TempDir()).Lock(ctx))
}

// TestLock_ClosedHandleIsAnError: a handle that is closed takes no lock.
func TestLock_ClosedHandleIsAnError(t *testing.T) {
	l := opened(t, t.TempDir())
	require.NoError(t, l.Close())
	require.Error(t, l.Lock(context.Background()))
}

// TestOpen_NeedsTheDirectory: the lock makes no directory and leaves nothing in
// the one it locks.
func TestOpen_NeedsTheDirectory(t *testing.T) {
	dir := t.TempDir()
	_, err := Open(filepath.Join(dir, "missing"))
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, opened(t, dir).Lock(context.Background()))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}
