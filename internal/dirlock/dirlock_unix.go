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

//go:build !windows

package dirlock

import (
	"os"

	"golang.org/x/sys/unix"
)

// Handle is an flock(2) advisory lock on a directory.
type Handle struct {
	dir *os.File
}

// Open opens dir itself as the lock handle, not a lock file inside it:
// go-qrdb's file engine refuses to initialise a directory that already holds
// anything but its format marker, so a lock file created before the first open
// would make the store unopenable. Locking the directory also leaves nothing
// behind on disk.
func Open(dir string) (*Handle, error) {
	f, err := os.Open(dir) // #nosec G304 -- dir is a store root the caller resolved
	if err != nil {
		return nil, err
	}
	return &Handle{dir: f}, nil
}

// tryLock takes the exclusive lock without blocking. It reports false when
// another handle holds it.
func (l *Handle) tryLock() (bool, error) {
	err := unix.Flock(int(l.dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err == unix.EWOULDBLOCK {
		return false, nil
	}
	return err == nil, err
}

// Unlock gives the lock up. The handle can take it again.
func (l *Handle) Unlock() error {
	return unix.Flock(int(l.dir.Fd()), unix.LOCK_UN)
}

// Close closes the handle, which gives up a lock it holds. The end of the
// process does the same.
func (l *Handle) Close() error {
	return l.dir.Close()
}
