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

package dirlock

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

// Handle is a LockFileEx lock guarding a directory.
type Handle struct {
	file *os.File
}

// Open opens "<dir>.lock", a sibling of the directory, as the lock handle.
// Windows cannot place a byte-range lock on a directory handle, and a lock file
// inside dir would make go-qrdb's file engine refuse to initialise the
// directory, so the lock file lives beside it. Its name comes from the directory
// that dir leads to, so every spelling of dir gives the same lock. dir itself
// must already exist, as it must on every other platform.
func Open(dir string) (*Handle, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, &fs.PathError{Op: "lock", Path: dir, Err: syscall.ENOTDIR}
	}
	dir, err = finalPath(dir)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Clean(dir)+".lock", os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- dir is a store root the caller resolved
	if err != nil {
		return nil, err
	}
	return &Handle{file: f}, nil
}

// finalPath returns the absolute path of the directory dir leads to, as the
// system knows it: with links and junctions followed, short names written out and
// letters in the case they are stored in.
func finalPath(dir string) (string, error) {
	f, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	buf := make([]uint16, windows.MAX_PATH)
	for {
		// The length counts the final NUL only when buf is too short.
		n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", &fs.PathError{Op: "resolve", Path: dir, Err: err}
		}
		if n < uint32(len(buf)) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n)
	}
}

// tryLock takes the exclusive lock without blocking. It reports false when
// another handle holds it.
func (l *Handle) tryLock() (bool, error) {
	err := windows.LockFileEx(windows.Handle(l.file.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, new(windows.Overlapped))
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}

// Unlock gives the lock up. The handle can take it again.
func (l *Handle) Unlock() error {
	return windows.UnlockFileEx(windows.Handle(l.file.Fd()), 0, 1, 0, new(windows.Overlapped))
}

// Close closes the handle, which gives up a lock it holds. The end of the
// process does the same.
func (l *Handle) Close() error {
	return l.file.Close()
}
