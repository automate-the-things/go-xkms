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

//go:build !unix

package socket

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// lockName is the lock file beside the socket. Windows cannot lock a
// directory, so the lock is on this empty file. It stays in the directory:
// removing it would let two servers lock two different files.
const lockName = ".socket.lock"

// dirLock is a LockFileEx lock on the lock file of a directory. Windows is
// the only system without flock(2) that the project builds for. The system
// releases the lock when the process ends.
type dirLock struct {
	h windows.Handle
}

// openDirLock opens the lock file of dir; it does not take the lock.
func openDirLock(dir string) (*dirLock, error) {
	path := filepath.Join(dir, lockName)
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return &dirLock{h: h}, nil
}

// tryLock takes the exclusive lock without blocking. It reports false when
// another handle holds it.
func (l *dirLock) tryLock() (bool, error) {
	err := windows.LockFileEx(l.h,
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}

// close releases the lock, if it is held, and the lock file.
func (l *dirLock) close() error {
	return errors.Join(
		ignoreNotLocked(windows.UnlockFileEx(l.h, 0, 1, 0, new(windows.Overlapped))),
		windows.CloseHandle(l.h))
}

// ignoreNotLocked drops the error of an unlock without a lock.
func ignoreNotLocked(err error) error {
	if errors.Is(err, windows.ERROR_NOT_LOCKED) {
		return nil
	}
	return err
}

// refused reports whether a dial failed because nobody listens on the socket.
func refused(err error) bool { return errors.Is(err, windows.WSAECONNREFUSED) }
