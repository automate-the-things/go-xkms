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

//go:build unix

package socket

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// dirLock is an flock(2) lock on a directory. It locks the open directory
// itself, so it leaves no file behind, and the kernel releases it when the
// process ends.
type dirLock struct {
	fd int
}

// openDirLock opens dir for locking; it does not take the lock.
func openDirLock(dir string) (*dirLock, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	return &dirLock{fd: fd}, nil
}

// tryLock takes the exclusive lock without blocking. It reports false when
// another handle holds it.
func (l *dirLock) tryLock() (bool, error) {
	err := unix.Flock(l.fd, unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
		return false, nil
	}
	return err == nil, err
}

// close releases the lock, if it is held, and the directory.
func (l *dirLock) close() error { return unix.Close(l.fd) }

// refused reports whether a dial failed because nobody listens on the socket.
func refused(err error) bool { return errors.Is(err, unix.ECONNREFUSED) }
