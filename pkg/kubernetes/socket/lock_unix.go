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
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// lockRetry is the pause between two attempts at a held lock.
const lockRetry = 10 * time.Millisecond

// lockDir takes the exclusive flock(2) lock of dir and returns the function
// that releases it. The directory itself is locked, so no lock file is left
// beside the socket, and a process that dies releases it. A lock still held
// after timeout is ErrUndetermined.
func lockDir(dir string, timeout time.Duration) (func(), error) {
	f, err := os.Open(dir) // #nosec G304 -- the directory of the configured socket path
	if err != nil {
		return nil, fmt.Errorf("socket: open the directory to lock it: %w", err)
	}
	deadline := time.Now().Add(timeout)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() {
				// Closing releases the lock too; the explicit unlock also
				// covers a child process forked while f was open.
				_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("socket: lock the directory %s: %w", dir, err)
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w: another process has held the lock of the directory %s for %s",
				ErrUndetermined, dir, timeout)
		}
		time.Sleep(lockRetry)
	}
}
