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

// Package socket opens a private Unix socket for a local plugin: only the
// owner may connect (mode 0600), a socket left by a server that died is
// removed, and a socket another server still answers on is refused.
package socket

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Mode is the permission of the socket file.
const Mode os.FileMode = 0o600

// probeTimeout bounds the dial that tells a live socket from a stale one.
const probeTimeout = time.Second

const (
	// listenLockWait bounds how long Listen waits for the directory lock.
	listenLockWait = 10 * time.Second
	// closeLockWait bounds how long Close waits for the directory lock.
	closeLockWait = 2 * time.Second
	// lockPoll is the pause between two attempts to take the lock.
	lockPoll = 5 * time.Millisecond
)

var (
	// ErrInUse is returned when another server listens on the path.
	ErrInUse = errors.New("socket: another server listens on the path")
	// ErrNotSocket is returned when the path holds a file that is not a
	// socket; it is never removed.
	ErrNotSocket = errors.New("socket: the path holds a file that is not a socket")
	// ErrUndetermined is returned when Listen cannot tell whether another
	// server uses the path: the dial of the socket there failed for another
	// reason than a refused connection, or the lock on the directory stayed
	// taken. Nothing is removed.
	ErrUndetermined = errors.New("socket: cannot tell whether another server uses the path")
)

// Listen listens on a Unix socket at path with mode 0600. The socket is
// bound in a private directory beside path, given its mode, and only then
// linked at path, so it is never reachable with a wider mode. Close removes
// the socket unless another server has replaced it.
//
// Listen holds a lock on the directory of path from the check of path until
// its own socket is linked there, so of several servers that start at once
// one listens and the others get ErrInUse. On Unix the lock is on the open
// directory itself and leaves no file. On Windows it is on the empty file
// .socket.lock in that directory, which stays there. The system releases the
// lock of a process that dies.
func Listen(path string) (net.Listener, error) {
	return listenProbe(path, dialSocket)
}

// dialSocket connects to the socket at path.
func dialSocket(path string) (net.Conn, error) {
	return net.DialTimeout("unix", path, probeTimeout)
}

// listenProbe is Listen with the dial that probes a socket already at path.
func listenProbe(path string, dial func(string) (net.Conn, error)) (net.Listener, error) {
	lock, err := lockDir(filepath.Dir(path), listenLockWait)
	if err != nil {
		return nil, err
	}
	defer func() { _ = lock.close() }()

	if err := freePath(path, dial); err != nil {
		return nil, err
	}

	dir, err := os.MkdirTemp(filepath.Dir(path), ".socket-")
	if err != nil {
		return nil, fmt.Errorf("socket: private directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	tmp := filepath.Join(dir, "s")
	ul, err := net.ListenUnix("unix", &net.UnixAddr{Name: tmp, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("socket: listen: %w", err)
	}
	ul.SetUnlinkOnClose(false)
	fail := func(err error) (net.Listener, error) {
		_ = ul.Close()
		return nil, err
	}
	if err := os.Chmod(tmp, Mode); err != nil {
		return fail(fmt.Errorf("socket: chmod: %w", err))
	}
	// Link refuses an existing name, so a file that a process without the
	// lock created since freePath is never replaced.
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fail(fmt.Errorf("%w: %s", ErrInUse, path))
		}
		return fail(fmt.Errorf("socket: link: %w", err))
	}
	fi, err := os.Lstat(path)
	if err != nil {
		_ = os.Remove(path)
		return fail(fmt.Errorf("socket: stat: %w", err))
	}
	return &listener{
		UnixListener: ul,
		addr:         &net.UnixAddr{Name: path, Net: "unix"},
		path:         path,
		fi:           fi,
	}, nil
}

// lockDir takes the lock on dir and waits for it at most wait.
func lockDir(dir string, wait time.Duration) (*dirLock, error) {
	lock, err := openDirLock(dir)
	if err != nil {
		return nil, fmt.Errorf("socket: open the directory lock: %w", err)
	}
	for deadline := time.Now().Add(wait); ; time.Sleep(lockPoll) {
		ok, err := lock.tryLock()
		if ok {
			return lock, nil
		}
		if err != nil {
			_ = lock.close()
			return nil, fmt.Errorf("socket: lock %s: %w", dir, err)
		}
		if !time.Now().Before(deadline) {
			_ = lock.close()
			return nil, fmt.Errorf("%w: another process holds the lock on %s", ErrUndetermined, dir)
		}
	}
}

// freePath makes path free: nothing there, or a stale socket that it removes.
// Only a refused dial proves a socket stale. The caller holds the directory
// lock.
func freePath(path string, dial func(string) (net.Conn, error)) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("socket: stat: %w", err)
	}
	if fi.Mode().Type() != os.ModeSocket {
		return fmt.Errorf("%w: %s", ErrNotSocket, path)
	}
	c, err := dial(path)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("%w: %s", ErrInUse, path)
	}
	if !refused(err) {
		return fmt.Errorf("%w: %w", ErrUndetermined, err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("socket: remove the stale socket: %w", err)
	}
	return nil
}

// listener removes its own socket file on Close.
type listener struct {
	*net.UnixListener
	addr *net.UnixAddr
	path string
	fi   os.FileInfo
	once sync.Once
	err  error
}

// Addr reports the socket path.
func (l *listener) Addr() net.Addr { return l.addr }

// Close stops listening and removes the socket file if it is still this
// listener's. It removes the file under the directory lock and before it
// stops listening: a server that starts meanwhile cannot take the socket for
// stale and put its own there between the check and the removal. Without the
// lock the file stays, and the next start removes it as stale.
func (l *listener) Close() error {
	l.once.Do(func() {
		if lock, err := lockDir(filepath.Dir(l.path), closeLockWait); err == nil {
			defer func() { _ = lock.close() }()
			if fi, err := os.Lstat(l.path); err == nil && os.SameFile(fi, l.fi) {
				_ = os.Remove(l.path)
			}
		}
		l.err = l.UnixListener.Close()
	})
	return l.err
}
