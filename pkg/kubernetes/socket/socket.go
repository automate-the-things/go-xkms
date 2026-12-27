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
// removed, and a socket another server still answers on is refused. Starts
// on one directory take turns under a lock of that directory.
package socket

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Mode is the permission of the socket file.
const Mode os.FileMode = 0o600

// probeTimeout bounds the dial that tells a live socket from a stale one.
const probeTimeout = time.Second

// lockTimeout bounds the wait for the starts ahead of this one, each of which
// holds the directory's lock for a probe and a few file operations.
const lockTimeout = 10 * time.Second

var (
	// ErrInUse is returned when another server listens on the path.
	ErrInUse = errors.New("socket: another server listens on the path")
	// ErrNotSocket is returned when the path holds a file that is not a
	// socket; it is never removed.
	ErrNotSocket = errors.New("socket: the path holds a file that is not a socket")
	// ErrUndetermined is returned when it cannot be told whether another
	// server listens on the path; nothing is removed.
	ErrUndetermined = errors.New("socket: cannot tell whether another server listens on the path")
)

// Listen listens on a Unix socket at path with mode 0600. The socket is
// bound in a private directory beside path, given its mode, and only then
// linked at path, so it is never reachable with a wider mode. The lock of
// path's directory is held from the check of path until the link, so no other
// Listen acts on what that check found. Close removes the socket unless
// another server has replaced it.
func Listen(path string) (net.Listener, error) {
	unlock, err := lockDir(filepath.Dir(path), lockTimeout)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := freePath(path); err != nil {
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
	// Link refuses an existing name, so a socket created since freePath by
	// a server that does not take the lock is never replaced.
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

// freePath makes path free: nothing there, or a stale socket that it removes.
// A socket is stale only when the kernel refuses the connection, which it does
// when no process listens on it. Any other failed dial (no permission, a full
// queue, another socket type, a timeout) may meet a live server. The caller
// holds the lock of path's directory.
func freePath(path string) error {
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
	c, err := net.DialTimeout("unix", path, probeTimeout)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("%w: %s", ErrInUse, path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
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

// Close removes the socket file if it is still this listener's and stops
// listening. The file goes first: while this listener still listens, no other
// Listen takes the path, so the file removed is never a new server's.
func (l *listener) Close() error {
	l.once.Do(func() {
		if fi, err := os.Lstat(l.path); err == nil && os.SameFile(fi, l.fi) {
			_ = os.Remove(l.path)
		}
		l.err = l.UnixListener.Close()
	})
	return l.err
}
