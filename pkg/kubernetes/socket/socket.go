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
//
// A socket is reclaimed only when connecting to it is refused outright
// (ECONNREFUSED): any other dial error, a timeout or a permission error
// among them, may hide a live server, so Listen fails and removes nothing.
// Startups and the removal in Close hold an exclusive lock on the socket's
// directory, so two servers starting on the same path never both find it
// stale, and the second never removes the socket the first just published.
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

var (
	// ErrInUse is returned when another server listens on the path.
	ErrInUse = errors.New("socket: another server listens on the path")
	// ErrNotSocket is returned when the path holds a file that is not a
	// socket; it is never removed.
	ErrNotSocket = errors.New("socket: the path holds a file that is not a socket")
	// ErrUndetermined is returned when probing the socket at the path
	// fails other than by a refused connection (a timeout, a permission
	// error): it may be live, so it is never removed.
	ErrUndetermined = errors.New("socket: the path holds a socket that may be live")
)

// Listen listens on a Unix socket at path with mode 0600. The socket is
// bound in a private directory beside path, given its mode, and only then
// linked at path, so it is never reachable with a wider mode. Close removes
// the socket unless another server has replaced it.
func Listen(path string) (net.Listener, error) {
	unlock, err := lockDir(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("socket: lock the socket's directory: %w", err)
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

// freePath makes path free: nothing there, or a stale socket that it
// removes. A socket is stale only when a dial is refused (ECONNREFUSED);
// any other dial error leaves it in place and fails. The caller holds the
// directory lock.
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
	switch {
	case err == nil:
		_ = c.Close()
		return fmt.Errorf("%w: %s", ErrInUse, path)
	case errors.Is(err, os.ErrNotExist):
		return nil
	case !errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%w: %s: the probe could not tell a live server from a stale socket: %w", ErrUndetermined, path, err)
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
// listener's.
func (l *listener) Close() error {
	l.once.Do(func() {
		l.err = l.UnixListener.Close()
		// The lock keeps a server starting on the path from publishing its
		// socket between the check and the removal.
		unlock, err := lockDir(filepath.Dir(l.path))
		if err != nil {
			return
		}
		defer unlock()
		if fi, err := os.Lstat(l.path); err == nil && os.SameFile(fi, l.fi) {
			_ = os.Remove(l.path)
		}
	})
	return l.err
}
