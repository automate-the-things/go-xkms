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

package socket

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// socketPath returns a socket path in a fresh directory.
func socketPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "plugin.sock")
}

// listen opens path with Listen and closes it when the test ends.
func listen(t *testing.T, path string) net.Listener {
	t.Helper()
	l, err := Listen(path)
	if err != nil {
		t.Fatalf("Listen(%s): %v", path, err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// serve accepts and closes connections on l until it is closed.
func serve(l net.Listener) {
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
}

// dial reports whether a client reaches the socket at path.
func dial(path string) error {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return err
	}
	return c.Close()
}

func TestListen_Permissions(t *testing.T) {
	path := socketPath(t)
	l := listen(t, path)
	serve(l)

	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if fi.Mode().Type() != os.ModeSocket {
		t.Fatalf("%s is %v, want a socket", path, fi.Mode().Type())
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket mode is %#o, want 0600", perm)
	}
	if err := dial(path); err != nil {
		t.Fatalf("dial the socket: %v", err)
	}

	// Nothing besides the socket is left beside it.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("the directory holds %d entries, want only the socket", len(entries))
	}

	if err := l.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after Close the socket is still there: %v", err)
	}
}

func TestListen_StaleSocketRemoved(t *testing.T) {
	path := socketPath(t)

	// A server that died leaves its socket behind: nobody listens on it.
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("the stale socket is missing: %v", err)
	}

	l := listen(t, path)
	serve(l)
	if err := dial(path); err != nil {
		t.Fatalf("dial the new socket: %v", err)
	}
}

func TestListen_LiveSocketRefused(t *testing.T) {
	path := socketPath(t)
	live := listen(t, path)
	serve(live)

	l, err := Listen(path)
	if err == nil {
		_ = l.Close()
		t.Fatal("Listen took over a socket another server listens on")
	}
	if !errors.Is(err, ErrInUse) {
		t.Fatalf("Listen: %v, want ErrInUse", err)
	}
	// The live server still answers on its socket.
	if err := dial(path); err != nil {
		t.Fatalf("the live socket stopped answering: %v", err)
	}
}

// leaveStale leaves a socket at path that nobody listens on.
func leaveStale(t *testing.T, path string) {
	t.Helper()
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestListen_ConcurrentStartsOneWins(t *testing.T) {
	const rounds, starts = 20, 16
	for range rounds {
		path := socketPath(t)
		leaveStale(t, path)

		var (
			wg        sync.WaitGroup
			begin     = make(chan struct{})
			listeners [starts]net.Listener
			errs      [starts]error
		)
		for i := range starts {
			wg.Go(func() {
				<-begin
				listeners[i], errs[i] = Listen(path)
			})
		}
		close(begin)
		wg.Wait()

		var winner net.Listener
		winners := 0
		for i, l := range listeners {
			if errs[i] == nil {
				winners++
				winner = l
				t.Cleanup(func() { _ = l.Close() })
				continue
			}
			if !errors.Is(errs[i], ErrInUse) {
				t.Errorf("start %d: %v, want ErrInUse", i, errs[i])
			}
		}
		if winners != 1 {
			t.Fatalf("%d starts listen, want 1", winners)
		}
		serve(winner)
		if err := dial(path); err != nil {
			t.Fatalf("the winner does not answer: %v", err)
		}
	}
}

func TestListen_OnlyARefusedDialIsStale(t *testing.T) {
	// refused asserts that Listen cannot tell, and leaves the socket.
	refused := func(t *testing.T, path string) {
		t.Helper()
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		l, err := Listen(path)
		if err == nil {
			_ = l.Close()
			t.Fatal("Listen took over a socket it could not probe")
		}
		if !errors.Is(err, ErrUndetermined) {
			t.Fatalf("Listen: %v, want ErrUndetermined", err)
		}
		after, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("the socket was removed: %v", err)
		}
		if !os.SameFile(before, after) {
			t.Fatal("the socket was replaced")
		}
	}

	t.Run("a server of another socket type", func(t *testing.T) {
		path := socketPath(t)
		c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		refused(t, path)
	})

	t.Run("no permission to connect", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root may connect to any socket")
		}
		path := socketPath(t)
		serve(listen(t, path))
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		refused(t, path)
	})
}

func TestLockDir_HeldLockIsUndetermined(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockDir(dir, time.Second)
	if err != nil {
		t.Fatalf("lockDir: %v", err)
	}
	if again, err := lockDir(dir, 30*time.Millisecond); !errors.Is(err, ErrUndetermined) {
		if err == nil {
			again()
		}
		t.Fatalf("lockDir on a held lock: %v, want ErrUndetermined", err)
	}
	unlock()
	unlock, err = lockDir(dir, time.Second)
	if err != nil {
		t.Fatalf("lockDir after the release: %v", err)
	}
	unlock()
}

func TestListen_MissingDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent", "plugin.sock")
	l, err := Listen(path)
	if err == nil {
		_ = l.Close()
		t.Fatal("Listen opened a socket in a directory that does not exist")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Listen: %v, want os.ErrNotExist", err)
	}
}

// A start that meets another server's Close either finds the socket served or
// finds the path free; that Close never removes the new server's socket.
func TestListen_StartDuringClose(t *testing.T) {
	path := socketPath(t)
	for range 500 {
		old, err := Listen(path)
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		closed := make(chan error, 1)
		go func() { closed <- old.Close() }()

		var next net.Listener
		for next == nil {
			next, err = Listen(path)
			if err != nil && !errors.Is(err, ErrInUse) && !errors.Is(err, ErrUndetermined) {
				t.Fatalf("Listen during Close: %v", err)
			}
		}
		if err := <-closed; err != nil {
			t.Fatalf("close: %v", err)
		}
		err = dial(path)
		if cerr := next.Close(); cerr != nil {
			t.Fatalf("close: %v", cerr)
		}
		if err != nil {
			t.Fatalf("the old server's Close removed the new server's socket: %v", err)
		}
	}
}

func TestListen_OtherFileRefused(t *testing.T) {
	path := socketPath(t)
	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(path)
	if err == nil {
		_ = l.Close()
		t.Fatal("Listen replaced a regular file")
	}
	if !errors.Is(err, ErrNotSocket) {
		t.Fatalf("Listen: %v, want ErrNotSocket", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "not a socket" {
		t.Fatalf("the file was changed: %q, %v", b, err)
	}
}

func TestListen_CloseLeavesAReplacementAlone(t *testing.T) {
	path := socketPath(t)
	first, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	// Another server replaced the socket (after this one stopped
	// answering); closing the first must not remove the second's.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	second := listen(t, path)
	serve(second)
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := dial(path); err != nil {
		t.Fatalf("closing the first listener removed the second's socket: %v", err)
	}
}
