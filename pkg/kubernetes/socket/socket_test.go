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
	"runtime"
	"slices"
	"sync"
	"syscall"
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

// wantEntries checks that the directory of path holds the given names and,
// on Windows, the lock file, which stays there on purpose. Unix locks the
// directory itself and leaves no file.
func wantEntries(t *testing.T, path string, want ...string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		want = append(want, ".socket.lock")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("the directory holds %q, want %q", got, want)
	}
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

	// The private directory the socket was bound in is gone.
	wantEntries(t, path, filepath.Base(path))

	if err := l.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after Close the socket is still there: %v", err)
	}
	wantEntries(t, path)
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

func TestListen_MissingDirectory(t *testing.T) {
	parent := t.TempDir()
	l, err := Listen(filepath.Join(parent, "missing", "plugin.sock"))
	if err == nil {
		_ = l.Close()
		t.Fatal("Listen opened a socket in a directory that does not exist")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Listen: %v, want os.ErrNotExist", err)
	}
	// Neither the directory nor a lock file was created.
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("Listen left %v behind", entries)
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

// leaveStale leaves the socket of a server that died at path.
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
	path := socketPath(t)
	leaveStale(t, path)

	const starts = 32
	listeners := make([]net.Listener, starts)
	errs := make([]error, starts)
	begin := make(chan struct{})
	var wg sync.WaitGroup
	for i := range starts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-begin
			listeners[i], errs[i] = Listen(path)
		}()
	}
	close(begin)
	wg.Wait()

	won := 0
	for i, l := range listeners {
		if errs[i] == nil {
			won++
			t.Cleanup(func() { _ = l.Close() })
			serve(l)
			continue
		}
		if !errors.Is(errs[i], ErrInUse) {
			t.Errorf("start %d: %v, want ErrInUse", i, errs[i])
		}
	}
	if won != 1 {
		t.Fatalf("%d starts listen, want 1", won)
	}
	if err := dial(path); err != nil {
		t.Fatalf("the winner does not answer: %v", err)
	}
}

func TestListen_OnlyARefusedDialIsStale(t *testing.T) {
	for name, cause := range map[string]error{
		"time-out":       os.ErrDeadlineExceeded,
		"permission":     os.NewSyscallError("connect", syscall.EACCES),
		"too many files": os.NewSyscallError("socket", syscall.EMFILE),
		"full backlog":   os.NewSyscallError("connect", syscall.EAGAIN),
	} {
		t.Run(name, func(t *testing.T) {
			path := socketPath(t)
			serve(listen(t, path))
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}

			l, err := listenProbe(path, func(string) (net.Conn, error) {
				return nil, &net.OpError{Op: "dial", Net: "unix", Err: cause}
			})
			if err == nil {
				_ = l.Close()
				t.Fatal("Listen took over a socket it could not probe")
			}
			if !errors.Is(err, ErrUndetermined) || !errors.Is(err, cause) {
				t.Fatalf("Listen: %v, want ErrUndetermined with the cause", err)
			}
			after, err := os.Lstat(path)
			if err != nil {
				t.Fatalf("the socket was removed: %v", err)
			}
			if !os.SameFile(before, after) {
				t.Fatal("the socket was replaced")
			}
			if err := dial(path); err != nil {
				t.Fatalf("the live socket stopped answering: %v", err)
			}
		})
	}

	// Windows has Unix stream sockets only.
	if runtime.GOOS == "windows" {
		return
	}
	t.Run("other socket type", func(t *testing.T) {
		path := socketPath(t)
		held, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = held.Close() })
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}

		l, err := Listen(path)
		if err == nil {
			_ = l.Close()
			t.Fatal("Listen took over the socket of a datagram server")
		}
		if !errors.Is(err, ErrUndetermined) || !errors.Is(err, syscall.EPROTOTYPE) {
			t.Fatalf("Listen: %v, want ErrUndetermined with the cause", err)
		}
		after, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("the socket was removed: %v", err)
		}
		if !os.SameFile(before, after) {
			t.Fatal("the socket was replaced")
		}
		wantEntries(t, path, filepath.Base(path))
	})
}

func TestLockDir_WaitIsBounded(t *testing.T) {
	dir := t.TempDir()
	held, err := lockDir(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := lockDir(dir, 20*time.Millisecond); err == nil {
		_ = l.close()
		t.Fatal("the lock was taken twice")
	} else if !errors.Is(err, ErrUndetermined) {
		t.Fatalf("lockDir: %v, want ErrUndetermined", err)
	}
	if err := held.close(); err != nil {
		t.Fatalf("release: %v", err)
	}
	again, err := lockDir(dir, 0)
	if err != nil {
		t.Fatalf("the released lock is still taken: %v", err)
	}
	if err := again.close(); err != nil {
		t.Fatalf("release: %v", err)
	}
}

// Close must not check and remove the socket while another start holds the
// directory: that start could put its own socket there in between.
func TestListen_CloseWaitsForTheLock(t *testing.T) {
	path := socketPath(t)
	l := listen(t, path)
	serve(l)

	lock, err := lockDir(filepath.Dir(path), 0)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- l.Close() }()
	select {
	case err := <-closed:
		t.Errorf("Close did not wait for the lock: %v", err)
	case <-time.After(50 * time.Millisecond):
		if err := dial(path); err != nil {
			t.Errorf("the socket went away while the lock was held: %v", err)
		}
	}
	if err := lock.close(); err != nil {
		t.Fatalf("release: %v", err)
	}
	if t.Failed() {
		return
	}
	if err := <-closed; err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after Close the socket is still there: %v", err)
	}
}
