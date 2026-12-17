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
	staleSocket(t, path)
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

// staleSocket leaves a socket at path that nobody listens on, as a server
// that died does.
func staleSocket(t *testing.T, path string) {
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

// TestListen_UndeterminedProbeKeepsSocket: a dial error other than a
// refused connection (here a permission error on a live socket) is no proof
// the socket is stale, so Listen fails and the live socket stays.
func TestListen_UndeterminedProbeKeepsSocket(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root connects whatever the socket's mode")
	}
	path := socketPath(t)
	live := listen(t, path)
	serve(live)
	if err := os.Chmod(path, 0); err != nil {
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
	if err := os.Chmod(path, Mode); err != nil {
		t.Fatalf("the live socket was removed: %v", err)
	}
	if err := dial(path); err != nil {
		t.Fatalf("the live socket stopped answering: %v", err)
	}
}

// TestListen_ConcurrentStartupsOneWins: startups racing on one stale socket
// are serialized: one reclaims it, the rest find it live, and none removes
// the socket the winner published.
func TestListen_ConcurrentStartupsOneWins(t *testing.T) {
	for round := 0; round < 20; round++ {
		path := socketPath(t)
		staleSocket(t, path)

		const n = 8
		type result struct {
			l   net.Listener
			err error
		}
		results := make(chan result, n)
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			go func() {
				<-start
				l, err := Listen(path)
				results <- result{l, err}
			}()
		}
		close(start)

		var winners []net.Listener
		for i := 0; i < n; i++ {
			r := <-results
			switch {
			case r.err == nil:
				winners = append(winners, r.l)
				serve(r.l)
			case !errors.Is(r.err, ErrInUse):
				t.Errorf("round %d: Listen: %v, want ErrInUse for every loser", round, r.err)
			}
		}
		if len(winners) != 1 {
			t.Fatalf("round %d: %d startups listen, want exactly one", round, len(winners))
		}
		if err := dial(path); err != nil {
			t.Fatalf("round %d: the winner's socket does not answer: %v", round, err)
		}
		if err := winners[0].Close(); err != nil {
			t.Fatal(err)
		}
	}
}
