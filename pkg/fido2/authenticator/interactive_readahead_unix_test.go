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

//go:build !windows

package authenticator

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestInteractiveHandler_TypedAheadLineDoesNotApproveNextPrompt checks that
// lines arriving in one read (pasted or piped input) do not carry a "y" into
// a later prompt: the handler reads no further than the answered line, and
// the next prompt discards what is pending before it asks.
func TestInteractiveHandler_TypedAheadLineDoesNotApproveNextPrompt(t *testing.T) {
	// A blocking pipe opened like stdin: os.Pipe registers its ends with
	// the runtime poller, where drainFile's non-blocking read would park.
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("pipe: %v", err)
	}
	pr, pw := os.NewFile(uintptr(fds[0]), "stdin"), os.NewFile(uintptr(fds[1]), "typist")
	t.Cleanup(func() { _ = pw.Close(); _ = pr.Close() })
	handler := NewInteractiveHandlerWithIO(pr, io.Discard, -1)
	t.Cleanup(func() { _ = handler.Close() })

	type outcome struct {
		res *UserPresenceResult
		err error
	}
	first := make(chan outcome, 1)
	go func() {
		res, err := handler.RequestUserPresence(context.Background(), &UserPresenceRequest{
			RPID:      "example.com",
			Operation: PresenceOperationSelect,
			Timeout:   2 * time.Second,
		})
		first <- outcome{res, err}
	}()
	time.Sleep(100 * time.Millisecond)

	// Both lines reach the terminal in one write while the first prompt reads.
	if _, err := pw.Write([]byte("y\ny\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := <-first; got.err != nil || got.res == nil || !got.res.Approved {
		t.Fatalf("first prompt: res=%+v err=%v, want approved", got.res, got.err)
	}

	res, err := handler.RequestUserPresence(context.Background(), &UserPresenceRequest{
		RPID:      "example.com",
		Operation: "register",
		Timeout:   300 * time.Millisecond,
	})
	if !errors.Is(err, ErrUserPresenceTimeout) {
		t.Fatalf("second prompt: res=%+v err=%v, want ErrUserPresenceTimeout (the typed-ahead y must not approve it)", res, err)
	}

	// Close the write end so the reader parked on the empty pipe returns.
	_ = pw.Close()
}
