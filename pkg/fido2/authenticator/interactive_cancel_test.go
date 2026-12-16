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

package authenticator

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

// TestInteractiveHandler_CancelledSelectionThenNextPrompt checks that a
// cancelled presence prompt leaves no reader that takes the next prompt's input.
func TestInteractiveHandler_CancelledSelectionThenNextPrompt(t *testing.T) {
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close(); _ = pr.Close() })
	handler := NewInteractiveHandlerWithIO(pr, io.Discard, -1)

	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := handler.RequestUserPresence(ctx, &UserPresenceRequest{
				RPID:      "example.com",
				Operation: PresenceOperationSelect,
				Timeout:   5 * time.Second,
			})
			done <- err
		}()
		time.Sleep(50 * time.Millisecond)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled prompt %d: got %v, want context.Canceled", i, err)
		}
	}

	type outcome struct {
		res *UserPresenceResult
		err error
	}
	next := make(chan outcome, 1)
	go func() {
		res, err := handler.RequestUserPresence(context.Background(), &UserPresenceRequest{
			RPID:      "example.com",
			Operation: PresenceOperationSelect,
			Timeout:   2 * time.Second,
		})
		next <- outcome{res, err}
	}()
	time.Sleep(50 * time.Millisecond)

	written := make(chan error, 1)
	go func() {
		_, err := pw.Write([]byte("y\n"))
		written <- err
	}()

	got := <-next
	if got.err != nil || got.res == nil || !got.res.Approved {
		t.Fatalf("next prompt after cancelled Selection: res=%+v err=%v, want approved", got.res, got.err)
	}
	if err := <-written; err != nil {
		t.Fatalf("write: %v", err)
	}
}
