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
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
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

// TestReadOneLine_NoReadAhead checks that a prompt read consumes its own line
// and nothing after it, and refuses EOF, read errors and overlong lines.
func TestReadOneLine_NoReadAhead(t *testing.T) {
	r := bytes.NewReader([]byte("y\r\nsecond\nlast"))
	if got := readOneLine(r); !got.ok || got.text != "y" {
		t.Fatalf("first line: %+v, want y", got)
	}
	if r.Len() != len("second\nlast") {
		t.Fatalf("read ahead: %d bytes left, want %d", r.Len(), len("second\nlast"))
	}
	if got := readOneLine(r); !got.ok || got.text != "second" {
		t.Fatalf("second line: %+v, want second", got)
	}
	if got := readOneLine(r); !got.ok || got.text != "last" {
		t.Fatalf("unterminated last line: %+v, want last", got)
	}
	if got := readOneLine(r); got.ok {
		t.Fatalf("at EOF: %+v, want not ok", got)
	}
	if got := readOneLine(iotestErrReader{}); got.ok {
		t.Fatalf("read error: %+v, want not ok", got)
	}
	if got := readOneLine(strings.NewReader(strings.Repeat("y", maxPromptLine+1) + "\n")); got.ok {
		t.Fatalf("overlong line: ok, want not ok")
	}
}

type iotestErrReader struct{}

func (iotestErrReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }
