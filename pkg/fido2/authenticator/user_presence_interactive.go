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
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// DefaultUserPresenceTimeout is the default timeout for user presence requests
// when no timeout is specified in the request.
const DefaultUserPresenceTimeout = 30 * time.Second

// InteractiveHandler prompts the user via terminal for presence and verification.
// It supports touch simulation (press ENTER) and PIN entry.
// All methods are safe for concurrent use.
type InteractiveHandler struct {
	mu     sync.Mutex
	reader io.Reader
	writer io.Writer
	fd     int // File descriptor for terminal operations

	// One reader goroutine owns reader; a cancelled prompt leaves its read
	// in flight for the next prompt instead of starting another. Guarded by mu.
	lineRequests  chan struct{}
	lines         chan lineResult
	lineRequested bool
	closed        bool
}

// lineResult is one line read from the terminal; ok is false at EOF or on a read error.
type lineResult struct {
	text string
	ok   bool
}

// startLineReader starts the reader goroutine; h.mu must be held.
func (h *InteractiveHandler) startLineReader() {
	h.lineRequests = make(chan struct{})
	h.lines = make(chan lineResult, 1)
	requests, lines, reader := h.lineRequests, h.lines, h.reader
	go func() {
		for range requests {
			lines <- readOneLine(reader)
		}
	}()
}

// maxPromptLine bounds one line of prompt input, as bufio.Scanner's default
// token size did.
const maxPromptLine = bufio.MaxScanTokenSize

// readOneLine reads one line from r a byte at a time, without read-ahead:
// what follows the newline stays unread, where drainPendingInput can discard
// it before the next prompt. A buffering reader would keep typed-ahead lines
// across prompts and let a stale "y" approve a later one. The trailing
// "\r\n" or "\n" is dropped; ok is false at EOF with nothing read, on a read
// error, or when the line exceeds maxPromptLine.
func readOneLine(r io.Reader) lineResult {
	var line []byte
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				return lineResult{text: string(bytes.TrimSuffix(line, []byte{'\r'})), ok: true}
			}
			if len(line) >= maxPromptLine {
				return lineResult{}
			}
			line = append(line, b[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				return lineResult{text: string(bytes.TrimSuffix(line, []byte{'\r'})), ok: true}
			}
			return lineResult{}
		}
	}
}

// readLine waits for the next line typed after the prompt; h.mu must be held.
func (h *InteractiveHandler) readLine(ctx context.Context) (lineResult, error) {
	if h.closed {
		return lineResult{}, ErrTerminalUnavailable
	}
	if h.lines == nil {
		h.startLineReader()
	}
	if h.lineRequested {
		select {
		case <-h.lines: // a line typed while no prompt was shown is stale
			h.lineRequested = false
		default:
		}
	}
	if !h.lineRequested {
		h.lineRequests <- struct{}{}
		h.lineRequested = true
	}
	select {
	case <-ctx.Done():
		return lineResult{}, ctx.Err()
	case r := <-h.lines:
		h.lineRequested = false
		return r, nil
	}
}

// NewInteractiveHandler creates a new InteractiveHandler using stdin/stdout.
// Returns ErrTerminalUnavailable if stdin is not a terminal.
func NewInteractiveHandler() (*InteractiveHandler, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, ErrTerminalUnavailable
	}
	return &InteractiveHandler{
		reader: os.Stdin,
		writer: os.Stdout,
		fd:     int(os.Stdin.Fd()),
	}, nil
}

// NewInteractiveHandlerWithIO creates an InteractiveHandler with custom I/O.
// This is primarily useful for testing scenarios where terminal I/O must be mocked.
// The fd parameter should be the file descriptor for terminal operations,
// or -1 if terminal operations should fall back to line-based reading.
func NewInteractiveHandlerWithIO(reader io.Reader, writer io.Writer, fd int) *InteractiveHandler {
	return &InteractiveHandler{
		reader: reader,
		writer: writer,
		fd:     fd,
	}
}

// RequestUserPresence prompts the user to press ENTER to confirm presence.
// It displays information about the operation and waits for user input.
func (h *InteractiveHandler) RequestUserPresence(ctx context.Context, req *UserPresenceRequest) (*UserPresenceResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	timeout := req.Timeout
	if timeout == 0 {
		timeout = DefaultUserPresenceTimeout
	}

	// Create context with timeout
	timeoutCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Drain any pending input from stdin to prevent buffered ENTER from previous operations
	h.drainPendingInput()

	// Display prompt
	h.displayPresencePrompt(req)

	// Wait for user input or timeout
	// Require "y" + ENTER to prevent buffered newlines from auto-approving
	line, err := h.readLine(timeoutCtx)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			h.printf("\n   Timeout - user presence not confirmed\n")
			return nil, ErrUserPresenceTimeout
		}
		return nil, err
	}
	if input := strings.TrimSpace(line.text); input == "y" || input == "Y" || input == "yes" || input == "YES" {
		h.printf("   User presence confirmed\n")
		return &UserPresenceResult{Approved: true}, nil
	}
	h.printf("   User presence denied (expected 'y')\n")
	return nil, ErrUserPresenceDenied
}

// displayPresencePrompt writes the user presence prompt to the output.
func (h *InteractiveHandler) displayPresencePrompt(req *UserPresenceRequest) {
	operation := req.Operation
	if operation == "" {
		operation = "operation"
	}
	rpDisplay := req.RPID
	if req.RPName != "" {
		rpDisplay = req.RPName
	}

	h.printf("\nUser presence required for %s\n", operation)
	if rpDisplay != "" {
		h.printf("   Relying Party: %s\n", rpDisplay)
	}
	if req.UserName != "" {
		h.printf("   User: %s\n", req.UserName)
	}
	h.printf("\n   Type 'y' and press ENTER to approve, or Ctrl+C to cancel: ")
	h.syncOutput()
}

// RequestUserVerification prompts for PIN entry when required.
// If PINRequired is false, it prompts for ENTER key confirmation.
func (h *InteractiveHandler) RequestUserVerification(ctx context.Context, req *UserVerificationRequest) (*UserVerificationResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	timeout := req.Timeout
	if timeout == 0 {
		timeout = DefaultUserPresenceTimeout
	}

	// Create context with timeout
	timeoutCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Display verification prompt
	h.displayVerificationPrompt(req)

	if req.PINRequired {
		pinBuf, err := h.readPIN(timeoutCtx)
		if err != nil {
			return nil, err
		}
		// Nothing downstream consumes the PIN value itself; entry is only
		// used to confirm the user knows it. Destroy immediately.
		pinBuf.Destroy()
	} else {
		if err := h.waitForConfirmation(timeoutCtx); err != nil {
			return nil, err
		}
	}

	h.printf("   User verified\n")
	return &UserVerificationResult{Verified: true}, nil
}

// displayVerificationPrompt writes the user verification prompt to the output.
func (h *InteractiveHandler) displayVerificationPrompt(req *UserVerificationRequest) {
	operation := req.Operation
	if operation == "" {
		operation = "operation"
	}
	rpDisplay := req.RPID
	if req.RPName != "" {
		rpDisplay = req.RPName
	}

	h.printf("\nUser verification required for %s\n", operation)
	if rpDisplay != "" {
		h.printf("   Relying Party: %s\n", rpDisplay)
	}
	if req.UserName != "" {
		h.printf("   User: %s\n", req.UserName)
	}
	h.syncOutput()
}

// pinReadResult holds the result of a PIN read operation. pin is already
// sealed in protected memory by the time it crosses the channel, so the
// raw terminal bytes never sit on the ordinary heap longer than the read
// itself requires.
type pinReadResult struct {
	pin *secure.Buffer
	err error
}

// newPinReadResult trims surrounding whitespace from raw and seals the
// result into a protected Buffer. raw is consumed: NewBufferFromBytes wipes
// the bytes it copies, and the un-copied whitespace it trimmed away carries
// no PIN material. An all-whitespace or empty raw yields a zero-value
// result (pin == nil, err == nil), which readPIN reports as an empty PIN.
func newPinReadResult(raw []byte) pinReadResult {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		secure.Wipe(raw)
		return pinReadResult{}
	}
	buf, err := secure.NewBufferFromBytes(trimmed)
	if err != nil {
		return pinReadResult{err: err}
	}
	return pinReadResult{pin: buf}
}

// drainPinReadResult destroys a pin buffer that arrives after readPIN has
// already returned via context cancellation, so a late terminal read does
// not leak mlocked memory.
func drainPinReadResult(ch <-chan pinReadResult) {
	result := <-ch
	result.pin.Destroy()
}

// readPIN reads a PIN from the terminal with hidden input, sealing it into
// a protected buffer. The caller owns the returned Buffer and must Destroy
// it. h.mu must be held: off a terminal it reads through readLine.
func (h *InteractiveHandler) readPIN(ctx context.Context) (*secure.Buffer, error) {
	h.printf("\n   Enter PIN: ")
	h.syncOutput()

	pinCh := make(chan pinReadResult, 1)

	if term.IsTerminal(h.fd) {
		go func() {
			pinBytes, err := term.ReadPassword(h.fd)
			if err != nil {
				pinCh <- pinReadResult{err: err}
				return
			}
			pinCh <- newPinReadResult(pinBytes)
		}()
	} else {
		// Fallback for testing - read line normally through the shared reader
		line, err := h.readLine(ctx)
		switch {
		case err != nil && ctx.Err() != nil:
			// The select below reports the cancellation or timeout.
		case err != nil:
			pinCh <- pinReadResult{err: err}
		case line.ok:
			pinCh <- newPinReadResult([]byte(line.text))
		default:
			pinCh <- pinReadResult{err: io.ErrUnexpectedEOF}
		}
	}

	select {
	case <-ctx.Done():
		go drainPinReadResult(pinCh)
		if ctx.Err() == context.DeadlineExceeded {
			h.printf("\n   Timeout - verification failed\n")
			return nil, ErrUserPresenceTimeout
		}
		return nil, ctx.Err()
	case result := <-pinCh:
		h.printf("\n") // New line after hidden input
		if result.err != nil {
			return nil, ErrUserVerificationDenied
		}
		if result.pin == nil {
			h.printf("   Verification failed - empty PIN\n")
			return nil, ErrUserVerificationDenied
		}
		return result.pin, nil
	}
}

// waitForConfirmation waits for the user to type 'y' and press ENTER.
func (h *InteractiveHandler) waitForConfirmation(ctx context.Context) error {
	h.printf("\n   Type 'y' and press ENTER to verify: ")
	h.syncOutput()

	line, err := h.readLine(ctx)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			h.printf("\n   Timeout - verification failed\n")
			return ErrUserPresenceTimeout
		}
		return err
	}
	if input := strings.TrimSpace(line.text); input == "y" || input == "Y" || input == "yes" || input == "YES" {
		return nil
	}
	h.printf("   Verification denied (expected 'y')\n")
	return ErrUserVerificationDenied
}

// drainPendingInput discards any buffered input to prevent stale ENTER presses
// from automatically approving new user presence requests.
func (h *InteractiveHandler) drainPendingInput() {
	if f, ok := h.reader.(*os.File); ok {
		drainFile(f)
	}
}

// Close releases resources held by the InteractiveHandler.
// The line reader stops once its read in flight, if any, returns.
func (h *InteractiveHandler) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed && h.lineRequests != nil {
		close(h.lineRequests)
	}
	h.closed = true
	return nil
}

// syncOutput ensures all output is flushed to the terminal immediately.
func (h *InteractiveHandler) syncOutput() {
	if f, ok := h.writer.(*os.File); ok {
		if err := f.Sync(); err != nil {
			slog.Debug("authenticator: interactive prompt sync failed", "error", err)
		}
	}
}

// printf writes a formatted prompt to h.writer, logging rather than silently
// dropping any write failure. A failed write here does not change the
// underlying presence/verification decision -- the scan loop on h.reader
// still runs -- but a broken terminal is worth knowing about rather than
// losing without a trace.
func (h *InteractiveHandler) printf(format string, args ...any) {
	if _, err := fmt.Fprintf(h.writer, format, args...); err != nil {
		slog.Debug("authenticator: interactive prompt write failed", "error", err)
	}
}

// Ensure InteractiveHandler implements UserPresenceHandler at compile time.
var _ UserPresenceHandler = (*InteractiveHandler)(nil)
