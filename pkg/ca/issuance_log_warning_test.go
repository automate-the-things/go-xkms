package ca

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unloggedWarningText is the part of the start-up warning that names the
// unlogged-issuance opt-out.
const unloggedWarningText = "without a transparency log entry"

// countingHandler is a slog.Handler that counts the warnings whose message
// names the unlogged-issuance opt-out.
type countingHandler struct {
	mu    sync.Mutex
	count int
}

func (h *countingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *countingHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelWarn && strings.Contains(r.Message, unloggedWarningText) {
		h.mu.Lock()
		h.count++
		h.mu.Unlock()
	}
	return nil
}

func (h *countingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *countingHandler) WithGroup(string) slog.Handler { return h }

func (h *countingHandler) warnings() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.count
}

// captureUnloggedWarnings routes the default logger to a counting handler
// and resets the once-per-process warning for the duration of the test.
func captureUnloggedWarnings(t *testing.T) *countingHandler {
	t.Helper()
	h := &countingHandler{}
	prevLogger := slog.Default()
	prevOnce := unloggedIssuanceWarnOnce
	unloggedIssuanceWarnOnce = new(sync.Once)
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() {
		slog.SetDefault(prevLogger)
		unloggedIssuanceWarnOnce = prevOnce
	})
	return h
}

// Not parallel: the test swaps the process-wide default logger and the
// once-per-process warning.
func TestIssuanceLog_UnloggedWarnsOncePerProcess(t *testing.T) {
	h := captureUnloggedWarnings(t)
	for range 2 {
		params := newIssuanceLogTestParams(t)
		params.UnloggedIssuance = true
		_, err := NewFromMultiIdentityConfig(params)
		require.NoError(t, err)
	}

	assert.Equal(t, 1, h.warnings(), "two CAs built with UnloggedIssuance log the start-up warning once")
}

func TestIssuanceLog_LoggedCAWarnsNothing(t *testing.T) {
	h := captureUnloggedWarnings(t)

	params := newIssuanceLogTestParams(t)
	params.IssuanceLog = &recordingIssuanceLog{}
	_, err := NewFromMultiIdentityConfig(params)
	require.NoError(t, err)

	assert.Equal(t, 0, h.warnings(), "a CA built with IssuanceLog logs no unlogged-issuance warning")
}
