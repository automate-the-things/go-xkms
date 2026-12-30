package ca

import (
	"context"
	"log/slog"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingHandler is a slog.Handler that counts the warnings it is given.
type countingHandler struct {
	mu    sync.Mutex
	count int
}

func (h *countingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *countingHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level < slog.LevelWarn {
		return nil
	}
	h.mu.Lock()
	h.count++
	h.mu.Unlock()
	return nil
}

func (h *countingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *countingHandler) WithGroup(string) slog.Handler { return h }

func (h *countingHandler) records() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.count
}

// Building a CA with the unlogged-issuance opt-out writes nothing to the
// process-wide default logger: the start-up diagnostic belongs to the node
// that wires the CA, not to every caller that builds one.
//
// Not parallel: the test swaps the process-wide default logger.
func TestIssuanceLog_UnloggedConstructionLogsNothing(t *testing.T) {
	h := &countingHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(prev) })

	params := newIssuanceLogTestParams(t)
	params.UnloggedIssuance = true
	_, err := NewFromMultiIdentityConfig(params)
	require.NoError(t, err)

	assert.Zero(t, h.records(), "building a CA with UnloggedIssuance must write nothing to the default logger")
}
