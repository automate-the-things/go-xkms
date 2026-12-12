package mcptool

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// A tool call slower than the configured connection timeout succeeds when
// the caller's own deadline is longer: the transport puts no response
// deadline of its own on every call.
func TestCall_SlowCallWithinCallerDeadlineSucceeds(t *testing.T) {
	addr, cleanup := newTestServer(t, map[string]func(args map[string]any) serverResponse{
		"xkms_slow_op": func(map[string]any) serverResponse {
			time.Sleep(600 * time.Millisecond)
			return serverResponse{Result: `{"ok":true}`}
		},
	})
	defer cleanup()

	cfg := transport.DefaultConfig()
	cfg.Address = addr
	cfg.Timeout = 200 * time.Millisecond
	c := NewClient(cfg)
	require.NoError(t, c.Connect(context.Background()))
	defer func() { _ = c.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out struct {
		OK bool `json:"ok"`
	}
	require.NoError(t, c.Call(ctx, "slow.op", nil, &out))
	require.True(t, out.OK)
}
