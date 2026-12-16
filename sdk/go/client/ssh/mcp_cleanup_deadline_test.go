// mcp_cleanup_deadline_test.go — a failed MCP setup releases its session
// within the caller's setup deadline: when initialization succeeds but the
// post-connect health call and the session DELETE both stall, the setup
// returns once the caller's context ends, not after the transport's own
// cleanup timeout.

package ssh

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// stalledMCPServer answers initialize with a session id, then stalls every
// tools/call and every session DELETE until the test ends.
func stalledMCPServer(t *testing.T) string {
	t.Helper()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			<-release
			return
		}
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch msg.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "stalled-session")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result": map[string]any{
					"protocolVersion": "2025-06-18",
					"capabilities":    map[string]any{"tools": map[string]any{}},
					"serverInfo":      map[string]any{"name": "stalled", "version": "0"},
				},
			})
		case "tools/call":
			<-release
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestNewMCPContext_StalledHealthAndDeleteKeepTheSetupDeadline(t *testing.T) {
	addr := stalledMCPServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	c, err := newMCPContext(ctx, MCPOptions{Addr: addr})
	elapsed := time.Since(start)

	if err == nil {
		_ = c.Close()
		t.Fatal("newMCPContext succeeded against a stalled health call")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want it to wrap context.DeadlineExceeded", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("setup returned after %v; the cleanup outlived the 300ms caller deadline", elapsed)
	}
}

// closeWithin returns ctx's error once ctx is done, even while the close it
// runs is still blocked, and returns the close's own error when it finishes
// first.
func TestCloseWithin_StalledCloseKeepsTheCallerDeadline(t *testing.T) {
	release := make(chan struct{})
	finished := make(chan struct{})
	defer func() {
		close(release)
		<-finished
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := closeWithin(ctx, func() error {
		defer close(finished)
		<-release
		return nil
	})
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > time.Second {
		t.Errorf("closeWithin returned after %v; want it bounded by the 100ms deadline", elapsed)
	}

	closeErr := errors.New("close failed")
	if got := closeWithin(context.Background(), func() error { return closeErr }); !errors.Is(got, closeErr) {
		t.Errorf("closeWithin = %v, want the close error %v", got, closeErr)
	}
}
