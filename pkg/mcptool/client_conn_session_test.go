package mcptool

import (
	"context"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

// TestClient_Conn_ReturnsTypedSession: Conn was documented as returning the
// mcp-go client, and a caller's type assertion to *mcpclient.Client now
// fails silently because Connect builds a private session (GO-2026-6911).
// Conn's contract is the exported Session type, so callers keep a usable,
// compile-checked handle (Codex P1, PR #2324 round 9).
func TestClient_Conn_ReturnsTypedSession(t *testing.T) {
	addr, cleanup := newTestServer(t, map[string]func(args map[string]any) serverResponse{
		"xkms_health": func(map[string]any) serverResponse { return serverResponse{Result: `{}`} },
	})
	defer cleanup()

	c := connectedClient(t, addr)
	var s Session = c.Conn()
	if s == nil {
		t.Fatal("Conn() must be a Session once connected")
	}
	req := mcp.CallToolRequest{}
	req.Params.Name = "xkms_health"
	if _, err := s.CallTool(context.Background(), req); err != nil {
		t.Errorf("CallTool through Conn(): %v", err)
	}

	var nilClient *Client
	if nilClient.Conn() != nil {
		t.Error("Conn() on a nil *Client must be nil")
	}
}
