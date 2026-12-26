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

package mcptool

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	mcpclient "github.com/mark3labs/mcp-go/client"
	mcptransport "github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestConnect_InitializeFailureKeepsItsCause checks a caller can tell why the
// MCP handshake failed: the context ends while the server is answering
// initialize, and Connect's error matches both ErrConnectionFailed and the
// context's error.
func TestConnect_InitializeFailureKeepsItsCause(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	reached := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(msg.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if msg.Method == string(mcp.MethodInitialize) {
			reached <- struct{}{}
			cancel()
			<-release
			return
		}
		// A server of an earlier revision does not know the stateless
		// discovery, so the client goes on to initialize.
		w.Header().Set("Content-Type", contentTypeJSON)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(msg.ID) + `,"error":{"code":-32601,"message":"method not found"}}`))
	}))
	defer server.Close()
	defer close(release)

	cfg := transport.DefaultConfig()
	cfg.Address = server.Listener.Addr().String()
	c := NewClient(cfg)

	err := c.Connect(ctx)
	require.ErrorIs(t, err, ErrConnectionFailed)
	assert.Len(t, reached, 1, "the context ends during initialize")
	assert.Contains(t, err.Error(), "mcptool: connection failed: initialize failed: ")
	assert.ErrorIs(t, err, context.Canceled)
	assert.False(t, c.connected)
}

// failingTransport is an MCP transport whose start, requests and close return
// the configured errors.
type failingTransport struct {
	startErr, requestErr, closeErr error
}

func (f *failingTransport) Start(context.Context) error { return f.startErr }

func (f *failingTransport) SendRequest(context.Context, mcptransport.JSONRPCRequest) (*mcptransport.JSONRPCResponse, error) {
	return nil, f.requestErr
}

func (f *failingTransport) SendNotification(context.Context, mcp.JSONRPCNotification) error {
	return nil
}

func (f *failingTransport) SetNotificationHandler(func(mcp.JSONRPCNotification)) {}

func (f *failingTransport) Close() error { return f.closeErr }

func (f *failingTransport) GetSessionId() string { return "" }

// TestOpenSession_FailureKeepsItsCauses checks each failed step of Connect
// after the TLS setup: the error matches ErrConnectionFailed and every cause,
// and its text is the sentinel's text followed by the step's.
func TestOpenSession_FailureKeepsItsCauses(t *testing.T) {
	errStart := errors.New("start refused")
	errRequest := errors.New("request refused")
	errClose := errors.New("close refused")

	tests := []struct {
		name      string
		transport *failingTransport
		causes    []error
		text      string
	}{
		{
			name:      "start",
			transport: &failingTransport{startErr: errStart},
			causes:    []error{errStart},
			text:      "mcptool: connection failed: start refused",
		},
		{
			name:      "initialize",
			transport: &failingTransport{requestErr: errRequest},
			causes:    []error{errRequest},
			text:      "mcptool: connection failed: initialize failed: transport error: request refused",
		},
		{
			name:      "initialize, then close",
			transport: &failingTransport{requestErr: errRequest, closeErr: errClose},
			causes:    []error{errRequest, errClose},
			text:      "mcptool: connection failed: initialize failed: transport error: request refused (close error: close refused)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := openSession(context.Background(), mcpclient.NewClient(tt.transport))
			require.ErrorIs(t, err, ErrConnectionFailed)
			assert.EqualError(t, err, tt.text)
			for _, cause := range tt.causes {
				assert.ErrorIs(t, err, cause)
			}
		})
	}
}
