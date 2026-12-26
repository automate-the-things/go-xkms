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

// failingSession is a session whose handshake and close return the configured
// errors. It counts the closes.
type failingSession struct {
	initErr, closeErr error
	closes            int
}

func (f *failingSession) initialize(context.Context, string) error { return f.initErr }

func (f *failingSession) Close() error {
	f.closes++
	return f.closeErr
}

// TestOpenSession_FailureKeepsItsCauses checks a failed handshake: the error
// matches ErrConnectionFailed and every cause, its text is the sentinel's text
// followed by the step's, and the session is closed.
func TestOpenSession_FailureKeepsItsCauses(t *testing.T) {
	errRequest := errors.New("request refused")
	errClose := errors.New("close refused")

	tests := []struct {
		name    string
		session *failingSession
		causes  []error
		text    string
	}{
		{
			name:    "initialize",
			session: &failingSession{initErr: errRequest},
			causes:  []error{errRequest},
			text:    "mcptool: connection failed: initialize failed: request refused",
		},
		{
			name:    "initialize, then close",
			session: &failingSession{initErr: errRequest, closeErr: errClose},
			causes:  []error{errRequest, errClose},
			text:    "mcptool: connection failed: initialize failed: request refused (close error: close refused)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := openSession(context.Background(), tt.session)
			require.ErrorIs(t, err, ErrConnectionFailed)
			assert.EqualError(t, err, tt.text)
			for _, cause := range tt.causes {
				assert.ErrorIs(t, err, cause)
			}
			assert.Equal(t, 1, tt.session.closes, "a failed handshake closes the session")
		})
	}
}
