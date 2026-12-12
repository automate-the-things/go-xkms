// Copyright (c) 2026 Jeremy Hahn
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

package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestConnect_RefusesBearerTokenOverPlaintextHTTP proves the authenticated
// MCP initialization never sends the bearer token over plaintext HTTP: the
// secure-channel check runs before the first request leaves the process.
func TestConnect_RefusesBearerTokenOverPlaintextHTTP(t *testing.T) {
	t.Setenv(transport.EnvAllowInsecureTransport, "")
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()

	cfg := transport.DefaultConfig()
	cfg.Address = srv.Listener.Addr().String()
	cfg.TLSEnabled = false
	cfg.JWTToken = t.Name()
	tr, err := NewWithConfig(cfg)
	require.NoError(t, err)

	err = tr.Connect(context.Background())
	require.ErrorIs(t, err, transport.ErrInsecureTransport)
	assert.Zero(t, requests.Load(), "the bearer token reached the server over plaintext HTTP")
	assert.False(t, tr.IsConnected())
}
