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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestConnect_HealthFailureKeepsItsCause checks a caller can tell why the
// health check failed: the context ends while the server is answering it, and
// Connect's error matches both ErrConnectionFailed and the context's error.
func TestConnect_HealthFailureKeepsItsCause(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	addr, cleanup := startMockServer(t, func(jsonrpcRequest) jsonrpcResponse {
		cancel()
		<-release
		return jsonrpcResponse{Result: []byte(`{"status":"ok"}`)}
	})
	defer cleanup()
	defer close(release)

	tr, err := New(transport.WithAddress(addr))
	require.NoError(t, err)

	err = tr.Connect(ctx)
	require.ErrorIs(t, err, ErrConnectionFailed)
	assert.Contains(t, err.Error(), "health check failed")
	assert.ErrorIs(t, err, context.Canceled)
	assert.False(t, tr.IsConnected())
}
