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

package quic

import (
	"context"
	"crypto/tls"
	"net/http"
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
	ca := newTestCA(t)
	addr := startTestHTTP3Server(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{ca.issue(t, "127.0.0.1", true)},
		NextProtos:   []string{alpnHTTP3},
	}, func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	})

	cfg := transport.DefaultConfig()
	cfg.Address = addr
	cfg.TLSEnabled = true
	cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.pool()}
	tr, err := NewWithConfig(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })

	err = tr.Connect(ctx)
	require.ErrorIs(t, err, ErrConnectionFailed)
	assert.ErrorIs(t, err, context.Canceled)
	assert.False(t, tr.IsConnected())
}
