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
	"testing"
	"time"

	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/derivedmcp"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newTransparencyLogTransport connects a transport to the MCP tools go-qrdb
// derives from the KeystoreService, over the shared fixture.
func newTransparencyLogTransport(t *testing.T, actions ...string) *Transport {
	t.Helper()
	svc, _ := tlogtest.NewService(t, actions...)
	m, err := apimodule.NewModule(func() *xkms.XKMSService { return svc })
	require.NoError(t, err)
	srv := mcpserver.NewMCPServer("xkms-mcp-tlog-test", "0.0.0", mcpserver.WithToolCapabilities(true))
	derivedmcp.Register(srv, m.RegisterGRPC)
	return connectInProcess(t, srv)
}

func transparencyLogCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return auth.WithIdentity(ctx, tlogtest.Caller())
}

func TestTransparencyLog_RoundTrip(t *testing.T) {
	tlogtest.RoundTrip(transparencyLogCtx(t), t, newTransparencyLogTransport(t, auth.ActionGet, auth.ActionAppendExternal))
}

// TestTransparencyLog_Refusals proves another tenant's log and a caller
// without the permission are refused, and a transport without a connection
// says so.
func TestTransparencyLog_Refusals(t *testing.T) {
	ctx := transparencyLogCtx(t)
	tr := newTransparencyLogTransport(t, auth.ActionGet, auth.ActionAppendExternal)
	for name, call := range tlogtest.Calls(ctx, tr, tlogtest.ForeignTenant) {
		assert.ErrorContains(t, call(), "tenant: not found", name)
	}
	for name, call := range tlogtest.Calls(ctx, newTransparencyLogTransport(t), "") {
		err := call()
		assert.ErrorContains(t, err, "permission denied", name)
		assert.NotContains(t, err.Error(), tlogtest.DenialReason, name)
	}
	unconnected, err := NewWithConfig(nil)
	require.NoError(t, err)
	for name, call := range tlogtest.Calls(ctx, unconnected, "") {
		assert.ErrorIs(t, call(), ErrNotConnected, name)
	}
}
