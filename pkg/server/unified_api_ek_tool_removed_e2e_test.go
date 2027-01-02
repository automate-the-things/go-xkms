// Copyright (c) 2025 Automate The Things, LLC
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

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	mcpclient "github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apitransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
)

// TestUnifiedAPIServer_E2E_IssueEKToolRemoved calls the removed EK issuance
// tool (#2876) as an old client did: over a real xkmsd's MCP port, by the
// name go-qrdb derived from the gRPC method. The caller holds its tenant's
// Admin role, which grants certs:issue. tools/list omits the tool and
// tools/call answers the JSON-RPC invalid-params error MCP gives an unknown
// tool. The TCG CSR tool, a sibling on the same permission, is the control.
func TestUnifiedAPIServer_E2E_IssueEKToolRemoved(t *testing.T) {
	server, cfg, caFile := startGateTestServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	const (
		tenant   = "ek-removed-tenant"
		operator = "ek-removed-operator"
		issueEK  = "xkms_v1_KeystoreService_IssueEKCertificate"
		signTCG  = "xkms_v1_KeystoreService_SignTCGCSR"
	)
	createGateTenant(ctx, t, server, tenant, true)
	createGateTenantUser(ctx, t, server, tenant, operator, qrdbsdk.RoleNameAdmin)

	client := mcptool.NewClient(&apitransport.Config{
		Address:    fmt.Sprintf("localhost:%d", cfg.Server.MCPPort),
		TLSEnabled: true,
		TLSCAFile:  caFile,
		JWTToken:   mintTestSessionJWTForTenant(t, operator, tenant),
	})
	require.Eventually(t, func() bool { return client.Connect(ctx) == nil },
		10*time.Second, 100*time.Millisecond, "MCP session")
	t.Cleanup(func() { _ = client.Close() })

	session, ok := client.Conn().(*mcpclient.Client)
	require.True(t, ok, "the MCP client session")
	// ListTools follows every page.
	listed, err := session.ListTools(ctx, mcp.ListToolsRequest{})
	require.NoError(t, err)
	names := make([]string, 0, len(listed.Tools))
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
	}
	assert.Contains(t, names, signTCG, "control: tools/list shows the TCG CSR tool")
	assert.NotContains(t, names, issueEK, "tools/list must omit the removed EK tool")

	err = client.CallTool(ctx, issueEK, json.RawMessage(`{}`), nil)
	require.ErrorIs(t, err, mcp.ErrInvalidParams, "tools/call must answer -32602 for the removed EK tool")
	assert.Contains(t, err.Error(), issueEK)
	assert.Contains(t, err.Error(), "not found")

	// Control: the sibling exists, so its failure on an empty request comes
	// from the tool itself and not from the tool lookup.
	err = client.CallTool(ctx, signTCG, json.RawMessage(`{}`), nil)
	require.Error(t, err)
	assert.NotErrorIs(t, err, mcp.ErrInvalidParams, "control: tools/call reaches the TCG CSR tool")
}
