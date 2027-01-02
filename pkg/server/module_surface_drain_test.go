// Copyright (c) 2025 Jeremy Hahn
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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apitransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// servedNode is a server whose embedded node serves REST and MCP on loopback.
type servedNode struct {
	*Server
	restAddr, mcpAddr string
	caFile            string
}

// newServedNode composes a server that is never started, so only the listeners
// of the embedded node answer.
func newServedNode(t *testing.T) *servedNode {
	t.Helper()
	ports := reserveLoopbackPorts(t, 2)
	cfg := createMinimalConfig(t)
	n := &servedNode{
		restAddr: fmt.Sprintf("localhost:%d", ports.port(0)),
		mcpAddr:  fmt.Sprintf("localhost:%d", ports.port(1)),
	}
	cfg.TLS.CertFile, cfg.TLS.KeyFile, n.caFile = createTestTLSFiles(t)
	// With a name to issue for, the node would replace that certificate by
	// one of its own CA.
	cfg.TLS.ServerCN, cfg.TLS.IncludeLocalhostSANs = "", false
	cfg.Server.RESTPort, cfg.Server.MCPPort = ports.port(0), ports.port(1)
	cfg.Protocols.REST, cfg.Protocols.MCP = true, true
	// The first administrator gets a certificate from this CA. Without one
	// the node serves only the enrollment ceremony.
	cfg.CA = &ca.MultiIdentityCAConfig{
		DefaultValidityDays: 365,
		Identity: []ca.Identity{{
			IsRoot:  true,
			Valid:   1,
			Subject: ca.Subject{CommonName: "Module Surface Root CA", Organization: "Test Org", Country: "US"},
			Keys: []*types.KeyConfig{
				{KeyAlgorithm: types.AlgorithmECDSA, ECCConfig: &types.ECCConfig{Curve: types.CurveP256}},
			},
		}},
	}
	ports.Release(t)

	var err error
	n.Server, err = newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	return n
}

// surfaceAnswer is what a client of the node got for one request.
type surfaceAnswer struct {
	status int
	text   string
	err    error
}

// requestREST sends a public module route to the node's REST listener.
func (n *servedNode) requestREST(ctx context.Context, t *testing.T) func() surfaceAnswer {
	t.Helper()
	pem, err := os.ReadFile(n.caFile)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(pem))
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	t.Cleanup(transport.CloseIdleConnections)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+n.restAddr+"/api/v1/algorithms", nil)
	require.NoError(t, err)
	return func() surfaceAnswer {
		resp, err := (&http.Client{Transport: transport}).Do(req)
		if err != nil {
			return surfaceAnswer{err: err}
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return surfaceAnswer{status: resp.StatusCode, text: string(body), err: err}
	}
}

// requestMCP calls a public module tool on the node's MCP listener. The
// session is opened before, so the call is the only request left.
func (n *servedNode) requestMCP(ctx context.Context, t *testing.T) func() surfaceAnswer {
	t.Helper()
	client := mcptool.NewClient(&apitransport.Config{Address: n.mcpAddr, TLSEnabled: true, TLSCAFile: n.caFile})
	require.NoError(t, client.Connect(ctx))
	t.Cleanup(func() { _ = client.Close() })
	return func() surfaceAnswer {
		var result json.RawMessage
		if err := client.CallTool(ctx, "xkms_health", nil, &result); err != nil {
			return surfaceAnswer{text: err.Error()}
		}
		return surfaceAnswer{status: http.StatusOK, text: string(result)}
	}
}

// TestModuleSurface_ShutdownWithARequestThatBuilds holds the build of a module
// surface inside a request to the embedded node. The wait for the build runs
// out before the node drains its listeners, so the shutdown names the build,
// and the drain has an end of its own. The request is answered as unavailable
// whether its build ends during that drain or after the shutdown, and no
// surface is left behind.
func TestModuleSurface_ShutdownWithARequestThatBuilds(t *testing.T) {
	requests := map[string]struct {
		send func(*servedNode, context.Context, *testing.T) func() surfaceAnswer
		want surfaceAnswer
	}{
		"REST": {(*servedNode).requestREST, surfaceAnswer{status: http.StatusServiceUnavailable, text: "xkms rest surface is not yet available"}},
		"MCP":  {(*servedNode).requestMCP, surfaceAnswer{text: "xkms mcp surface is not yet available"}},
	}
	for name, request := range requests {
		for _, duringDrain := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/during drain %t", name, duringDrain), func(t *testing.T) {
				n := newServedNode(t)
				n.moduleBuildWait = time.Millisecond
				node, client := n.qrdbNode, n.qrdbClient
				ctx, cancel := context.WithTimeout(context.Background(), 2*surfaceTestDeadline)
				defer cancel()
				send := request.send(n, ctx, t)
				gate := gateSurfaceBuilds(t, n.Server)

				answered := inBackground(send)
				receiveSurface(t, gate.building, "the request never built the surface")

				stopped := inBackground(n.Shutdown)
				require.Equal(t, surfaceWaitLog, receiveSurface(t, gate.stopStep, "the shutdown never waited"))
				if duringDrain {
					require.Equal(t, surfaceTeardownLog, receiveSurface(t, gate.stopStep, "the shutdown never went on"))
					gate.release()
				}
				err := receiveSurface(t, stopped, "the shutdown never ended")
				require.ErrorIs(t, err, ErrShutdownIncomplete)
				assert.ErrorContains(t, err, "module surface build")
				if !duringDrain {
					assert.Empty(t, answered, "the build is still held")
					assert.Same(t, node, n.qrdbNode)
					assert.Same(t, client, n.qrdbClient)
					gate.release()
				}

				got := receiveSurface(t, answered, "the request was never answered")
				require.NoError(t, got.err)
				assert.Equal(t, request.want.status, got.status)
				assert.Contains(t, got.text, request.want.text)
				assertNoModuleSurface(t, n.Server)
			})
		}
	}
}
