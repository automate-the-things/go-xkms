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

package apimodule

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// startSSHRoundTripMCPServer serves, over a real mcp-go Streamable HTTP
// server, the tools a go-qrdb v0.59 server serves for the module
// (registerServedMCPTools), with a real embedded SSH sub-system behind the
// KeystoreService SSH RPCs. It returns the "host:port" the SDK's MCP SSH
// client dials, so a client call that names a tool xkmsd does not serve
// fails here as it would there.
func startSSHRoundTripMCPServer(t *testing.T) string {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	backend, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	ks, err := xkms.New(&xkms.BackendConfig{Backend: backend, CertStorage: storage.New()})
	require.NoError(t, err)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"software": ks},
		DefaultBackend: "software",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)

	sshStores, err := sdkssh.NewStores(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	embeddedSSH, err := sdkssh.NewEmbedded(sdkssh.EmbeddedOptions{Stores: sshStores})
	require.NoError(t, err)
	t.Cleanup(func() { _ = embeddedSSH.Close() })

	mcpSrv, err := xkmsmcp.NewServer(&xkmsmcp.Config{
		XKMSService:   svc,
		Authenticator: auth.NewNoOpAuthenticator(),
	})
	require.NoError(t, err)

	m, err := NewModule(func() *xkms.XKMSService { return svc },
		WithMCPServer(func() *xkmsmcp.Server { return mcpSrv }),
		WithSSHClient(func() sdkssh.Client { return embeddedSSH }))
	require.NoError(t, err)

	srv := mcpserver.NewMCPServer("xkms-ssh-roundtrip-test", "0.0.0")
	registerServedMCPTools(m, srv)

	// The context hook stands in for the host's authentication layer: every
	// call arrives as a system-tenant caller.
	httpServer := mcpserver.NewStreamableHTTPServer(srv, mcpserver.WithEndpointPath("/mcp"),
		mcpserver.WithHTTPContextFunc(func(ctx context.Context, _ *http.Request) context.Context {
			return withSystemCaller(ctx)
		}))
	testServer := httptest.NewServer(httpServer)
	t.Cleanup(testServer.Close)

	return strings.TrimPrefix(testServer.URL, "http://")
}

// TestSSHRoundTrip_RealServer drives the production sdk/go/client/ssh MCP
// client (mcp.go) against the server wiring above: the module's real gRPC
// service through its derived tools, and a real embedded SSH backend doing
// genuine Ed25519 key generation, export, and listing.
func TestSSHRoundTrip_RealServer(t *testing.T) {
	addr := startSSHRoundTripMCPServer(t)

	client, err := sdkssh.NewMCP(sdkssh.MCPOptions{Addr: addr})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()

	key, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "laptop", Algorithm: "ed25519",
	})
	require.NoError(t, err)
	assert.Equal(t, "laptop", key.Name)
	assert.NotEmpty(t, key.Fingerprint)

	pub, err := client.Keys().ExportPublic(ctx, sdkssh.ExportRequest{
		Scope: "user", Owner: "alice", Name: "laptop",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, pub.Line)

	keys, err := client.Keys().List(ctx, sdkssh.ListKeysRequest{Scope: "user", Owner: "alice"})
	require.NoError(t, err)
	assert.Len(t, keys, 1)
}

// TestSSHRoundTrip_NotFound proves a server-side not-found condition
// (pkg/ssh/keys.KeyNotFoundError, from the real embedded key store) reaches
// the caller as its own *sdkssh.NotFoundError carrying the server's message.
func TestSSHRoundTrip_NotFound(t *testing.T) {
	addr := startSSHRoundTripMCPServer(t)

	client, err := sdkssh.NewMCP(sdkssh.MCPOptions{Addr: addr})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	_, err = client.Keys().Get(context.Background(), sdkssh.GetKeyRequest{
		Scope: "user", Owner: "alice", Name: "ghost",
	})
	require.Error(t, err)

	var notFoundErr *sdkssh.NotFoundError
	require.ErrorAsf(t, err, &notFoundErr, "expected *NotFoundError, got %T: %v", err, err)
	assert.Contains(t, notFoundErr.Message, "not found")
}

// TestSSHRoundTrip_Duplicate proves a genuine server-side duplicate
// condition (pkg/ssh/known_hosts.DuplicateError, from Add called twice on
// the real embedded known_hosts store without an intervening Remove)
// survives the same round trip, reaching the caller as its own
// *sdkssh.DuplicateError -- distinct from both NotFound and Mismatch.
func TestSSHRoundTrip_Duplicate(t *testing.T) {
	addr := startSSHRoundTripMCPServer(t)

	client, err := sdkssh.NewMCP(sdkssh.MCPOptions{Addr: addr})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()
	pinned, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "host-key", Algorithm: "ed25519",
	})
	require.NoError(t, err)
	pinnedPub, err := client.Keys().ExportPublic(ctx, sdkssh.ExportRequest{
		Scope: "user", Owner: "alice", Name: pinned.Name,
	})
	require.NoError(t, err)

	addReq := sdkssh.AddKnownHostRequest{
		Scope: "user", Owner: "alice", Host: "git.example.com",
		PublicKey: pinnedPub.Line,
	}
	require.NoError(t, client.KnownHosts().Add(ctx, addReq))

	err = client.KnownHosts().Add(ctx, addReq)
	require.Error(t, err)

	var dupErr *sdkssh.DuplicateError
	require.ErrorAsf(t, err, &dupErr, "expected *DuplicateError, got %T: %v", err, err)
	assert.Contains(t, dupErr.Message, "already exists")
}

// TestSSHRoundTrip_Mismatch proves an unrelated key presented for a pinned
// host is refused as a *sdkssh.MismatchError naming the host, the pinned
// fingerprint and the presented one.
func TestSSHRoundTrip_Mismatch(t *testing.T) {
	addr := startSSHRoundTripMCPServer(t)

	client, err := sdkssh.NewMCP(sdkssh.MCPOptions{Addr: addr})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()

	// Pin a host key, then present an unrelated key for the same host.
	pinned, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "host-key", Algorithm: "ed25519",
	})
	require.NoError(t, err)
	pinnedPub, err := client.Keys().ExportPublic(ctx, sdkssh.ExportRequest{
		Scope: "user", Owner: "alice", Name: pinned.Name,
	})
	require.NoError(t, err)

	require.NoError(t, client.KnownHosts().Add(ctx, sdkssh.AddKnownHostRequest{
		Scope: "user", Owner: "alice", Host: "git.example.com",
		PublicKey: pinnedPub.Line,
	}))

	decoy, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "decoy-key", Algorithm: "ed25519",
	})
	require.NoError(t, err)
	decoyPub, err := client.Keys().ExportPublic(ctx, sdkssh.ExportRequest{
		Scope: "user", Owner: "alice", Name: decoy.Name,
	})
	require.NoError(t, err)

	sshPub, _, _, _, parseErr := gossh.ParseAuthorizedKey([]byte(decoyPub.Line))
	require.NoError(t, parseErr)

	err = client.KnownHosts().Verify(ctx, "user", "alice", "git.example.com", sshPub)
	require.Error(t, err)

	var mismatchErr *sdkssh.MismatchError
	require.ErrorAsf(t, err, &mismatchErr, "expected *MismatchError, got %T: %v", err, err)
	assert.Equal(t, "git.example.com", mismatchErr.Host)
	assert.Equal(t, gossh.FingerprintSHA256(sshPub), mismatchErr.Received)
	assert.Equal(t, pinned.Fingerprint, mismatchErr.Expected)
}
