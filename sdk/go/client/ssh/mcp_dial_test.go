// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package ssh_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	gossh "golang.org/x/crypto/ssh"
	googlegrpc "google.golang.org/grpc"

	apigrpc "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/derivedmcp"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// newMCPSSHFixture serves the real KeystoreService (pkg/api/grpc) through the
// MCP tools go-qrdb derives from it, over a real Streamable HTTP server, and
// returns an SDK MCP client bound to it. No other SSH tool exists on that
// server, as on xkmsd, so a call by any other name fails. Session.Dial needs
// the genuine signing and host keys this gives.
func newMCPSSHFixture(t *testing.T) sdkssh.Client {
	t.Helper()
	embedded, err := sdkssh.NewEmbedded(sdkssh.EmbeddedOptions{Stores: newStores(t)})
	if err != nil {
		t.Fatalf("NewEmbedded: %v", err)
	}
	t.Cleanup(func() { _ = embedded.Close() })
	svc := apigrpc.NewService(nil, nil, nil)
	svc.SetSSHClient(embedded)

	srv := mcpserver.NewMCPServer("xkms-ssh-derived-test", "1.0.0")
	srv.AddTool(mcpgo.Tool{Name: mcptool.ToolName("health")}, func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		return mcpgo.NewToolResultText(`{"status":"ok"}`), nil
	})
	derivedmcp.Register(srv, func(r googlegrpc.ServiceRegistrar) { pb.RegisterKeystoreServiceServer(r, svc) })
	httpServer := httptest.NewServer(mcpserver.NewStreamableHTTPServer(srv))
	t.Cleanup(httpServer.Close)

	client, err := sdkssh.NewMCP(sdkssh.MCPOptions{Addr: strings.TrimPrefix(httpServer.URL, "http://")})
	if err != nil {
		t.Fatalf("NewMCP: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestMCP_DerivedToolsRoundTrip runs every KeystoreService SSH call of the
// client against the real service: a tool name or message shape the server
// does not derive fails here.
func TestMCP_DerivedToolsRoundTrip(t *testing.T) {
	client := newMCPSSHFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ok := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}

	_, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{Scope: "user", Owner: "alice", Name: "k", Algorithm: "ed25519"})
	ok("Generate", err)
	key, err := client.Keys().Get(ctx, sdkssh.GetKeyRequest{Scope: "user", Owner: "alice", Name: "k"})
	ok("Get", err)
	if key.Name != "k" || key.Fingerprint == "" || key.CreatedAt.IsZero() {
		t.Errorf("key = %+v", key)
	}
	keys, err := client.Keys().List(ctx, sdkssh.ListKeysRequest{Scope: "user", Owner: "alice"})
	ok("List", err)
	if len(keys) != 1 {
		t.Errorf("listed %d keys, want 1", len(keys))
	}
	pub, err := client.Keys().ExportPublic(ctx, sdkssh.ExportRequest{Scope: "user", Owner: "alice", Name: "k"})
	ok("ExportPublic", err)
	parsed, _, _, _, err := gossh.ParseAuthorizedKey([]byte(pub.Line))
	ok("ParseAuthorizedKey", err)

	pin := sdkssh.AddKnownHostRequest{Scope: "user", Owner: "alice", Host: "git.example.com", PublicKey: pub.Line}
	ok("KnownHosts.Add", client.KnownHosts().Add(ctx, pin))
	var dup *sdkssh.DuplicateError
	if err := client.KnownHosts().Add(ctx, pin); !errors.As(err, &dup) {
		t.Errorf("second Add: expected *DuplicateError, got %T %v", err, err)
	}
	ok("KnownHosts.Verify", client.KnownHosts().Verify(ctx, "user", "alice", "git.example.com", parsed))
	ok("KnownHosts.Remove", client.KnownHosts().Remove(ctx, sdkssh.RemoveKnownHostRequest{Scope: "user", Owner: "alice", Host: "git.example.com"}))

	ok("AuthorizedKeys.Add", client.AuthorizedKeys().Add(ctx, sdkssh.AddAuthorizedKeyRequest{
		Scope: "user", Owner: "alice", Name: "deploy", Line: pub.Line, Options: []string{"no-pty"},
	}))
	entry, err := client.AuthorizedKeys().Verify(ctx, "user", "alice", parsed)
	ok("AuthorizedKeys.Verify", err)
	if entry.Name != "deploy" || len(entry.Options) != 1 {
		t.Errorf("entry = %+v", entry)
	}
	ok("AuthorizedKeys.Remove", client.AuthorizedKeys().Remove(ctx, "user", "alice", "deploy"))

	ok("Delete", client.Keys().Delete(ctx, sdkssh.DeleteKeyRequest{Scope: "user", Owner: "alice", Name: "k"}))
	var notFound *sdkssh.NotFoundError
	if _, err := client.Keys().Get(ctx, sdkssh.GetKeyRequest{Scope: "user", Owner: "alice", Name: "k"}); !errors.As(err, &notFound) {
		t.Errorf("Get after Delete: expected *NotFoundError, got %T %v", err, err)
	}
}

// TestMCPSessionDial_Success dials the MCP client's Session sub-client
// against a real in-process SSH server, authenticating through the
// forward-signing proxy served by the derived tools. Session.Dial needs no
// bidirectional stream from MCP itself: it uses MCP only for the sign and
// verify RPCs, then dials the target directly from this process.
func TestMCPSessionDial_Success(t *testing.T) {
	client := newMCPSSHFixture(t)
	target := newTargetSSHServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	genned, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "ssh", Algorithm: "ed25519",
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	host, port := target.hostPort()
	if err := client.KnownHosts().Add(ctx, sdkssh.AddKnownHostRequest{
		Scope: "user", Owner: "alice", Host: host,
		PublicKey: authorizedKeyLine(target.signer.PublicKey()),
	}); err != nil {
		t.Fatalf("KnownHosts.Add: %v", err)
	}

	sess, err := client.Session().Dial(ctx, sdkssh.SessionDialRequest{
		KeyScope: "user", KeyOwner: "alice", KeyName: genned.Name,
		Host: host, Port: port, User: "testuser", TimeoutSeconds: 5,
	})
	if err != nil {
		if handshakeBlockedByFIPS(t, err) {
			return
		}
		t.Fatalf("Session.Dial: %v", err)
	}
	defer func() { _ = sess.Close() }()

	stdout, _, err := sess.Run(ctx, "echo hello")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(string(stdout), "echo hello") {
		t.Fatalf("unexpected stdout: %q", stdout)
	}
}

// TestMCPSessionDial_UnknownHostRefused asserts host-key verification
// fails closed for an unpinned host.
func TestMCPSessionDial_UnknownHostRefused(t *testing.T) {
	client := newMCPSSHFixture(t)
	target := newTargetSSHServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	genned, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "ssh", Algorithm: "ed25519",
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	host, port := target.hostPort()

	_, err = client.Session().Dial(ctx, sdkssh.SessionDialRequest{
		KeyScope: "user", KeyOwner: "alice", KeyName: genned.Name,
		Host: host, Port: port, User: "testuser", TimeoutSeconds: 5,
	})
	if err == nil {
		t.Fatal("expected dial to fail for an unpinned host")
	}
	if handshakeBlockedByFIPS(t, err) {
		return
	}
	var notFound *sdkssh.NotFoundError
	if !errors.As(err, &notFound) {
		t.Fatalf("expected *NotFoundError in the chain, got %T: %v", err, err)
	}
}

// TestMCPSessionDial_HostKeyMismatchRefused asserts a pin for the wrong
// host key refuses the connection.
func TestMCPSessionDial_HostKeyMismatchRefused(t *testing.T) {
	client := newMCPSSHFixture(t)
	target := newTargetSSHServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	genned, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "ssh", Algorithm: "ed25519",
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	host, port := target.hostPort()
	if err := client.KnownHosts().Add(ctx, sdkssh.AddKnownHostRequest{
		Scope: "user", Owner: "alice", Host: host,
		PublicKey: decoyHostKeyLine(t),
	}); err != nil {
		t.Fatalf("KnownHosts.Add: %v", err)
	}

	_, err = client.Session().Dial(ctx, sdkssh.SessionDialRequest{
		KeyScope: "user", KeyOwner: "alice", KeyName: genned.Name,
		Host: host, Port: port, User: "testuser", TimeoutSeconds: 5,
	})
	if err == nil {
		t.Fatal("expected dial to fail for a mismatched host key")
	}
	if handshakeBlockedByFIPS(t, err) {
		return
	}
	var mismatch *sdkssh.MismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("expected *MismatchError in the chain, got %T: %v", err, err)
	}
}

// TestMCPSessionDial_SignerErrorPropagates deletes the authentication key
// before dialing so resolving the remote-signer proxy fails; the failure
// must reach the caller rather than being swallowed.
func TestMCPSessionDial_SignerErrorPropagates(t *testing.T) {
	client := newMCPSSHFixture(t)
	target := newTargetSSHServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	genned, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "ssh", Algorithm: "ed25519",
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	host, port := target.hostPort()
	if err := client.KnownHosts().Add(ctx, sdkssh.AddKnownHostRequest{
		Scope: "user", Owner: "alice", Host: host,
		PublicKey: authorizedKeyLine(target.signer.PublicKey()),
	}); err != nil {
		t.Fatalf("KnownHosts.Add: %v", err)
	}
	if err := client.Keys().Delete(ctx, sdkssh.DeleteKeyRequest{
		Scope: "user", Owner: "alice", Name: genned.Name,
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	_, err = client.Session().Dial(ctx, sdkssh.SessionDialRequest{
		KeyScope: "user", KeyOwner: "alice", KeyName: genned.Name,
		Host: host, Port: port, User: "testuser", TimeoutSeconds: 5,
	})
	if err == nil {
		t.Fatal("expected dial to fail when the signing key no longer exists")
	}
	var protoErr *sdkssh.ProtocolError
	if !errors.As(err, &protoErr) {
		t.Fatalf("expected *ProtocolError in the chain, got %T: %v", err, err)
	}
	if !strings.Contains(protoErr.Error(), "key not found") {
		t.Fatalf("expected the underlying key-not-found failure to propagate, got: %v", protoErr)
	}
}
