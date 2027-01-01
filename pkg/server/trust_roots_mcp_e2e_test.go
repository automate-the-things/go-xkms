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

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	apitransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	mcptransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// The tools go-qrdb derives from the trust root RPCs, by the names a client
// calls them.
const (
	trustRootListTool       = "xkms_v1_KeystoreService_TrustRootList"
	trustRootGetTool        = "xkms_v1_KeystoreService_TrustRootGet"
	trustRootImportTool     = "xkms_v1_KeystoreService_TrustRootImport"
	trustRootQuarantineTool = "xkms_v1_KeystoreService_TrustRootQuarantine"
	trustRootRemoveTool     = "xkms_v1_KeystoreService_TrustRootRemove"
)

// useFreshTrustRootStore gives svc an empty trust-root store and returns it.
func useFreshTrustRootStore(t *testing.T, svc *xkms.XKMSService) *truststore.DAOStore {
	t.Helper()
	store, err := truststore.NewDAOStore(daotestutil.NewGuardedMemoryDAOFactory(t))
	require.NoError(t, err)
	svc.SetTrustRootStore(store)
	return store
}

// imageSignerImport returns an import request for a fresh self-signed CA
// classified as an image signer.
func imageSignerImport(t *testing.T) *apitransport.TrustRootImportRequest {
	t.Helper()
	ca, err := testutil.GenerateTestCA()
	require.NoError(t, err)
	return &apitransport.TrustRootImportRequest{
		PEM:     string(ca.CertPEM),
		Purpose: string(truststore.PurposeImageSigner),
		Source:  "mcp",
	}
}

// servedTrustRoots lists every trust root over tr.
func servedTrustRoots(ctx context.Context, t *testing.T, tr *mcptransport.Transport) []apitransport.TrustRoot {
	t.Helper()
	list, err := tr.TrustRootList(ctx, &apitransport.TrustRootListRequest{})
	require.NoError(t, err)
	return list.Roots
}

// trustRootToolCalls returns one well-formed call of each trust root tool
// over tr, naming fingerprint where the tool takes one.
func trustRootToolCalls(ctx context.Context, t *testing.T, tr *mcptransport.Transport, fingerprint string) map[string]func() error {
	t.Helper()
	named := &apitransport.TrustRootRequest{Fingerprint: fingerprint}
	bundle := imageSignerImport(t)
	return map[string]func() error{
		trustRootListTool: func() error {
			_, err := tr.TrustRootList(ctx, &apitransport.TrustRootListRequest{})
			return err
		},
		trustRootGetTool:        func() error { _, err := tr.TrustRootGet(ctx, named); return err },
		trustRootImportTool:     func() error { _, err := tr.TrustRootImport(ctx, bundle); return err },
		trustRootQuarantineTool: func() error { _, err := tr.TrustRootQuarantine(ctx, named); return err },
		trustRootRemoveTool:     func() error { return tr.TrustRootRemove(ctx, named) },
	}
}

// requireToolRefusal requires err to be a tool's refusal with the MCP code
// wire, which the client maps to the JSON-RPC code.
func requireToolRefusal(t *testing.T, err error, wire qrdbsdk.MCPCode, code int) {
	t.Helper()
	var rpcErr *mcptransport.RPCError
	require.ErrorAs(t, err, &rpcErr)
	assert.Equal(t, wire, rpcErr.WireCode, "%v", err)
	assert.Equal(t, code, rpcErr.Code, "%v", err)
}

// TestUnifiedAPIServer_E2E_TrustRootMCPTools drives the trust root tools a
// real xkmsd serves over MCP, as a client calls them, for a caller of the
// system tenant and for the administrator of another tenant.
func TestUnifiedAPIServer_E2E_TrustRootMCPTools(t *testing.T) {
	server, cfg, caFile := startGateTestServer(t)
	svc := server.XKMSService()
	require.NotNil(t, svc)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	const tenant, tenantAdmin = "trust-root-tenant", "trust-root-tenant-admin"
	createGateTenant(ctx, t, server, tenant, true)
	createGateTenantUser(ctx, t, server, tenant, tenantAdmin, qrdbsdk.RoleNameAdmin)

	clientConfig := func(token string) *apitransport.Config {
		return &apitransport.Config{
			Address:    fmt.Sprintf("localhost:%d", cfg.Server.MCPPort),
			TLSEnabled: true,
			TLSCAFile:  caFile,
			JWTToken:   token,
		}
	}
	connect := func(token string) *mcptransport.Transport {
		t.Helper()
		tr, err := mcptransport.NewWithConfig(clientConfig(token))
		require.NoError(t, err)
		require.Eventually(t, func() bool { return tr.Connect(ctx) == nil },
			10*time.Second, 100*time.Millisecond, "the MCP session must open")
		t.Cleanup(func() { _ = tr.Close() })
		return tr
	}
	systemToken := mintTestSessionJWT(t, server)
	system := connect(systemToken)

	// The lifecycle calls each tool by its literal name, on the store the
	// daemon wired itself.
	t.Run("lifecycle", func(t *testing.T) {
		require.NotNil(t, svc.TrustRootStore(), "xkmsd serves a trust-root store")
		tools := mcptool.NewClient(clientConfig(systemToken))
		require.NoError(t, tools.Connect(ctx))
		t.Cleanup(func() { _ = tools.Close() })
		// call decodes strictly: an answer with a field its message does
		// not have fails.
		call := func(tool string, req, resp proto.Message) {
			t.Helper()
			args, err := protojson.Marshal(req)
			require.NoError(t, err)
			var answer json.RawMessage
			require.NoError(t, tools.CallTool(ctx, tool, args, &answer), tool)
			require.NoError(t, protojson.Unmarshal(answer, resp), "%s answered %s", tool, answer)
		}
		listed := func(purpose truststore.CertPurpose) []*pb.TrustRoot {
			t.Helper()
			var list pb.TrustRootListResponse
			call(trustRootListTool, &pb.TrustRootListRequest{Purpose: string(purpose)}, &list)
			return list.GetRoots()
		}
		require.Empty(t, listed(""), "a new daemon holds no trust root")

		bundle := imageSignerImport(t)
		req := &pb.TrustRootImportRequest{Pem: bundle.PEM, Purpose: bundle.Purpose, Source: bundle.Source}
		var imported, again pb.TrustRootImportResponse
		call(trustRootImportTool, req, &imported)
		assert.Equal(t, []int32{1, 0}, []int32{imported.GetAdded(), imported.GetSkipped()})
		call(trustRootImportTool, req, &again)
		assert.Equal(t, []int32{0, 1}, []int32{again.GetAdded(), again.GetSkipped()})

		roots := listed(truststore.PurposeImageSigner)
		require.Len(t, roots, 1)
		assert.Equal(t, "mcp", roots[0].GetSource())
		assert.Empty(t, roots[0].GetPem())
		named := &pb.TrustRootRequest{Fingerprint: roots[0].GetFingerprint()}

		var got pb.TrustRoot
		call(trustRootGetTool, named, &got)
		assert.Equal(t, named.GetFingerprint(), got.GetFingerprint())
		assert.Equal(t, bundle.PEM, got.GetPem())

		var quarantined pb.TrustRoot
		call(trustRootQuarantineTool, named, &quarantined)
		assert.Equal(t, named.GetFingerprint(), quarantined.GetFingerprint())
		assert.Equal(t, string(truststore.PurposeSynced), quarantined.GetPurpose())
		assert.Empty(t, listed(truststore.PurposeImageSigner))
		require.Len(t, listed(truststore.PurposeSynced), 1)

		// The answer of a removal is empty: the list shows its effect.
		call(trustRootRemoveTool, named, &pb.TrustRootRemoveResponse{})
		assert.Empty(t, listed(""))
		_, err := system.TrustRootGet(ctx, &apitransport.TrustRootRequest{Fingerprint: named.GetFingerprint()})
		requireToolRefusal(t, err, qrdbsdk.MCPCodeNotFound, sdkssh.JSONRPCCodeNotFound)
	})

	// go-qrdb refuses the administrator of another tenant, whose role holds
	// no permission on the platform's trust roots, and nothing changes.
	t.Run("tenant refused", func(t *testing.T) {
		useFreshTrustRootStore(t, svc)
		_, err := system.TrustRootImport(ctx, imageSignerImport(t))
		require.NoError(t, err)
		before := servedTrustRoots(ctx, t, system)
		require.Len(t, before, 1)
		require.Equal(t, string(truststore.PurposeImageSigner), before[0].Purpose)

		caller := connect(mintTestSessionJWTForTenant(t, tenantAdmin, tenant))
		for tool, call := range trustRootToolCalls(ctx, t, caller, before[0].Fingerprint) {
			t.Run(tool, func(t *testing.T) {
				requireToolRefusal(t, call(), qrdbsdk.MCPCodePermissionDenied, xkmsmcp.ErrCodeForbidden)
				// The same root, its purpose included, and no other.
				assert.Equal(t, before, servedTrustRoots(ctx, t, system))
			})
		}
	})

	t.Run("refusals", func(t *testing.T) {
		useFreshTrustRootStore(t, svc)
		absent := trustRootToolCalls(ctx, t, system, strings.Repeat("0", 64)) // well-formed SHA-256, never imported
		malformed := trustRootToolCalls(ctx, t, system, "00")
		for _, tool := range []string{trustRootGetTool, trustRootQuarantineTool, trustRootRemoveTool} {
			t.Run("unknown root/"+tool, func(t *testing.T) {
				requireToolRefusal(t, absent[tool](), qrdbsdk.MCPCodeNotFound, sdkssh.JSONRPCCodeNotFound)
			})
			t.Run("malformed fingerprint/"+tool, func(t *testing.T) {
				requireToolRefusal(t, malformed[tool](), qrdbsdk.MCPCodeInvalidArgument, xkmsmcp.ErrCodeInvalidParams)
			})
		}
		t.Run("list unknown purpose", func(t *testing.T) {
			_, err := system.TrustRootList(ctx, &apitransport.TrustRootListRequest{Purpose: "bogus"})
			requireToolRefusal(t, err, qrdbsdk.MCPCodeInvalidArgument, xkmsmcp.ErrCodeInvalidParams)
		})
		t.Run("import not a certificate", func(t *testing.T) {
			_, err := system.TrustRootImport(ctx, &apitransport.TrustRootImportRequest{PEM: "not a certificate"})
			requireToolRefusal(t, err, qrdbsdk.MCPCodeInvalidArgument, xkmsmcp.ErrCodeInvalidParams)
		})
	})

	// A root a signed list carries is not removed. The wire tells the failed
	// precondition apart; the JSON-RPC code the client maps it to does not.
	t.Run("list-managed root not removed", func(t *testing.T) {
		store := useFreshTrustRootStore(t, svc)
		root, err := testutil.GenerateTestCA()
		require.NoError(t, err)
		authority, key := newListAuthority(t, truststore.PurposeImageSigner)
		_, err = store.ApplyRootList(ctx, authority,
			signedTrustRootList(t, key, authority.Certificate, truststore.PurposeImageSigner, 1, root.Cert))
		require.NoError(t, err)
		before := servedTrustRoots(ctx, t, system)
		require.Len(t, before, 1)
		require.Equal(t, truststore.Fingerprint(root.Cert), before[0].Fingerprint)

		err = system.TrustRootRemove(ctx, &apitransport.TrustRootRequest{Fingerprint: before[0].Fingerprint})
		requireToolRefusal(t, err, qrdbsdk.MCPCodeFailedPrecondition, xkmsmcp.ErrCodeInvalidParams)
		assert.Equal(t, before, servedTrustRoots(ctx, t, system))
	})

	t.Run("no store", func(t *testing.T) {
		svc.SetTrustRootStore(nil)
		for tool, call := range trustRootToolCalls(ctx, t, system, strings.Repeat("0", 64)) {
			t.Run(tool, func(t *testing.T) {
				requireToolRefusal(t, call(), qrdbsdk.MCPCodeUnavailable, xkmsmcp.ErrCodeServiceUnavailable)
			})
		}
	})
}
