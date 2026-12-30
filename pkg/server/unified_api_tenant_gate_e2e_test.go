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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apitransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	grpctransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/grpc"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestUnifiedAPIServer_E2E_DerivedMCPToolsTenantGate drives the MCP tools
// go-qrdb v0.59 derives from the KeystoreService methods on a real xkmsd
// server whose node barrier is adopted, so the barrier registry holds the
// tenants. go-qrdb authorizes a derived tool in the caller's own tenant and
// serves a tenant with no record as a logical-prefix tenant: without the xkms
// tenant gate (apimodule tenantGatedServiceDesc) a caller holding Admin in a
// tenant the registry does not hold is served. With it:
//
//   - a caller in an unregistered tenant is refused a derived keystore tool
//     ("tenant not found"), though its account holds that tenant's Admin role;
//   - a caller of one registered tenant is refused another tenant's key.
func TestUnifiedAPIServer_E2E_DerivedMCPToolsTenantGate(t *testing.T) {
	server, cfg, caFile := startGateTestServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	const (
		tenantA     = "gate-tenant-a"
		tenantB     = "gate-tenant-b"
		tenantGhost = "gate-tenant-ghost"
		operator    = "gate-operator"
	)
	// Three tenants go-qrdb holds records (and so built-in roles) for, all
	// prefix-isolated: go-qrdb serves each of them. Only A and B are in the
	// node's barrier registry; the ghost tenant is not, which is what the
	// xkms tenant gate refuses.
	createGateTenant(ctx, t, server, tenantA, true)
	createGateTenant(ctx, t, server, tenantB, true)
	createGateTenant(ctx, t, server, tenantGhost, false)
	_, err := server.BarrierRegistry().Tenant(tenantGhost)
	require.Error(t, err, "the ghost tenant must not be in the barrier registry")

	// Every caller's account holds its own tenant's Admin role, the ghost's
	// included: go-qrdb authorizes each of them.
	for _, id := range []string{tenantA, tenantB, tenantGhost} {
		createGateTenantUser(ctx, t, server, id, operator, qrdbsdk.RoleNameAdmin)
	}

	connect := func(tenant string) *mcptool.Client {
		t.Helper()
		c := mcptool.NewClient(&apitransport.Config{
			Address:    fmt.Sprintf("localhost:%d", cfg.Server.MCPPort),
			TLSEnabled: true,
			TLSCAFile:  caFile,
			JWTToken:   mintTestSessionJWTForTenant(t, operator, tenant),
		})
		require.Eventually(t, func() bool { return c.Connect(ctx) == nil },
			10*time.Second, 100*time.Millisecond, "MCP session for %s", tenant)
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	args := func(v map[string]any) json.RawMessage {
		data, err := json.Marshal(v)
		require.NoError(t, err)
		return data
	}
	const (
		listKeys    = "xkms_v1_KeystoreService_ListKeys"
		generateKey = "xkms_v1_KeystoreService_GenerateKey"
		getKey      = "xkms_v1_KeystoreService_GetKey"
	)

	ghost := connect(tenantGhost)
	err = ghost.CallTool(ctx, listKeys, args(map[string]any{}), nil)
	require.Error(t, err, "a caller in an unregistered tenant must be refused a derived keystore tool")
	assert.Contains(t, err.Error(), "tenant not found")
	err = ghost.CallTool(ctx, generateKey, args(map[string]any{"keyId": "gate-ghost", "backend": "software", "keyType": "signing", "algorithm": "ecdsa"}), nil)
	require.Error(t, err, "a caller in an unregistered tenant must not create a key")
	assert.Contains(t, err.Error(), "tenant not found")

	a := connect(tenantA)
	var generated map[string]any
	require.NoError(t, a.CallTool(ctx, generateKey,
		args(map[string]any{"keyId": "gate-a-key", "backend": "software", "keyType": "signing", "algorithm": "ecdsa"}), &generated),
		"a registered tenant's caller is served")
	var own map[string]any
	require.NoError(t, a.CallTool(ctx, getKey, args(map[string]any{"keyId": "gate-a-key", "backend": "software"}), &own),
		"the key's own tenant reads it")

	b := connect(tenantB)
	var foreign map[string]any
	err = b.CallTool(ctx, getKey, args(map[string]any{"keyId": "gate-a-key", "backend": "software"}), &foreign)
	require.Error(t, err, "a caller of one tenant must be refused another tenant's key, got %v", foreign)
}

// TestUnifiedAPIServer_E2E_NonAdminRolesConnectOverGRPC connects the SDK's
// gRPC transport to a real xkmsd server as a caller holding each built-in
// role but Admin. The transport's Connect calls KeystoreService.Health
// (keys:health) before it returns, and `xkmsctl algorithms` calls Algorithms
// (keys:algorithms): a role without those grants cannot connect at all.
func TestUnifiedAPIServer_E2E_NonAdminRolesConnectOverGRPC(t *testing.T) {
	server, cfg, caFile := startGateTestServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	const tenant = "probe-tenant"
	createGateTenant(ctx, t, server, tenant, true)

	for _, roleName := range []string{qrdbsdk.RoleNameUser, qrdbsdk.RoleNameOperator, qrdbsdk.RoleNameAuditor} {
		t.Run(roleName, func(t *testing.T) {
			username := "probe-" + roleName
			createGateTenantUser(ctx, t, server, tenant, username, roleName)

			tr, err := grpctransport.NewWithConfig(&apitransport.Config{
				Address:    fmt.Sprintf("localhost:%d", cfg.Server.GRPCPort),
				TLSEnabled: true,
				TLSCAFile:  caFile,
				JWTToken:   mintTestSessionJWTForTenant(t, username, tenant),
			})
			require.NoError(t, err)
			var connectErr error
			assert.Eventually(t, func() bool {
				connectErr = tr.Connect(ctx)
				return connectErr == nil
			}, 10*time.Second, 100*time.Millisecond)
			require.NoError(t, connectErr, "a %s must connect over gRPC (Health)", roleName)
			t.Cleanup(func() { _ = tr.Close() })

			algs, err := tr.Algorithms(ctx)
			require.NoError(t, err, "a %s must read the algorithm list", roleName)
			require.NotNil(t, algs)
		})
	}
}

// startGateTestServer starts a real xkmsd server, every protocol on, whose
// node barrier is adopted, so the barrier registry holds the tenants and the
// xkms tenant gate reads it. opts are passed to New. It returns the server,
// its config and the CA file its TLS certificate chains to.
func startGateTestServer(t *testing.T, opts ...Option) (*Server, *config.Config, string) {
	t.Helper()
	return startGateTestServerWith(t, func(*config.Config) {}, opts...)
}

// startGateTestServerWith is startGateTestServer with change applied to the
// config before the server is built.
func startGateTestServerWith(t *testing.T, change func(*config.Config), opts ...Option) (*Server, *config.Config, string) {
	t.Helper()
	tempDir := t.TempDir()
	ports := reserveLoopbackPorts(t, 4)
	certFile, keyFile, caFile := createTestTLSFiles(t)
	socketDir := t.TempDir()
	require.NoError(t, os.Chmod(socketDir, 0o700))

	cfg := &config.Config{
		Server: config.ServerConfig{
			Host:     "127.0.0.1",
			RESTPort: ports.port(0),
			GRPCPort: ports.port(1),
			QUICPort: ports.port(2),
			MCPPort:  ports.port(3),
		},
		Protocols: config.ProtocolsConfig{Unix: true, REST: true, GRPC: true, MCP: true},
		Unix:      config.UnixConfig{SocketPath: filepath.Join(socketDir, "xkms.sock")},
		Logging:   config.LoggingConfig{Level: "error", Format: "json"},
		TLS:       config.TLSConfig{Enabled: true, CertFile: certFile, KeyFile: keyFile, CAFile: caFile},
		Auth:      testJWTAuthConfig(t),
		Datastore: config.DatastoreConfig{Path: tempDir},
		// The node's barrier, auto-unsealed: xkmsd adopts it and its
		// registry, the registry the tenant gate reads.
		Barrier: config.BarrierConfig{Enabled: true, Strategy: "none"},
		Default: config.DefaultConfig("software"),
		Backends: config.BackendsConfig{
			Software: &config.SoftwareConfig{Enabled: true, Path: filepath.Join(tempDir, "software")},
		},
		CA: &ca.MultiIdentityCAConfig{
			DefaultValidityDays: 365,
			Identity: []ca.Identity{{
				IsRoot:  true,
				Valid:   1,
				Subject: ca.Subject{CommonName: "Tenant Gate E2E Root CA", Organization: "Test Org", Country: "US"},
				Keys: []*types.KeyConfig{
					{KeyAlgorithm: types.AlgorithmECDSA, ECCConfig: &types.ECCConfig{Curve: types.CurveP256}},
				},
			}},
		},
	}

	change(cfg)

	ports.Release(t)
	server, err := newServerWithCleanup(t, cfg, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Shutdown() })
	require.NotNil(t, server.BarrierRegistry(), "the node barrier registry must be adopted")

	return server, cfg, caFile
}

// createGateTenant creates the prefix-isolated tenant id in go-qrdb and, when
// registered, registers it in the node's barrier registry and unseals it. (The
// barriers are registered directly, memory-backed: an IsolationBarrier tenant
// created through the TenantService on this fixture fails reserving the
// default volume pool.)
func createGateTenant(ctx context.Context, t *testing.T, server *Server, id string, registered bool) {
	t.Helper()
	_, err := server.qrdbNode.Services().Tenant.CreateTenant(ctx, id, id, qrdbsdk.TenantIsolationPrefix, testutil.NoFirstAdmin())
	require.NoError(t, err, "create tenant %s", id)
	if !registered {
		return
	}
	registry := server.BarrierRegistry()
	tb, err := registry.RegisterTenantDefault(id)
	require.NoError(t, err, "register tenant %s", id)
	creds := seal.MustCredentials(t.Context(), []byte("tenant-passphrase"))
	require.NoError(t, registry.InitializeTenant(ctx, id, creds), "initialize tenant %s", id)
	creds.Secret.Destroy()
	require.False(t, tb.IsSealed(), "tenant %s must be unsealed", id)
}

// createGateTenantUser creates username in tenant holding that tenant's
// built-in role roleName. A system caller may not create a user in another
// tenant, so the account is created by the tenant's own administrator.
func createGateTenantUser(ctx context.Context, t *testing.T, server *Server, tenant, username, roleName string) {
	t.Helper()
	tenantCtx := qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, &qrdbsdk.Identity{
		Subject:  "seed-admin",
		TenantID: tenant,
		Roles:    []string{qrdbsdk.SystemRoleID(tenant, qrdbsdk.RoleNameAdmin)},
	}), tenant)
	_, err := server.qrdbNode.Services().User.CreateUser(tenantCtx, &qrdbsdk.CreateUserRequest{
		Username:             username,
		WithoutEmailLoginKey: true,
		TenantID:             tenant,
		RoleIDs:              []string{qrdbsdk.SystemRoleID(tenant, roleName)},
	})
	require.NoError(t, err, "create %s (%s) in %s", username, roleName, tenant)
}

// mintTestSessionJWTForTenant mints a session JWT for subject in tenant,
// signed by the key testJWTAuthConfig verifies against. go-qrdb binds the
// caller to the token's tenant_id and takes its roles from subject's user
// record there.
func mintTestSessionJWTForTenant(t *testing.T, subject, tenant string) string {
	t.Helper()
	key, err := testJWTSigningKey()
	require.NoError(t, err)
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub":       subject,
		"tenant_id": tenant,
		"iss":       "test-issuer",
		"aud":       []string{"test-audience"},
		"iat":       now.Unix(),
		"exp":       now.Add(5 * time.Minute).Unix(),
	})
	signed, err := token.SignedString(key)
	require.NoError(t, err)
	return signed
}
