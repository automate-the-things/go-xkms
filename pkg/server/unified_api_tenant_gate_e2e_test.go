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

	ports.Release(t)
	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Shutdown() })
	require.NotNil(t, server.BarrierRegistry(), "the node barrier registry must be adopted")

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	svcs := server.qrdbNode.Services()
	require.NotNil(t, svcs)
	const (
		tenantA     = "gate-tenant-a"
		tenantB     = "gate-tenant-b"
		tenantGhost = "gate-tenant-ghost"
		operator    = "gate-operator"
	)
	// Three tenants go-qrdb holds records (and so built-in roles) for, all
	// prefix-isolated: go-qrdb serves each of them. Only A and B are in the
	// node's barrier registry, registered there and unsealed; the ghost
	// tenant is not, which is what the xkms tenant gate refuses. (The
	// barriers are registered directly, memory-backed: an IsolationBarrier
	// tenant created through the TenantService on this fixture fails
	// reserving the default volume pool, which is not what this test is
	// about.)
	for _, id := range []string{tenantA, tenantB, tenantGhost} {
		_, err := svcs.Tenant.CreateTenant(ctx, id, id, qrdbsdk.TenantIsolationPrefix, testutil.NoFirstAdmin())
		require.NoError(t, err, "create tenant %s", id)
	}
	registry := server.BarrierRegistry()
	for _, id := range []string{tenantA, tenantB} {
		tb, err := registry.RegisterTenantDefault(id)
		require.NoError(t, err, "register tenant %s", id)
		creds := seal.MustCredentials(t.Context(), []byte("tenant-passphrase"))
		require.NoError(t, registry.InitializeTenant(ctx, id, creds), "initialize tenant %s", id)
		creds.Secret.Destroy()
		require.False(t, tb.IsSealed(), "tenant %s must be unsealed", id)
	}
	_, err = server.BarrierRegistry().Tenant(tenantGhost)
	require.Error(t, err, "the ghost tenant must not be in the barrier registry")

	// Every caller's account holds its own tenant's Admin role, the ghost's
	// included: go-qrdb authorizes each of them. A system caller may not
	// create a user in another tenant, so each account is created by its own
	// tenant's administrator.
	for _, id := range []string{tenantA, tenantB, tenantGhost} {
		tenantCtx := qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, &qrdbsdk.Identity{
			Subject:  "seed-admin",
			TenantID: id,
			Roles:    []string{qrdbsdk.SystemRoleID(id, qrdbsdk.RoleNameAdmin)},
		}), id)
		_, err := svcs.User.CreateUser(tenantCtx, &qrdbsdk.CreateUserRequest{
			Username:             operator,
			WithoutEmailLoginKey: true,
			TenantID:             id,
			RoleIDs:              []string{qrdbsdk.SystemRoleID(id, qrdbsdk.RoleNameAdmin)},
		})
		require.NoError(t, err, "create the operator of %s", id)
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
