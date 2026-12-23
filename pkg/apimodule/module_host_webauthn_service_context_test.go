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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// TestModule_WebAuthnRunsOnTheServiceContext proves the self-built host
// hands WithServiceContext's binder to the WebAuthn store: open sign-up on
// an auth-enabled node succeeds.
func TestModule_WebAuthnRunsOnTheServiceContext(t *testing.T) {
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Auth.Enabled = qrdbsdk.BoolPtr(true)
	cfg.Raft.DataDir = t.TempDir()
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.Unix = false
	cfg.Protocols.MCP = false
	cfg.Seal.Enabled = false
	node, err := qrdbnode.NewStandaloneNode(context.Background(), cfg, nil, serviceprincipal.Option())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, node.Close()) })

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"test": xkmsmocks.NewMockKeyStore()},
		DefaultBackend: "test",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)

	allow := true
	m, err := NewModule(func() *xkms.XKMSService { return svc },
		WithQRDBClient(node.Client),
		WithServiceContext(node.ServiceContext),
		WithWebAuthnConfig(&config.WebAuthnConfig{
			RPID:                    "example.com",
			RPOrigins:               []string{"https://example.com"},
			AllowPublicRegistration: &allow,
		}))
	require.NoError(t, err)
	srv, err := m.restServer()
	require.NoError(t, err)
	require.NotNil(t, srv)

	body, err := json.Marshal(map[string]string{"email": "anon@example.com", "display_name": "Anon"})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/registration/begin", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
}

// TestModule_ConcurrentHostBuildsPublishOneRouter pins that concurrent
// first calls of restServer build the host once: the browser lane and the
// SDK lane of the shared XKMSService route through the same tenant router,
// and no losing build overwrites what the winner published (run with
// -race: the publish is read while builds are in flight).
func TestModule_ConcurrentHostBuildsPublishOneRouter(t *testing.T) {
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Auth.Enabled = qrdbsdk.BoolPtr(true)
	cfg.Raft.DataDir = t.TempDir()
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.Unix = false
	cfg.Protocols.MCP = false
	cfg.Seal.Enabled = false
	node, err := qrdbnode.NewStandaloneNode(context.Background(), cfg, nil, serviceprincipal.Option())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, node.Close()) })

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"test": xkmsmocks.NewMockKeyStore()},
		DefaultBackend: "test",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)

	allow := true
	m, err := NewModule(func() *xkms.XKMSService { return svc },
		WithQRDBClient(node.Client),
		WithServiceContext(node.ServiceContext),
		WithWebAuthnConfig(&config.WebAuthnConfig{
			RPID:                    "example.com",
			RPOrigins:               []string{"https://example.com"},
			AllowPublicRegistration: &allow,
		}))
	require.NoError(t, err)

	const builders = 8
	servers := make([]*rest.Server, builders)
	errs := make([]error, builders)
	var start, done sync.WaitGroup
	start.Add(1)
	for i := range builders {
		done.Add(1)
		go func() {
			defer done.Done()
			start.Wait()
			servers[i], errs[i] = m.restServer()
			// The SDK lane reads the published router while other
			// builds may still be running.
			_ = svc.WebAuthnTenants()
		}()
	}
	start.Done()
	done.Wait()

	for i := range builders {
		require.NoError(t, errs[i])
		require.Same(t, servers[0], servers[i], "every caller gets the one memoized host")
	}
	router := servers[0].WebAuthnTenants()
	require.NotNil(t, router, "the browser lane is tenant-aware")
	require.Same(t, router, svc.WebAuthnTenants(), "the SDK lane routes through the browser lane's router")
}
