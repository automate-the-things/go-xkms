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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/vaulttest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// hostAdmin is the system-tenant operator the host's unified server would
// have authenticated; the platform-scoped features refuse anyone else.
var hostAdmin = &auth.Identity{Subject: "admin", TenantID: qrdbsdk.SystemTenantID, Roles: []string{"admin"}}

// hostSOPIN and hostUserPIN are provisioned on the host's PIN backend; the
// user PIN opens a tenant Password Manager session.
const (
	hostSOPIN   = "so-pin-123456"
	hostUserPIN = "user-pin-654321"
)

// tenantUser is a user of the host tenant "acme", whose Password Manager
// entries live behind acme's own barrier.
var tenantUser = &auth.Identity{Subject: "alice", TenantID: "acme", Roles: []string{"user"}}

// hostMount is the module mounted the way an embedding host mounts it: no
// WithRESTServer, so the module self-builds its surface from host inputs.
type hostMount struct {
	module       *Module
	routes       *[]captured
	svc          *xkms.XKMSService
	registry     *seal.BarrierRegistry
	tenantStores *testutil.TenantStores
}

// mountLikeHost builds the module over a software-backed XKMSService and a
// qrdb client, adds opts, and registers its HTTP surface.
func mountLikeHost(t *testing.T, client *qrdbsdk.Client, opts ...Option) *hostMount {
	t.Helper()
	svc := hostdeps.NewService(t)
	registry := hostdeps.NewBarrierRegistry(t)
	all := append([]Option{WithQRDBClient(func() *qrdbsdk.Client { return client })}, opts...)
	m, err := NewModule(func() *xkms.XKMSService { return svc }, all...)
	require.NoError(t, err)
	reg, recs := newCaptureRegistrar()
	m.RegisterHTTP(reg)
	return &hostMount{module: m, routes: recs, svc: svc, registry: registry}
}

// fullHostOptions supplies every dependency the host composition accepts.
func (h *hostMount) fullHostOptions(t *testing.T) []Option {
	return []Option{
		WithBarrierRegistry(func() *qrdbsdk.BarrierRegistry { return h.registry }),
		WithTenantStores(func() qrdbsdk.TenantStoreResolver { return h.tenantStores }),
		WithPINBackend(hostdeps.NewPINBackend(t, hostSOPIN, hostUserPIN)),
		WithPlatformSealer("passphrase", hostdeps.NewSealer(t)),
		WithCA(hostdeps.NewCAConfig("Host Mount Root")),
		WithPasswordVaultRelyingParty(vaulttest.RelyingParty),
	}
}

// newFullHostMount mounts the module with every host dependency supplied,
// over the client of a real in-process qrdb node: the CA keeps its
// certificates in its own database, which the host opens on that node.
func newFullHostMount(t *testing.T, extra ...Option) *hostMount {
	t.Helper()
	return newFullHostMountWithClient(t, newHostNodeClient(t), extra...)
}

// newHostNodeClient boots a real in-memory standalone qrdb node under
// t.TempDir and returns its client, the way a host hands the module its own
// node's client.
func newHostNodeClient(t *testing.T) *qrdbsdk.Client {
	t.Helper()
	cfg := &config.Config{Datastore: config.DatastoreConfig{Engine: "memory", Path: t.TempDir()}}
	ds, err := datastore.Open(context.Background(), cfg, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ds.Close()) })
	return ds.Client()
}

func newFullHostMountWithClient(t *testing.T, client *qrdbsdk.Client, extra ...Option) *hostMount {
	t.Helper()
	// The registry must exist before the options that resolve it, so the
	// mount is built in two steps sharing one service and registry.
	svc := hostdeps.NewService(t)
	h := &hostMount{svc: svc, registry: hostdeps.NewBarrierRegistry(t), tenantStores: testutil.NewTenantStores()}
	hostdeps.RegisterTenant(t, h.registry, tenantUser.TenantID)
	opts := append([]Option{WithQRDBClient(func() *qrdbsdk.Client { return client })}, h.fullHostOptions(t)...)
	opts = append(opts, extra...)
	m, err := NewModule(func() *xkms.XKMSService { return svc }, opts...)
	require.NoError(t, err)
	reg, recs := newCaptureRegistrar()
	m.RegisterHTTP(reg)
	h.module, h.routes = m, recs
	return h
}

// call invokes the registered route method+pattern at path as hostAdmin,
// with chi URL parameters, the way the host's unified server dispatches it.
func (h *hostMount) call(t *testing.T, method, pattern, path string, params map[string]string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return h.callAs(t, hostAdmin, method, pattern, path, params, body)
}

// callAs is call with an explicit caller.
func (h *hostMount) callAs(t *testing.T, id *auth.Identity, method, pattern, path string, params map[string]string, body any) *httptest.ResponseRecorder {
	t.Helper()
	handler := findRoute(t, h.routes, method, pattern)
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	rctx := chi.NewRouteContext()
	for k, v := range params {
		rctx.URLParams.Add(k, v)
	}
	ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
	ctx = auth.WithIdentity(ctx, id)
	w := httptest.NewRecorder()
	handler(w, req.WithContext(ctx))
	return w
}

// TestModule_HostMount_EveryStoreAnswers is the host-mode acceptance test:
// mounted the way go-quicbaas mounts it, with the host's qrdb client,
// barrier registry, a platform sealer and a CA configuration, the Password
// Manager, SSH, CA and platform store routes all serve real requests instead
// of 404/501, and the gRPC surface sees the same composition. The TPM policy
// routes answer 503 here: the host's service has no TPM2 backend.
func TestModule_HostMount_EveryStoreAnswers(t *testing.T) {
	h := newFullHostMount(t)

	t.Run("passwords", func(t *testing.T) {
		// The caller's personal vault is initialized by enrolling a passkey,
		// which returns the recovery code and opens the session ...
		passkey := vaulttest.Passkey(tenantUser.Subject)
		w := h.callAs(t, tenantUser, http.MethodPost, "/api/v1/password-vault/factors", "/api/v1/password-vault/factors", nil, passkey)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		var enrolled transport.PasswordVaultEnrollResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &enrolled))
		assert.NotEmpty(t, enrolled.RecoveryCode)

		// ... and, once locked, reopens with that passkey ...
		w = h.callAs(t, tenantUser, http.MethodPost, "/api/v1/password-vault/lock", "/api/v1/password-vault/lock", nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		w = h.callAs(t, tenantUser, http.MethodPost, "/api/v1/password-vault/unlock", "/api/v1/password-vault/unlock", nil, passkey)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		// ... and the entry is routed to the tenant's own store
		// (WithTenantStores), not to a process-wide store.
		w = h.callAs(t, tenantUser, http.MethodPost, "/api/v1/passwords/", "/api/v1/passwords/", nil,
			rest.PasswordAddRequest{Name: "gitea", Username: "agent", Password: "s3cret-Passw0rd!"})
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

		w = h.callAs(t, tenantUser, http.MethodGet, "/api/v1/passwords/", "/api/v1/passwords/", nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var list rest.PasswordListResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
		require.Equal(t, 1, list.Total)
		assert.Equal(t, "gitea", list.Passwords[0].Name)
	})

	t.Run("ssh", func(t *testing.T) {
		w := h.call(t, http.MethodGet, "/xkms/v1/ssh/keys", "/xkms/v1/ssh/keys", nil, nil)
		assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})

	t.Run("ca", func(t *testing.T) {
		w := h.call(t, http.MethodGet, "/api/v1/ca/certificate", "/api/v1/ca/certificate", nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "Host Mount Root")
	})

	t.Run("platform store", func(t *testing.T) {
		params := map[string]string{"name": "db-pin"}
		secret := base64.StdEncoding.EncodeToString([]byte("1234"))
		w := h.call(t, http.MethodPut, "/api/v1/platform/secrets/{name}", "/api/v1/platform/secrets/db-pin",
			params, rest.SealStorePutRequest{Secret: secret})
		require.Less(t, w.Code, 300, w.Body.String())

		w = h.call(t, http.MethodGet, "/api/v1/platform/secrets/{name}", "/api/v1/platform/secrets/db-pin", params, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var got rest.SealStoreGetResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
		assert.Equal(t, secret, got.Secret)
	})

	t.Run("tpm policies need a TPM2 backend", func(t *testing.T) {
		w := h.call(t, http.MethodGet, "/api/v1/tpm/policies", "/api/v1/tpm/policies", nil, nil)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	})

	t.Run("credentials", func(t *testing.T) {
		w := h.call(t, http.MethodGet, "/api/v1/credentials/strategy", "/api/v1/credentials/strategy", nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "manual")
	})

	t.Run("grpc sees the same composition", func(t *testing.T) {
		client := startBufconnModule(t, h.module)
		resp, err := client.GetCACertificate(context.Background(), &pb.GetCACertificateRequest{})
		require.NoError(t, err)
		assert.Contains(t, resp.Subject, "Host Mount Root")
	})

	// The host's service has no TPM2 backend (the simulator tests in
	// pkg/compose cover that composition), so that feature is off with its
	// typed reason; every other feature is on, the OIDC credential service
	// included, over the host node's leases.
	stores := h.module.HostStores()
	require.NotNil(t, stores)
	missing := map[compose.Feature]string{}
	for _, reason := range stores.Disabled {
		var disabled *compose.FeatureDisabledError
		require.ErrorAs(t, reason, &disabled)
		missing[disabled.Feature] = disabled.Missing
	}
	assert.Equal(t, map[compose.Feature]string{
		compose.FeatureTPMPolicies: "TPM2 backend",
	}, missing)
}

// TestModule_HostMount_MissingDependenciesAreTypedAndOff proves a host that
// supplies only its qrdb client gets the storage-only features, and every
// feature it did not supply a dependency for is off with a typed reason and
// answers "not configured" or "not enabled" — never a silent 404.
func TestModule_HostMount_MissingDependenciesAreTypedAndOff(t *testing.T) {
	client, _, err := testutil.NewQRDBFakeClient()
	require.NoError(t, err)
	h := mountLikeHost(t, client)

	// First use composes. SSH persists through DAOs, so without a DAO factory
	// it is off and answers "not configured".
	w := h.call(t, http.MethodGet, "/xkms/v1/ssh/keys", "/xkms/v1/ssh/keys", nil, nil)
	assert.Equal(t, http.StatusNotImplemented, w.Code, w.Body.String())

	stores := h.module.HostStores()
	require.NotNil(t, stores)
	missing := map[compose.Feature]string{}
	for _, reason := range stores.Disabled {
		var disabled *compose.FeatureDisabledError
		require.ErrorAs(t, reason, &disabled)
		missing[disabled.Feature] = disabled.Missing
	}
	assert.Equal(t, map[compose.Feature]string{
		compose.FeaturePasswords:            "DAO factory",
		compose.FeaturePIN:                  "PIN backend",
		compose.FeaturePlatformStore:        "platform sealer",
		compose.FeatureCA:                   "CA configuration",
		compose.FeatureTPMPolicies:          "TPM2 backend",
		compose.FeatureOIDCCredentials:      "barrier registry",
		compose.FeatureKeyVersions:          "DAO factory",
		compose.FeatureKeyPolicies:          "DAO factory",
		compose.FeatureTrustRoots:           "DAO factory",
		compose.FeatureCryptoPolicies:       "DAO factory",
		compose.FeatureDevices:              "DAO factory",
		compose.FeatureSSH:                  "DAO factory",
		compose.FeatureAttestationAppraisal: "DAO factory",
		compose.FeatureAttestationVerdicts:  "DAO factory",
	}, missing)

	// The host's datastore failed to open, which is not a storeless
	// embedding: the key verbs refuse instead of running unrestricted.
	_, _, err = h.svc.CryptoPolicies(context.Background())
	require.ErrorIs(t, err, xkms.ErrNotConfigured)
	assert.ErrorContains(t, err, "crypto policy store failed to open")

	w = h.call(t, http.MethodGet, "/api/v1/ca/certificate", "/api/v1/ca/certificate", nil, nil)
	assert.Equal(t, http.StatusNotImplemented, w.Code, "no CA is composed, so the CA subsystem is absent")

	w = h.call(t, http.MethodGet, "/api/v1/platform/status", "/api/v1/platform/status", nil, nil)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())

	w = h.call(t, http.MethodGet, "/api/v1/tpm/policies", "/api/v1/tpm/policies", nil, nil)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
}

// TestModule_HostMount_NoQRDBClientLeavesStoresOff proves the store-backed
// features have no storage without the host's qrdb client and say so.
func TestModule_HostMount_NoQRDBClientLeavesStoresOff(t *testing.T) {
	svc := hostdeps.NewService(t)
	m, err := NewModule(func() *xkms.XKMSService { return svc })
	require.NoError(t, err)
	reg, recs := newCaptureRegistrar()
	m.RegisterHTTP(reg)
	h := &hostMount{module: m, routes: recs, svc: svc}

	w := h.call(t, http.MethodGet, "/api/v1/passwords/", "/api/v1/passwords/", nil, nil)
	assert.Equal(t, http.StatusNotImplemented, w.Code)

	var reasons []string
	for _, reason := range m.HostStores().Disabled {
		reasons = append(reasons, reason.Error())
	}
	assert.Contains(t, strings.Join(reasons, "\n"), "compose: passwords is off: no DAO factory was supplied")

	// No datastore was configured at all: a storeless embedding. Its key
	// verbs no crypto policy limits, and the policy read records no build
	// fault: it refuses with the bare ErrNotConfigured, as with no store.
	_, _, err = svc.CryptoPolicies(context.Background())
	assert.Equal(t, xkms.ErrNotConfigured, err, "a storeless embedding is not a build fault")
}

// TestModule_HostMount_StartingDatastoreIsNotStoreless: a host whose qrdb
// node is still starting (the resolver answers nil) is no storeless
// embedding. Every transport answers "still composing", the key service
// refuses what a crypto policy could govern, nothing is composed for good,
// and the first use after the node is up serves the policy store.
func TestModule_HostMount_StartingDatastoreIsNotStoreless(t *testing.T) {
	ctx := context.Background()
	ready := newHostNodeClient(t)
	var client atomic.Pointer[qrdbsdk.Client]
	svc := hostdeps.NewService(t)
	m, err := NewModule(func() *xkms.XKMSService { return svc }, WithQRDBClient(client.Load))
	require.NoError(t, err)
	reg, recs := newCaptureRegistrar()
	m.RegisterHTTP(reg)
	h := &hostMount{module: m, routes: recs, svc: svc}

	w := h.call(t, http.MethodGet, "/api/v1/passwords/", "/api/v1/passwords/", nil, nil)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "still composing")
	_, err = m.keystore()
	assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	assert.Nil(t, m.HostStores())
	sign := &transport.GenerateKeyRequest{Backend: "software", KeyID: "early", KeyType: "signing", Algorithm: "ed25519"}
	_, err = svc.GenerateKey(ctx, sign)
	require.ErrorIs(t, err, xkms.ErrNotConfigured)
	assert.ErrorContains(t, err, "not yet available")

	client.Store(ready)
	_, err = m.keystore()
	require.NoError(t, err)
	require.NotNil(t, m.HostStores())
	assert.NotNil(t, m.HostStores().CryptoPolicies)
	_, _, err = svc.CryptoPolicies(auth.WithIdentity(ctx, hostAdmin))
	require.NoError(t, err)
	w = h.call(t, http.MethodGet, "/xkms/v1/ssh/keys", "/xkms/v1/ssh/keys", nil, nil)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

// TestModule_HostMount_ClientLostAfterStoresBuildsNoRESTServer: a resolver
// that answers a client for the stores and nil for the REST server builds no
// server. One built then would lack its login plane for the life of the
// process; the request answers "still composing" and the next one builds it.
func TestModule_HostMount_ClientLostAfterStoresBuildsNoRESTServer(t *testing.T) {
	ready := newHostNodeClient(t)
	var calls atomic.Int64
	svc := hostdeps.NewService(t)
	m, err := NewModule(func() *xkms.XKMSService { return svc }, WithQRDBClient(func() *qrdbsdk.Client {
		if calls.Add(1) == 2 {
			return nil
		}
		return ready
	}))
	require.NoError(t, err)
	reg, recs := newCaptureRegistrar()
	m.RegisterHTTP(reg)
	h := &hostMount{module: m, routes: recs, svc: svc}

	w := h.call(t, http.MethodGet, "/xkms/v1/ssh/keys", "/xkms/v1/ssh/keys", nil, nil)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "still composing")
	assert.Equal(t, int64(2), calls.Load(), "the stores and the REST server each resolve the client")
	require.NotNil(t, m.HostStores(), "the first answer composed the stores")
	assert.Nil(t, m.selfREST.Load(), "no REST server is kept without the host's client")

	w = h.call(t, http.MethodGet, "/xkms/v1/ssh/keys", "/xkms/v1/ssh/keys", nil, nil)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.NotNil(t, m.selfREST.Load())
}

// TestModule_MCPFirst_StartingDatastoreIsStillComposing: an MCP-first
// request that arrives before the XKMSService, or the host's datastore, is
// available reaches no key verb. The tool answers "not yet available", even
// for a key that exists, and the first call after the node is up runs with
// the policy store and the key-use sink wired.
func TestModule_MCPFirst_StartingDatastoreIsStillComposing(t *testing.T) {
	sink := qrdbsdk.NewAuditRingBuffer(64)
	node := newKeyUseHostNode(t, sink)
	var client atomic.Pointer[qrdbsdk.Client]
	var resolved atomic.Pointer[xkms.XKMSService]
	svc := hostdeps.NewService(t)
	mcpSrv, err := xkmsmcp.NewServer(&xkmsmcp.Config{XKMSService: svc, Authenticator: auth.NewNoOpAuthenticator()})
	require.NoError(t, err)
	m, err := NewModule(resolved.Load,
		WithQRDBClient(client.Load), WithServiceContext(node.ServiceContext),
		WithMCPServer(func() *xkmsmcp.Server { return mcpSrv }))
	require.NoError(t, err)

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "acme"})
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: hostdeps.BackendName, KeyID: "signer", KeyType: "signing", Algorithm: "ecdsa",
	})
	require.NoError(t, err)

	handler := m.mcpToolHandler(xkmsmcp.MethodSpec{Method: "xkms.sign", Tool: "xkms_sign"})
	sign := toolCallRequest(`{"key_id":"signer","backend":"` + hostdeps.BackendName + `","data":"ZGF0YQ=="}`)
	requireComposing := func() {
		t.Helper()
		res, err := handler(ctx, sign)
		require.NoError(t, err)
		require.True(t, res.IsError)
		require.Contains(t, fmt.Sprintf("%+v", res.Content), "not yet available (the host's datastore is still starting)")
		require.Nil(t, m.HostStores())
	}
	requireComposing()
	resolved.Store(svc)
	requireComposing()

	client.Store(node.Client())
	res, err := handler(ctx, sign)
	require.NoError(t, err)
	require.False(t, res.IsError, "%+v", res.Content)
	require.NotNil(t, m.HostStores())
	assert.NotNil(t, m.HostStores().CryptoPolicies)
	page, err := sink.Query(ctx, qrdbsdk.NodeAuditFilter{Action: xkms.KeyUseAuditAction})
	require.NoError(t, err)
	require.Len(t, page.Events, 1, "one event, for the one key use that ran")
}

// hostIssuanceLog counts the cert-issued entries it is given.
type hostIssuanceLog struct {
	mu      sync.Mutex
	entries int
}

func (l *hostIssuanceLog) AppendIssued(context.Context, *ca.IssuedEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries++
	return nil
}

// A host that gives WithCAIssuanceLog gets logged issuance: the composed
// CA writes its root's entry to the host's log.
func TestModule_HostMount_CAIssuanceLog(t *testing.T) {
	log := &hostIssuanceLog{}
	h := newFullHostMount(t, WithCAIssuanceLog(log))
	st := h.module.hostStores(h.svc)
	require.NotNil(t, st.CA, "%v", st.Disabled)

	log.mu.Lock()
	defer log.mu.Unlock()
	assert.NotZero(t, log.entries, "the host's log must receive the CA's cert-issued entries")
}
