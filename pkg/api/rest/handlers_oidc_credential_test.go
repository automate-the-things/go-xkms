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

package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/oidc/credential"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/barriertest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/oidccredentialtest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/oidccredentialtest/offline"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// oidcCredentialRESTFixture mounts the OIDC credential routes, as Routes()
// registers them, over an XKMSService whose credential service holds the
// barriers of tenants acme and globex.
type oidcCredentialRESTFixture struct {
	t   *testing.T
	svc *xkms.XKMSService
}

func newOIDCCredentialRESTFixture(t *testing.T) *oidcCredentialRESTFixture {
	t.Helper()
	svc := &xkms.XKMSService{}
	svc.SetOIDCCredentialService(offline.NewService(t, "acme", "globex"))
	return &oidcCredentialRESTFixture{t: t, svc: svc}
}

// serve sends method path with body as subject@tenant through every OIDC
// credential route of the route table.
func (f *oidcCredentialRESTFixture) serve(tenant, subject, method, path, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	server := &Server{oidcCredentialHandlers: NewOIDCCredentialHandlers(f.svc)}
	r := chi.NewRouter()
	identity := &auth.Identity{Subject: subject, TenantID: tenant, Roles: []string{"admin"}}
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithIdentity(req.Context(), identity)))
		})
	})
	for _, spec := range Routes() {
		if spec.Resource == auth.ResourceOIDCCredentials {
			r.Method(spec.Method, spec.Pattern, spec.Handler(server))
		}
	}
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, path, reader))
	return w
}

// createBody returns the JSON body of a create request.
func createBody(t *testing.T, scope, name string, tokens *transport.OIDCCredentialTokens) string {
	t.Helper()
	raw, err := json.Marshal(transport.OIDCCredentialCreateRequest{
		OIDCCredentialRef: transport.OIDCCredentialRef{Scope: scope, Name: name},
		Config:            oidccredentialtest.Config(),
		Tokens:            tokens,
	})
	require.NoError(t, err)
	return string(raw)
}

// TestOIDCCredentialREST_Lifecycle proves the routes reach the credential
// service in the caller's tenant: a credential is created, listed, read,
// re-imported, serves its access token uncached, and is deleted.
func TestOIDCCredentialREST_Lifecycle(t *testing.T) {
	f := newOIDCCredentialRESTFixture(t)

	w := f.serve("acme", "alice", http.MethodPost, "/api/v1/oidc/credentials", createBody(t, "tenant", "ci", oidccredentialtest.Tokens("at-0")))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created transport.OIDCCredential
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	assert.Equal(t, "acme", created.TenantID)
	assert.Equal(t, transport.OIDCCredentialStatusActive, created.Status)
	assert.NotContains(t, w.Body.String(), "at-0", "the public view carries no token")

	w = f.serve("acme", "alice", http.MethodGet, "/api/v1/oidc/credentials", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var list transport.OIDCCredentialListResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Credentials, 1)
	assert.Equal(t, "ci", list.Credentials[0].Name)

	w = f.serve("acme", "alice", http.MethodGet, "/api/v1/oidc/credentials/tenant/ci", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	w = f.serve("acme", "alice", http.MethodPost, "/api/v1/oidc/credentials/tenant/ci/import", `{"tokens":{"access_token":"at-1"}}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	w = f.serve("acme", "bob", http.MethodPost, "/api/v1/oidc/credentials/tenant/ci/token", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	var tok transport.OIDCAccessToken
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &tok))
	assert.Equal(t, "at-1", tok.AccessToken, "a tenant credential serves every user of the tenant")

	w = f.serve("acme", "alice", http.MethodDelete, "/api/v1/oidc/credentials/tenant/ci", "")
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	w = f.serve("acme", "alice", http.MethodGet, "/api/v1/oidc/credentials/tenant/ci", "")
	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}

// TestOIDCCredentialREST_PersonalCredential proves the path's scope and the
// owner query parameter reach the service: a personal credential serves its
// owner and is refused to another user of the tenant.
func TestOIDCCredentialREST_PersonalCredential(t *testing.T) {
	f := newOIDCCredentialRESTFixture(t)
	w := f.serve("acme", "alice", http.MethodPost, "/api/v1/oidc/credentials", createBody(t, "user", "mine", oidccredentialtest.Tokens("at-alice")))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	w = f.serve("acme", "alice", http.MethodPost, "/api/v1/oidc/credentials/user/mine/token", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "at-alice")

	w = f.serve("acme", "bob", http.MethodPost, "/api/v1/oidc/credentials/user/mine/token?owner=alice", "")
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
}

// TestOIDCCredentialREST_MapsErrors proves each refusal reaches the wire
// with the status apierrors.OIDCCredentialClassOf's class maps to.
func TestOIDCCredentialREST_MapsErrors(t *testing.T) {
	f := newOIDCCredentialRESTFixture(t)
	require.Equal(t, http.StatusCreated, f.serve("acme", "alice", http.MethodPost, "/api/v1/oidc/credentials", createBody(t, "tenant", "ci", oidccredentialtest.Tokens("at"))).Code)
	require.Equal(t, http.StatusCreated, f.serve("acme", "alice", http.MethodPost, "/api/v1/oidc/credentials", createBody(t, "tenant", "pending", nil)).Code)

	tests := []struct {
		name, method, path, body string
		status                   int
	}{
		{"malformed create", http.MethodPost, "/api/v1/oidc/credentials", "{", http.StatusBadRequest},
		{"no issuer", http.MethodPost, "/api/v1/oidc/credentials", `{"scope":"tenant","name":"x","config":{}}`, http.StatusBadRequest},
		{"invalid scope", http.MethodGet, "/api/v1/oidc/credentials/galaxy/ci", "", http.StatusBadRequest},
		{"duplicate", http.MethodPost, "/api/v1/oidc/credentials", createBody(t, "tenant", "ci", nil), http.StatusConflict},
		{"unknown credential", http.MethodGet, "/api/v1/oidc/credentials/tenant/missing", "", http.StatusNotFound},
		{"unknown delete", http.MethodDelete, "/api/v1/oidc/credentials/tenant/missing", "", http.StatusNotFound},
		{"malformed import", http.MethodPost, "/api/v1/oidc/credentials/tenant/ci/import", "{", http.StatusBadRequest},
		{"empty import", http.MethodPost, "/api/v1/oidc/credentials/tenant/ci/import", `{"tokens":{}}`, http.StatusBadRequest},
		{"another tenant", http.MethodGet, "/api/v1/oidc/credentials?tenant_id=globex", "", http.StatusForbidden},
		{"no login", http.MethodPost, "/api/v1/oidc/credentials/tenant/pending/token", "", http.StatusConflict},
		{"not refreshable", http.MethodPost, "/api/v1/oidc/credentials/tenant/ci/refresh", "", http.StatusConflict},
		{"device login without endpoints", http.MethodPost, "/api/v1/oidc/credentials/tenant/ci/device", "", http.StatusBadRequest},
		{"no device login", http.MethodPost, "/api/v1/oidc/credentials/tenant/ci/device/poll", "", http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := f.serve("acme", "alice", tt.method, tt.path, tt.body)
			assert.Equal(t, tt.status, w.Code, w.Body.String())
		})
	}
}

// followerBarriers serves credential barriers of a node that lost the shard
// leadership once notLeader is set.
type followerBarriers struct {
	credential.Barriers
	notLeader atomic.Bool
}

func (b *followerBarriers) Barrier(tenantID string) (credential.Backend, error) {
	inner, err := b.Barriers.Barrier(tenantID)
	return followerBarrier{Backend: inner, notLeader: &b.notLeader}, err
}

type followerBarrier struct {
	credential.Backend
	notLeader *atomic.Bool
}

func (b followerBarrier) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	if b.notLeader.Load() {
		return false, errNotLeaderTest()
	}
	return b.Backend.CompareAndSwap(ctx, key, expected, next)
}

// TestOIDCCredentialREST_LostTokensAskForANewLogin proves the client whose new
// tokens a follower could not store reads the instruction to log in again and
// nothing about the store; the server's log carries the cause.
func TestOIDCCredentialREST_LostTokensAskForANewLogin(t *testing.T) {
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := map[string]any{"access_token": "at-1", "refresh_token": "rt-1", "token_type": "Bearer", "expires_in": 3600}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			answer = map[string]any{
				"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize", "token_endpoint": idp.URL + "/token",
				"jwks_uri": idp.URL + "/jwks", "device_authorization_endpoint": idp.URL + "/device",
			}
		case "/device":
			answer = map[string]any{
				"device_code": "dev-1", "user_code": "USER-CODE", "verification_uri": idp.URL + "/activate", "expires_in": 600, "interval": 1,
			}
		}
		w.Header().Set("Content-Type", "application/json")
		assert.NoError(t, json.NewEncoder(w).Encode(answer))
	}))
	t.Cleanup(idp.Close)

	registry := barriertest.NewRegistry(t)
	barriertest.RegisterTenant(t, registry, "acme")
	barriers := &followerBarriers{Barriers: credential.RegistryBarriers(registry)}
	var log bytes.Buffer
	svc, err := credential.New(barriers, credential.WithHTTPClient(idp.Client()), credential.WithLogger(slog.New(slog.NewTextHandler(&log, nil))))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, svc.Close()) })
	f := &oidcCredentialRESTFixture{t: t, svc: &xkms.XKMSService{}}
	f.svc.SetOIDCCredentialService(svc)

	expires := time.Now().Add(time.Hour)
	for route, tokens := range map[string]*transport.OIDCCredentialTokens{
		"refresh":     {AccessToken: "at-0", RefreshToken: "rt-0", ExpiresAt: &expires},
		"device/poll": nil,
	} {
		t.Run(route, func(t *testing.T) {
			barriers.notLeader.Store(false)
			log.Reset()
			name := strings.ReplaceAll(route, "/", "-")
			body, err := json.Marshal(transport.OIDCCredentialCreateRequest{
				OIDCCredentialRef: transport.OIDCCredentialRef{Scope: "tenant", Name: name},
				Config:            transport.OIDCCredentialConfig{Issuer: idp.URL, ClientID: "client-1", Scopes: []string{"openid", "offline_access"}},
				Tokens:            tokens,
			})
			require.NoError(t, err)
			rec := f.serve("acme", "alice", http.MethodPost, "/api/v1/oidc/credentials", string(body))
			require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
			path := "/api/v1/oidc/credentials/tenant/" + name + "/"
			if tokens == nil {
				rec = f.serve("acme", "alice", http.MethodPost, path+"device", "")
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			}

			barriers.notLeader.Store(true)
			rec = f.serve("acme", "alice", http.MethodPost, path+route, "")
			assert.Equal(t, http.StatusConflict, rec.Code)
			assertNoLeaderNamed(t, rec)
			assert.Contains(t, rec.Body.String(), "log in again")
			assert.NotContains(t, rec.Body.String(), "leader")
			assert.Contains(t, log.String(), errNotLeaderTest().Error())
		})
	}
}

// oidcTenantDirectory is a tenant directory holding the one tenant "shared",
// which keeps its data on the system barrier.
type oidcTenantDirectory struct {
	qrdbsdk.ServiceTenantServicer
}

func (oidcTenantDirectory) GetTenant(_ context.Context, tenantID string) (*qrdbsdk.ServiceTenantInfo, error) {
	if tenantID != "shared" {
		return nil, qrdbsdk.ErrTenantMissing
	}
	return &qrdbsdk.ServiceTenantInfo{ID: tenantID, IsolationType: qrdbsdk.TenantIsolationPrefix, Status: qrdbsdk.TenantStatusActive}, nil
}

// TestOIDCCredentialREST_TenantWithoutABarrier proves a tenant that exists
// without a barrier of its own is a conflict that names it, and a tenant the
// directory does not hold is not found.
func TestOIDCCredentialREST_TenantWithoutABarrier(t *testing.T) {
	f := newOIDCCredentialRESTFixture(t)
	f.svc.SetTenantService(oidcTenantDirectory{})

	w := f.serve("shared", "alice", http.MethodGet, "/api/v1/oidc/credentials/tenant/ci", "")
	assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "shared")

	w = f.serve("ghost", "alice", http.MethodGet, "/api/v1/oidc/credentials/tenant/ci", "")
	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}

// TestOIDCCredentialREST_WithoutTheService proves every route answers 503
// on a server whose XKMSService composes no credential service.
func TestOIDCCredentialREST_WithoutTheService(t *testing.T) {
	f := &oidcCredentialRESTFixture{t: t, svc: &xkms.XKMSService{}}
	for _, spec := range Routes() {
		if spec.Resource != auth.ResourceOIDCCredentials {
			continue
		}
		t.Run(spec.Method+" "+spec.Pattern, func(t *testing.T) {
			path := strings.NewReplacer("{scope}", "tenant", "{name}", "ci").Replace(spec.Pattern)
			body := ""
			if spec.Method == http.MethodPost {
				body = `{"scope":"tenant","name":"ci","tokens":{"access_token":"at"}}`
			}
			w := f.serve("acme", "alice", spec.Method, path, body)
			assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
		})
	}
}

// TestRespondOIDCCredential_WithholdsAnUnclassifiedError proves an error
// the OIDC credential classification does not know is a 500 whose text is
// withheld.
func TestRespondOIDCCredential_WithholdsAnUnclassifiedError(t *testing.T) {
	w := httptest.NewRecorder()
	respondOIDCCredential[*transport.OIDCCredential](w, nil, errors.New("secret internal detail"), http.StatusOK)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.NotContains(t, w.Body.String(), "secret internal detail")
}
