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

package rest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newBindRouteServer builds a server whose authenticator rejects everything,
// so the single-pass authentication semantics are observable.
func newBindRouteServer(t *testing.T) *Server {
	t.Helper()
	s, err := NewServer(&Config{
		Authenticator: rejectingAuthenticator{},
		Backends:      map[string]xkms.Backend{"test": newMockKeyStore()},
		Logger:        testLogger(),
	})
	require.NoError(t, err)
	return s
}

// findRoute returns the first table route matching method+pattern.
func findRoute(t *testing.T, method, pattern string) RouteSpec {
	t.Helper()
	for _, spec := range Routes() {
		if spec.Method == method && spec.Pattern == pattern {
			return spec
		}
	}
	t.Fatalf("route %s %s not in table", method, pattern)
	return RouteSpec{}
}

// TestBindRoute_AuthenticationIsUpstream proves the P1 contract: BindRoute
// itself applies NO authentication — go-qrdb's middleware owns it on the
// unified server (its mTLS chain first, then the module's AuthenticateHTTP
// fallback), so the bound handler serves a request whose identity was bound
// upstream and never consults the local authenticator inline.
func TestBindRoute_AuthenticationIsUpstream(t *testing.T) {
	s := newBindRouteServer(t)
	h := s.BindRoute(findRoute(t, "GET", "/api/v1/keys"))

	// Upstream-authenticated: served with the identity from the context.
	req := httptest.NewRequest("GET", "/api/v1/keys", nil)
	req = req.WithContext(auth.WithIdentity(req.Context(), &auth.Identity{
		Subject:  "upstream-user",
		TenantID: "system",
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusUnauthorized, w.Code,
		"upstream-authenticated request must be served")
}

// TestBindRoute_AnswersBeforeWriteTimeout serves a route whose work takes
// longer than the server's WriteTimeout over TLS. Its request context must end
// while the response can still be sent: the client gets an answer, not a
// record it cannot authenticate (#4159).
func TestBindRoute_AnswersBeforeWriteTimeout(t *testing.T) {
	const writeTimeout = 3 * time.Second
	s := newBindRouteServer(t)
	h := s.BindRoute(RouteSpec{
		Method:  http.MethodPost,
		Pattern: "/api/v1/probe",
		Group:   GroupRoot,
		Handler: func(*Server) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
					writeError(w, r.Context().Err(), http.StatusInternalServerError)
				case <-time.After(writeTimeout * 3 / 2):
					w.WriteHeader(http.StatusOK)
				}
			}
		},
	})

	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			ts := httptest.NewUnstartedServer(h)
			ts.Config.WriteTimeout = writeTimeout
			ts.EnableHTTP2 = proto == "HTTP/2.0"
			ts.StartTLS()
			t.Cleanup(ts.Close)

			resp, err := ts.Client().Post(ts.URL+"/api/v1/probe", "application/json", nil)
			require.NoError(t, err, "the client must be answered within the WriteTimeout")
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, proto, resp.Proto)
			assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		})
	}
}

// TestBindRoute_NoWriteTimeoutNoDeadline proves that a server without a
// WriteTimeout, and a request no http.Server serves, get no deadline.
func TestBindRoute_NoWriteTimeoutNoDeadline(t *testing.T) {
	s := newBindRouteServer(t)
	for name, srv := range map[string]*http.Server{"no server": nil, "no WriteTimeout": {}} {
		t.Run(name, func(t *testing.T) {
			h := s.BindRoute(RouteSpec{
				Method:  http.MethodGet,
				Pattern: "/api/v1/probe",
				Group:   GroupRoot,
				Handler: func(*Server) http.HandlerFunc {
					return func(w http.ResponseWriter, r *http.Request) {
						_, bounded := r.Context().Deadline()
						assert.False(t, bounded)
						w.WriteHeader(http.StatusNoContent)
					}
				},
			})
			req := httptest.NewRequest(http.MethodGet, "/api/v1/probe", nil)
			if srv != nil {
				req = req.WithContext(context.WithValue(req.Context(), http.ServerContextKey, srv))
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			assert.Equal(t, http.StatusNoContent, w.Code)
		})
	}
}

// TestServer_AuthenticateHTTP_FallbackContract proves the module fallback
// seam: the rejecting authenticator fails closed (no identity, an error),
// and a nil authenticator is a typed error rather than an open door.
func TestServer_AuthenticateHTTP_FallbackContract(t *testing.T) {
	s := newBindRouteServer(t)
	id, err := s.AuthenticateHTTP(httptest.NewRequest("GET", "/api/v1/keys", nil))
	assert.Error(t, err, "the rejecting authenticator must fail closed")
	assert.Nil(t, id)

	s.authenticator = nil
	id, err = s.AuthenticateHTTP(httptest.NewRequest("GET", "/api/v1/keys", nil))
	assert.ErrorIs(t, err, ErrAuthenticatorRequired)
	assert.Nil(t, id)
}

// TestBindRoute_PublicRouteSkipsAuthentication proves public routes bind
// without any authentication middleware.
func TestBindRoute_PublicRouteSkipsAuthentication(t *testing.T) {
	s := newBindRouteServer(t)
	h := s.BindRoute(findRoute(t, "GET", "/health"))

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/health", nil))
	assert.Equal(t, http.StatusOK, w.Code)
}
