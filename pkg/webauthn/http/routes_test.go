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

package http

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestService(t *testing.T) *webauthn.Service {
	stores := webauthntest.NewStores(t)
	svc, err := webauthn.NewService(webauthn.ServiceParams{
		Config: &webauthn.Config{
			RPID:                    "example.com",
			RPDisplayName:           "Example",
			RPOrigins:               []string{"https://example.com"},
			AllowPublicRegistration: openRegistration(),
		},
		UserStore:       stores.Users,
		SessionStore:    webauthn.NewMemorySessionStore(),
		CredentialStore: stores.Credentials,
	})
	require.NoError(t, err)
	return svc
}

func TestMountChi(t *testing.T) {
	svc := newTestService(t)
	h := NewHandler(svc)

	r := chi.NewRouter()
	r.Route("/api/v1/webauthn", func(r chi.Router) {
		MountChi(r, h)
	})

	tests := []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPost, "/api/v1/webauthn/registration/begin", `{"email":"test@example.com"}`, http.StatusOK},
		{http.MethodPost, "/api/v1/webauthn/registration/finish", "{}", http.StatusBadRequest},
		// Deleted with go-xkms#1296; the session-only add-passkey route is
		// never part of the public mount.
		{http.MethodGet, "/api/v1/webauthn/registration/status", "", http.StatusNotFound},
		{http.MethodPost, "/api/v1/webauthn/credentials/begin", "", http.StatusNotFound},
		{http.MethodPost, "/api/v1/webauthn/login/begin", "{}", http.StatusOK},
		{http.MethodPost, "/api/v1/webauthn/login/finish", "{}", http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			var body *strings.Reader
			if tt.body != "" {
				body = strings.NewReader(tt.body)
			} else {
				body = strings.NewReader("")
			}
			req := httptest.NewRequest(tt.method, tt.path, body)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			assert.Equal(t, tt.want, rec.Code)
		})
	}
}

// TestMountMux mounts the ceremony routes on a real gorilla/mux router: the
// mount helper must accept *mux.Router itself, register each ceremony path
// for POST only, and dispatch to the handler.
// recordingMuxRouter is a router adapter that satisfies MuxRouter, as a
// caller wrapping its own router does.
type recordingMuxRouter struct {
	routes []*recordingMuxRoute
}

type recordingMuxRoute struct {
	path    string
	methods []string
}

func (r *recordingMuxRouter) HandleFunc(path string, _ func(http.ResponseWriter, *http.Request)) MuxRoute {
	route := &recordingMuxRoute{path: path}
	r.routes = append(r.routes, route)
	return route
}

func (r *recordingMuxRoute) Methods(methods ...string) MuxRoute {
	r.methods = append(r.methods, methods...)
	return r
}

// MountMux keeps accepting a MuxRouter adapter and registers exactly the
// four public ceremony routes.
func TestMountMux_Adapter(t *testing.T) {
	h := NewHandler(newTestService(t))
	var router MuxRouter = &recordingMuxRouter{}
	MountMux(router, h)

	got := router.(*recordingMuxRouter).routes
	want := h.Routes()
	require.Len(t, got, len(want))
	for i, route := range want {
		assert.Equal(t, route.Path, got[i].path)
		assert.Equal(t, []string{route.Method}, got[i].methods)
	}
}

func TestMountGorillaMux(t *testing.T) {
	svc := newTestService(t)
	h := NewHandler(svc)

	r := mux.NewRouter()
	MountGorillaMux(r.PathPrefix("/api/v1/webauthn").Subrouter(), h)

	expectedRoutes := []string{
		"/api/v1/webauthn/registration/begin",
		"/api/v1/webauthn/registration/finish",
		"/api/v1/webauthn/login/begin",
		"/api/v1/webauthn/login/finish",
	}
	for _, path := range expectedRoutes {
		var match mux.RouteMatch
		post := httptest.NewRequest(http.MethodPost, path, nil)
		assert.True(t, r.Match(post, &match), "POST %s should match", path)
		assert.NoError(t, match.MatchErr, "POST %s", path)

		get := httptest.NewRequest(http.MethodGet, path, nil)
		match = mux.RouteMatch{}
		matched := r.Match(get, &match)
		assert.False(t, matched && match.MatchErr == nil, "GET %s should not dispatch", path)
	}

	// The mounted set is exactly the four public ceremony routes: walk
	// every route the router holds, not just the ones expected.
	var registered []string
	require.NoError(t, r.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		path, err := route.GetPathTemplate()
		if err != nil {
			return err
		}
		methods, err := route.GetMethods()
		if err != nil {
			// The PathPrefix subrouter route carries no methods.
			return nil
		}
		registered = append(registered, strings.Join(methods, ",")+" "+path)
		return nil
	}))
	want := make([]string, 0, len(expectedRoutes))
	for _, path := range expectedRoutes {
		want = append(want, http.MethodPost+" "+path)
	}
	assert.ElementsMatch(t, want, registered)

	// The authenticated-only add-credential route is not mounted.
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/credentials/begin", strings.NewReader("{}")))
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// A POST reaches the handler: an empty body is a client error, not 404/405.
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/registration/begin", strings.NewReader("{}")))
	assert.NotEqual(t, http.StatusNotFound, rec.Code)
	assert.NotEqual(t, http.StatusMethodNotAllowed, rec.Code)
}

func TestMountStdlib(t *testing.T) {
	svc := newTestService(t)
	h := NewHandler(svc)

	mux := http.NewServeMux()
	MountStdlib(mux, "/api/v1/webauthn", h)

	tests := []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPost, "/api/v1/webauthn/registration/begin", `{"email":"test@example.com"}`, http.StatusOK},
		{http.MethodPost, "/api/v1/webauthn/registration/finish", "{}", http.StatusBadRequest},
		// Deleted with go-xkms#1296; the session-only add-passkey route is
		// never part of the public mount.
		{http.MethodGet, "/api/v1/webauthn/registration/status", "", http.StatusNotFound},
		{http.MethodPost, "/api/v1/webauthn/credentials/begin", "", http.StatusNotFound},
		{http.MethodPost, "/api/v1/webauthn/login/begin", "{}", http.StatusOK},
		{http.MethodPost, "/api/v1/webauthn/login/finish", "{}", http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			var body *strings.Reader
			if tt.body != "" {
				body = strings.NewReader(tt.body)
			} else {
				body = strings.NewReader("")
			}
			req := httptest.NewRequest(tt.method, tt.path, body)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			assert.Equal(t, tt.want, rec.Code)
		})
	}
}

func TestHandler_Routes(t *testing.T) {
	svc := newTestService(t)
	h := NewHandler(svc)

	routes := h.Routes()

	assert.Len(t, routes, 4)

	expectedRoutes := map[string]string{
		"/registration/begin":  "POST",
		"/registration/finish": "POST",
		"/login/begin":         "POST",
		"/login/finish":        "POST",
	}

	for _, route := range routes {
		expectedMethod, ok := expectedRoutes[route.Path]
		assert.True(t, ok, "unexpected route path: %s", route.Path)
		assert.Equal(t, expectedMethod, route.Method)
		assert.NotNil(t, route.Handler)
	}
}

func TestHandler_HandlerFunc(t *testing.T) {
	svc := newTestService(t)
	h := NewHandler(svc)

	handlerFunc := h.HandlerFunc()

	tests := []struct {
		path   string
		method string
		body   string
		want   int
	}{
		{"/registration/begin", http.MethodPost, `{"email":"test@example.com"}`, http.StatusOK},
		{"/registration/finish", http.MethodPost, "{}", http.StatusBadRequest},
		{"/registration/status", http.MethodGet, "", http.StatusNotFound},
		{"/credentials/begin", http.MethodPost, "", http.StatusNotFound},
		{"/login/begin", http.MethodPost, "{}", http.StatusOK},
		{"/login/finish", http.MethodPost, "{}", http.StatusBadRequest},
		{"/unknown", http.MethodGet, "", http.StatusNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			var body *strings.Reader
			if tt.body != "" {
				body = strings.NewReader(tt.body)
			} else {
				body = strings.NewReader("")
			}
			req := httptest.NewRequest(tt.method, tt.path, body)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handlerFunc(rec, req)
			assert.Equal(t, tt.want, rec.Code)
		})
	}
}

func TestHandler_HandlerFunc_WithStripPrefix(t *testing.T) {
	svc := newTestService(t)
	h := NewHandler(svc)

	mux := http.NewServeMux()
	mux.Handle("/api/v1/webauthn/", http.StripPrefix("/api/v1/webauthn", h.HandlerFunc()))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/registration/begin",
		strings.NewReader(`{"email":"test@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
}
