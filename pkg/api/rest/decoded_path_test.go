// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package rest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// newDecodedPathTestServer builds a minimal host server serving the full
// route table behind the global middleware.
func newDecodedPathTestServer(t *testing.T) http.Handler {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"test": xkmsmocks.NewMockKeyStore()},
		DefaultBackend: "test",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	srv, err := NewHostServer(context.Background(), &HostConfig{XKMSService: svc})
	require.NoError(t, err)
	return srv.Handler()
}

// An escaped path is routed by its decoded form, the path every handler
// and middleware reads, not by its escaped form (go-xkms#3295).
func TestServer_RoutesOnTheDecodedPath(t *testing.T) {
	h := newDecodedPathTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/health/%6Cive", nil)
	require.Equal(t, "/health/live", req.URL.Path)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
}

// A path whose decoding changes its segments never reaches a route: an
// encoded "/" in front of the authenticated /api/v1 mount is refused, not
// routed around the mount's authentication (go-xkms#3295).
func TestServer_RefusesAnEncodedSegmentSeparator(t *testing.T) {
	h := newDecodedPathTestServer(t)

	for _, target := range []string{
		"/api%2Fv1/keys",
		"/api%2fv1/keys",
		"/api/v1/keys%2F..%2Fx",
		"/health/%2E%2E/health",
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		assert.Equal(t, http.StatusBadRequest, w.Code, "%s: body %s", target, w.Body.String())
	}
}

// Behind DecodedPathMiddleware an encoded "/" cannot carry a request to a
// route other than the one its decoded path names: the router and the
// handler see the same path.
func TestDecodedPathMiddleware_EncodedSeparatorCannotReachAnotherRoute(t *testing.T) {
	r := chi.NewRouter()
	r.Use(DecodedPathMiddleware)
	reached := ""
	r.Get("/files/{name}", func(w http.ResponseWriter, req *http.Request) {
		reached = "file:" + chi.URLParam(req, "name")
	})
	r.Get("/files/{name}/meta", func(w http.ResponseWriter, req *http.Request) {
		reached = "meta:" + chi.URLParam(req, "name")
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/files/a%2Fmeta", nil))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Empty(t, reached, "an encoded separator reached %q", reached)

	reached = ""
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/files/%61%62", nil))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "file:ab", reached)
}
