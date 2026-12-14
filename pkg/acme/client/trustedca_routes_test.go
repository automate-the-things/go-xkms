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

package client

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/server/handlers"
)

// routeOnlyService answers every route mountTrustedCAACMERoutes mounts with
// 200; any other RestServicer method is unused.
type routeOnlyService struct{ handlers.RestServicer }

func (routeOnlyService) ok(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

func (s routeOnlyService) DirectoryHandler(w http.ResponseWriter, r *http.Request)     { s.ok(w, r) }
func (s routeOnlyService) NewNonceHandler(w http.ResponseWriter, r *http.Request)      { s.ok(w, r) }
func (s routeOnlyService) NewAccountHandler(w http.ResponseWriter, r *http.Request)    { s.ok(w, r) }
func (s routeOnlyService) AccountHandler(w http.ResponseWriter, r *http.Request)       { s.ok(w, r) }
func (s routeOnlyService) NewOrderHandler(w http.ResponseWriter, r *http.Request)      { s.ok(w, r) }
func (s routeOnlyService) OrderHandler(w http.ResponseWriter, r *http.Request)         { s.ok(w, r) }
func (s routeOnlyService) OrderFinalizeHandler(w http.ResponseWriter, r *http.Request) { s.ok(w, r) }
func (s routeOnlyService) AuthorizationHandler(w http.ResponseWriter, r *http.Request) { s.ok(w, r) }
func (s routeOnlyService) ChallengeHandler(w http.ResponseWriter, r *http.Request)     { s.ok(w, r) }
func (s routeOnlyService) CertificateHandler(w http.ResponseWriter, r *http.Request)   { s.ok(w, r) }
func (s routeOnlyService) RenewalInfoHandler(w http.ResponseWriter, r *http.Request)   { s.ok(w, r) }
func (s routeOnlyService) RevokeCertHandler(w http.ResponseWriter, r *http.Request)    { s.ok(w, r) }
func (s routeOnlyService) KeyChangeHandler(w http.ResponseWriter, r *http.Request)     { s.ok(w, r) }
func (s routeOnlyService) OrdersListHandler(w http.ResponseWriter, r *http.Request)    { s.ok(w, r) }
func (s routeOnlyService) CABundleHandler(w http.ResponseWriter, r *http.Request)      { s.ok(w, r) }

// The standalone TrustedCA holds no device configuration store, so it
// does not mount the order's device-configuration resource: a request for
// it is the router's 404, never the no-configuration problem that would
// send a configured device to endorse-01.
func TestMountTrustedCAACMERoutes_NoDeviceConfigurationRoute(t *testing.T) {
	router := mux.NewRouter()
	mountTrustedCAACMERoutes(router.PathPrefix("/acme").Subrouter(), routeOnlyService{})

	var paths []string
	require.NoError(t, router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		if tpl, err := route.GetPathTemplate(); err == nil {
			paths = append(paths, tpl)
		}
		return nil
	}))
	assert.Contains(t, paths, "/acme/order/{id}/finalize")
	for _, p := range paths {
		assert.False(t, strings.HasSuffix(p, "/device-configuration"), "mounted %s", p)
	}

	finalize := httptest.NewRecorder()
	router.ServeHTTP(finalize, httptest.NewRequest(http.MethodPost, "/acme/order/1/finalize", nil))
	assert.Equal(t, http.StatusOK, finalize.Code)

	download := httptest.NewRecorder()
	router.ServeHTTP(download, httptest.NewRequest(http.MethodPost, "/acme/order/1/device-configuration", nil))
	assert.Equal(t, http.StatusNotFound, download.Code)
	assert.NotEqual(t, "application/problem+json", download.Header().Get("Content-Type"))
}
