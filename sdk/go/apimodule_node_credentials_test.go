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

package xkms

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/nodecreds"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestServiceModule_BarrierCredentialsThroughSDK composes the barrier
// credential strategy with node credentials using sdk/go names only.
func TestServiceModule_BarrierCredentialsThroughSDK(t *testing.T) {
	svc := hostdeps.NewService(t)
	cfg := &config.Config{Datastore: config.DatastoreConfig{Engine: "memory", Path: t.TempDir()}}
	ds, err := datastore.Open(context.Background(), cfg, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ds.Close()) })
	client := ds.Client()
	registry := hostdeps.NewBarrierRegistry(t)

	var node ServiceModuleNodeCredentials = nodecreds.FromBarrier(t, registry.SystemBarrier())
	var resolveNode ServiceModuleNodeCredentialsResolver = func() ServiceModuleNodeCredentials { return node }
	var resolveRegistry ServiceModuleBarrierRegistryResolver = func() *qrdbsdk.BarrierRegistry { return registry }

	module, err := NewServiceModule(func() *pkgxkms.XKMSService { return svc },
		WithServiceModuleQRDBClient(func() *qrdbsdk.Client { return client }),
		WithServiceModuleBarrierRegistry(resolveRegistry),
		WithServiceModuleCredentialStrategy("barrier"),
		WithServiceModuleNodeCredentials(resolveNode),
	)
	require.NoError(t, err)

	var handler http.HandlerFunc
	registrar := qrdbserver.NewModuleHTTPRegistrar(chi.NewRouter(),
		func(method, pattern string, _ qrdbsdk.Permission, h http.HandlerFunc) {
			if method == http.MethodGet && pattern == "/api/v1/credentials/strategy" {
				handler = h
			}
		},
		func(string, string, http.HandlerFunc) {},
		func(string, string, http.HandlerFunc) {})
	module.RegisterHTTP(registrar)
	require.NotNil(t, handler)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/credentials/strategy", nil)
	req = req.WithContext(auth.WithIdentity(req.Context(),
		&auth.Identity{Subject: "admin", TenantID: qrdbsdk.SystemTenantID, Roles: []string{"admin"}}))
	w := httptest.NewRecorder()
	handler(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "barrier")

	stores := module.HostStores()
	require.NotNil(t, stores)
	for _, reason := range stores.Disabled {
		var disabled *ServiceModuleFeatureDisabledError
		require.True(t, errors.As(reason, &disabled), "untyped reason: %v", reason)
		assert.NotEqual(t, ServiceModuleFeatureCredentials, disabled.Feature, disabled.Missing)
	}
}
