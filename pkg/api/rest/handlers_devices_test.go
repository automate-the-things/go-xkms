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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// deviceGrantRBAC grants exactly its permissions and refuses every other one
// with go-qrdb's typed denial.
type deviceGrantRBAC map[string]bool

func (g deviceGrantRBAC) Authorize(_ context.Context, _ *qrdbtransport.Identity, resource, action string) error {
	if g[resource+":"+action] {
		return nil
	}
	return &qrdbsdk.PermissionDeniedError{Resource: resource, Action: action}
}

func (deviceGrantRBAC) ListPermissions(context.Context, *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (deviceGrantRBAC) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

var (
	restPermDevicePair   = auth.ResourceDevice + ":" + auth.ActionPair
	restPermDeviceRevoke = auth.ResourceDevice + ":" + auth.ActionRevoke
)

// deviceRouter routes the device handlers as routes.go does, over a service
// whose Authorizer grants exactly perms and whose registry is wired (nil
// registry when withRegistry is false).
func deviceRouter(t *testing.T, withRegistry bool, perms ...string) (http.Handler, *devicereg.Registry) {
	t.Helper()
	h, svc := crossTenantHandlerContext(t)
	grants := deviceGrantRBAC{}
	for _, p := range perms {
		grants[p] = true
	}
	svc.SetAuthorizer(auth.NewAuthorizer(grants))
	t.Cleanup(func() { svc.SetAuthorizer(nil) })
	var reg *devicereg.Registry
	if withRegistry {
		var err error
		reg, err = devicereg.NewRegistry(testutil.NewMemoryDAOFactory())
		require.NoError(t, err)
	}
	svc.SetDeviceRegistry(reg)
	t.Cleanup(func() { svc.SetDeviceRegistry(nil) })

	r := chi.NewRouter()
	r.Post("/api/v1/devices", h.PairDeviceHandler)
	r.Post("/api/v1/devices/{id}/revoke", h.RevokeDeviceHandler)
	r.Post("/api/v1/devices/{id}/share", h.ShareDeviceHandler)
	r.Post("/api/v1/devices/{id}/unshare", h.UnshareDeviceHandler)
	r.Get("/api/v1/devices", h.SyncDevicesHandler)
	return r, reg
}

func pairBody(id string) PairDeviceRequest {
	return PairDeviceRequest{ID: id, Name: "phone", IdentityKey: []byte{0x30, 0x01, 0x02}}
}

func serveDevice(t *testing.T, router http.Handler, path string, body interface{}, tenant string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	router.ServeHTTP(w, tenantIdentityRequest(t, http.MethodPost, path, body, tenant))
	return w
}

// TestDeviceHandlers_PairRevoke holds that a caller granted device:pair and
// device:revoke pairs a device into its own tenant and revokes it.
func TestDeviceHandlers_PairRevoke(t *testing.T) {
	router, reg := deviceRouter(t, true, restPermDevicePair, restPermDeviceRevoke)
	ctx := context.Background()

	w := serveDevice(t, router, "/api/v1/devices", pairBody("phone-1"), crossTenantA)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var resp PairDeviceResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, "phone-1", resp.ID)

	got, err := reg.Get(ctx, crossTenantA, "phone-1")
	require.NoError(t, err)
	assert.Equal(t, "svc", got.PairedBy, "the service stamps the caller")
	assert.True(t, got.Active())
	_, err = reg.Get(ctx, crossTenantB, "phone-1")
	assert.ErrorIs(t, err, devicereg.ErrDeviceNotFound, "the pair lands in the caller's tenant only")

	w = serveDevice(t, router, "/api/v1/devices/phone-1/revoke", nil, crossTenantA)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	got, err = reg.Get(ctx, crossTenantA, "phone-1")
	require.NoError(t, err)
	assert.False(t, got.Active())
}

// TestDeviceHandlers_DeniedIsForbidden holds that the service's own
// device:pair and device:revoke refusals answer 403, not 500, and change
// nothing.
func TestDeviceHandlers_DeniedIsForbidden(t *testing.T) {
	router, reg := deviceRouter(t, true)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, crossTenantA, &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))

	w := serveDevice(t, router, "/api/v1/devices", pairBody("phone-2"), crossTenantA)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	_, err := reg.Get(ctx, crossTenantA, "phone-2")
	assert.ErrorIs(t, err, devicereg.ErrDeviceNotFound, "a refused pair records nothing")

	w = serveDevice(t, router, "/api/v1/devices/phone-1/revoke", nil, crossTenantA)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	active, err := reg.IsActive(ctx, crossTenantA, "phone-1")
	require.NoError(t, err)
	assert.True(t, active, "a refused revoke leaves the device active")
}

// TestDeviceHandlers_OtherTenantRefused holds that a tenant B caller holding
// device:revoke cannot revoke tenant A's device: B's registry has no such
// device, so the call is not found and A's device stays active.
func TestDeviceHandlers_OtherTenantRefused(t *testing.T) {
	router, reg := deviceRouter(t, true, restPermDeviceRevoke)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, crossTenantA, &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))

	w := serveDevice(t, router, "/api/v1/devices/phone-1/revoke", nil, crossTenantB)
	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	active, err := reg.IsActive(ctx, crossTenantA, "phone-1")
	require.NoError(t, err)
	assert.True(t, active)
}

// TestDeviceHandlers_ErrorStatuses drives each refusal the handlers map.
func TestDeviceHandlers_ErrorStatuses(t *testing.T) {
	router, reg := deviceRouter(t, true, restPermDevicePair, restPermDeviceRevoke)
	require.NoError(t, reg.Pair(context.Background(), crossTenantA, &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))

	tests := []struct {
		name string
		path string
		body interface{}
		want int
	}{
		{"duplicate pair", "/api/v1/devices", pairBody("phone-1"), http.StatusConflict},
		{"invalid id", "/api/v1/devices", pairBody("a/b"), http.StatusBadRequest},
		{"no identity key", "/api/v1/devices", PairDeviceRequest{ID: "phone-3"}, http.StatusBadRequest},
		{"unknown device", "/api/v1/devices/phone-9/revoke", nil, http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := serveDevice(t, router, tc.path, tc.body, crossTenantA)
			assert.Equal(t, tc.want, w.Code, w.Body.String())
		})
	}

	t.Run("malformed body", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/devices", bytes.NewBufferString("{"))
		req = req.WithContext(auth.WithIdentity(req.Context(), &auth.Identity{Subject: "svc", TenantID: crossTenantA}))
		router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	})
}

// TestDeviceHandlers_NoRegistry holds that a server with no device registry
// answers 503 to a granted caller.
func TestDeviceHandlers_NoRegistry(t *testing.T) {
	router, _ := deviceRouter(t, false, restPermDevicePair, restPermDeviceRevoke)
	w := serveDevice(t, router, "/api/v1/devices", pairBody("phone-1"), crossTenantA)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	w = serveDevice(t, router, "/api/v1/devices/phone-1/revoke", nil, crossTenantA)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
}

// TestDeviceHandlers_NoService holds that handlers with no service answer
// 503.
func TestDeviceHandlers_NoService(t *testing.T) {
	h := &HandlerContext{}
	w := httptest.NewRecorder()
	h.PairDeviceHandler(w, httptest.NewRequest(http.MethodPost, "/api/v1/devices", bytes.NewBufferString("{}")))
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	w = httptest.NewRecorder()
	h.RevokeDeviceHandler(w, httptest.NewRequest(http.MethodPost, "/api/v1/devices/x/revoke", nil))
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
}
