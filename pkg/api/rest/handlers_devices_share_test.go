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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

var (
	restPermDeviceShare = auth.ResourceDevice + ":" + auth.ActionShare
	restPermDeviceSync  = auth.ResourceDevice + ":" + auth.ActionSync
)

// syncDevices serves GET /api/v1/devices as tenant's caller.
func syncDevices(t *testing.T, router http.Handler, tenant string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	router.ServeHTTP(w, tenantIdentityRequest(t, http.MethodGet, "/api/v1/devices", nil, tenant))
	return w
}

// TestDeviceHandlers_ShareUnshareSync holds that a caller granted
// device:share and device:sync shares its own tenant's device, reads the
// record with the share back through GET /api/v1/devices, and withdraws
// it; the sync carries the caller's tenant's records only.
func TestDeviceHandlers_ShareUnshareSync(t *testing.T) {
	router, reg := deviceRouter(t, true, restPermDeviceShare, restPermDeviceSync)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, crossTenantA, &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
	require.NoError(t, reg.Pair(ctx, crossTenantA, &devicereg.Device{ID: "phone-2", IdentityKey: []byte{2}}))
	revokedAt := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	require.NoError(t, reg.Revoke(ctx, crossTenantA, "phone-2", revokedAt))
	require.NoError(t, reg.Pair(ctx, crossTenantB, &devicereg.Device{ID: "phone-9", IdentityKey: []byte{9}}))

	w := serveDevice(t, router, "/api/v1/devices/phone-1/share", ShareDeviceRequest{Subject: "bob"}, crossTenantA)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	got, err := reg.Get(ctx, crossTenantA, "phone-1")
	require.NoError(t, err)
	require.Len(t, got.Shares, 1)
	assert.Equal(t, "bob", got.Shares[0].Subject)
	assert.Equal(t, "svc", got.Shares[0].SharedBy, "the service stamps the caller")

	w = syncDevices(t, router, crossTenantA)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp SyncDevicesResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Len(t, resp.Devices, 2, "the caller's tenant's records only, active and revoked")
	assert.Equal(t, "phone-1", resp.Devices[0].ID)
	require.Len(t, resp.Devices[0].Shares, 1)
	assert.Equal(t, "bob", resp.Devices[0].Shares[0].Subject)
	assert.Nil(t, resp.Devices[0].RevokedAt)
	assert.Equal(t, "phone-2", resp.Devices[1].ID)
	require.NotNil(t, resp.Devices[1].RevokedAt)
	assert.True(t, revokedAt.Equal(*resp.Devices[1].RevokedAt))

	w = serveDevice(t, router, "/api/v1/devices/phone-1/unshare", ShareDeviceRequest{Subject: "bob"}, crossTenantA)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	got, err = reg.Get(ctx, crossTenantA, "phone-1")
	require.NoError(t, err)
	assert.Empty(t, got.Shares)
}

// TestDeviceHandlers_SyncEmptyIsAList holds that a tenant with no device
// syncs an empty list, not null.
func TestDeviceHandlers_SyncEmptyIsAList(t *testing.T) {
	router, _ := deviceRouter(t, true, restPermDeviceSync)
	w := syncDevices(t, router, crossTenantA)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.JSONEq(t, `{"devices":[]}`, w.Body.String())
}

// TestDeviceHandlers_ShareDeniedIsForbidden holds that the service's own
// device:share and device:sync refusals answer 403, not 500, and change
// nothing: a device:pair and device:revoke holder can neither share nor
// sync.
func TestDeviceHandlers_ShareDeniedIsForbidden(t *testing.T) {
	router, reg := deviceRouter(t, true, restPermDevicePair, restPermDeviceRevoke)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, crossTenantA, &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
	require.NoError(t, reg.Share(ctx, crossTenantA, "phone-1", devicereg.Share{Subject: "carol", SharedAt: time.Now()}))

	w := serveDevice(t, router, "/api/v1/devices/phone-1/share", ShareDeviceRequest{Subject: "bob"}, crossTenantA)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	w = serveDevice(t, router, "/api/v1/devices/phone-1/unshare", ShareDeviceRequest{Subject: "carol"}, crossTenantA)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	w = syncDevices(t, router, crossTenantA)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	got, err := reg.Get(ctx, crossTenantA, "phone-1")
	require.NoError(t, err)
	require.Len(t, got.Shares, 1, "refused share and unshare change nothing")
	assert.Equal(t, "carol", got.Shares[0].Subject)
}

// TestDeviceHandlers_ShareRefusedWithoutEnabledAuthorizer holds that with no
// Authorizer on the service, share, unshare and sync answer 403, never
// allowed as a disabled-RBAC request is elsewhere.
func TestDeviceHandlers_ShareRefusedWithoutEnabledAuthorizer(t *testing.T) {
	reg, err := devicereg.NewRegistry(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, crossTenantA, &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
	svc := &xkms.XKMSService{}
	svc.SetDeviceRegistry(reg)
	h := &HandlerContext{xkmsService: svc}
	r := chi.NewRouter()
	r.Post("/api/v1/devices/{id}/share", h.ShareDeviceHandler)
	r.Post("/api/v1/devices/{id}/unshare", h.UnshareDeviceHandler)
	r.Get("/api/v1/devices", h.SyncDevicesHandler)

	w := serveDevice(t, r, "/api/v1/devices/phone-1/share", ShareDeviceRequest{Subject: "bob"}, crossTenantA)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	w = serveDevice(t, r, "/api/v1/devices/phone-1/unshare", ShareDeviceRequest{Subject: "bob"}, crossTenantA)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	w = syncDevices(t, r, crossTenantA)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	got, err := reg.Get(ctx, crossTenantA, "phone-1")
	require.NoError(t, err)
	assert.Empty(t, got.Shares)
}

// TestDeviceHandlers_ShareOtherTenantRefused holds that a tenant B caller
// holding device:share cannot share tenant A's device: B's registry has no
// such device, so the call is not found and A's device stays unshared.
func TestDeviceHandlers_ShareOtherTenantRefused(t *testing.T) {
	router, reg := deviceRouter(t, true, restPermDeviceShare)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, crossTenantA, &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))

	w := serveDevice(t, router, "/api/v1/devices/phone-1/share", ShareDeviceRequest{Subject: "bob"}, crossTenantB)
	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	got, err := reg.Get(ctx, crossTenantA, "phone-1")
	require.NoError(t, err)
	assert.Empty(t, got.Shares)
}

// TestDeviceHandlers_ShareErrorStatuses drives each share refusal the
// handlers map.
func TestDeviceHandlers_ShareErrorStatuses(t *testing.T) {
	router, reg := deviceRouter(t, true, restPermDeviceShare)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, crossTenantA, &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
	require.NoError(t, reg.Pair(ctx, crossTenantA, &devicereg.Device{ID: "phone-2", IdentityKey: []byte{2}}))
	require.NoError(t, reg.Revoke(ctx, crossTenantA, "phone-2", time.Now()))

	tests := []struct {
		name string
		path string
		body interface{}
		want int
	}{
		{"revoked device", "/api/v1/devices/phone-2/share", ShareDeviceRequest{Subject: "bob"}, http.StatusConflict},
		{"empty subject", "/api/v1/devices/phone-1/share", ShareDeviceRequest{}, http.StatusBadRequest},
		{"control character in subject", "/api/v1/devices/phone-1/share", ShareDeviceRequest{Subject: "bob\n"}, http.StatusBadRequest},
		{"empty unshare subject", "/api/v1/devices/phone-1/unshare", ShareDeviceRequest{}, http.StatusBadRequest},
		{"unknown device", "/api/v1/devices/phone-9/share", ShareDeviceRequest{Subject: "bob"}, http.StatusNotFound},
		{"unshare of an unknown device", "/api/v1/devices/phone-9/unshare", ShareDeviceRequest{Subject: "bob"}, http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := serveDevice(t, router, tc.path, tc.body, crossTenantA)
			assert.Equal(t, tc.want, w.Code, w.Body.String())
		})
	}

	for _, path := range []string{"/api/v1/devices/phone-1/share", "/api/v1/devices/phone-1/unshare"} {
		t.Run("malformed body "+path, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString("{"))
			req = req.WithContext(auth.WithIdentity(req.Context(), &auth.Identity{Subject: "svc", TenantID: crossTenantA}))
			router.ServeHTTP(w, req)
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		})
	}
	got, err := reg.Get(ctx, crossTenantA, "phone-1")
	require.NoError(t, err)
	assert.Empty(t, got.Shares, "refused shares record nothing")
}

// TestDeviceHandlers_ShareNoRegistry holds that a server with no device
// registry answers share, unshare and sync with 503 to a granted caller.
func TestDeviceHandlers_ShareNoRegistry(t *testing.T) {
	router, _ := deviceRouter(t, false, restPermDeviceShare, restPermDeviceSync)
	w := serveDevice(t, router, "/api/v1/devices/phone-1/share", ShareDeviceRequest{Subject: "bob"}, crossTenantA)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	w = serveDevice(t, router, "/api/v1/devices/phone-1/unshare", ShareDeviceRequest{Subject: "bob"}, crossTenantA)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	w = syncDevices(t, router, crossTenantA)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
}

// TestDeviceHandlers_ShareNoService holds that the share, unshare and sync
// handlers with no service answer 503.
func TestDeviceHandlers_ShareNoService(t *testing.T) {
	h := &HandlerContext{}
	w := httptest.NewRecorder()
	h.ShareDeviceHandler(w, httptest.NewRequest(http.MethodPost, "/api/v1/devices/x/share", bytes.NewBufferString("{}")))
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	w = httptest.NewRecorder()
	h.UnshareDeviceHandler(w, httptest.NewRequest(http.MethodPost, "/api/v1/devices/x/unshare", bytes.NewBufferString("{}")))
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	w = httptest.NewRecorder()
	h.SyncDevicesHandler(w, httptest.NewRequest(http.MethodGet, "/api/v1/devices", nil))
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
}
