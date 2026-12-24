// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package rest

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
)

// shareRoutes serves the share, unshare and sync routes pkg/api/rest
// registers, decoding each body into the server's own request type and
// answering sync with the server's own response type; a share or unshare of
// deniedID, and every sync while denySync is set, is refused with 403 as the
// server refuses a caller without device:share or device:sync.
type shareRoutes struct {
	mu       sync.Mutex
	shared   map[string]restapi.ShareDeviceRequest
	unshared map[string]restapi.ShareDeviceRequest
	devices  []*devicereg.Device
	deniedID string
	denySync bool
}

func (d *shareRoutes) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	forbidden := func(w http.ResponseWriter, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	record := func(into map[string]restapi.ShareDeviceRequest) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			id := r.PathValue("id")
			if id == d.deniedID {
				forbidden(w, "device:share required")
				return
			}
			var body restapi.ShareDeviceRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			d.mu.Lock()
			into[id] = body
			d.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}
	}
	mux.HandleFunc("POST /api/v1/devices/{id}/share", record(d.shared))
	mux.HandleFunc("POST /api/v1/devices/{id}/unshare", record(d.unshared))
	mux.HandleFunc("GET /api/v1/devices", func(w http.ResponseWriter, _ *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.denySync {
			forbidden(w, "device:sync required")
			return
		}
		devices := d.devices
		if devices == nil {
			devices = []*devicereg.Device{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(restapi.SyncDevicesResponse{Devices: devices})
	})
	return mux
}

func newShareRoutes() *shareRoutes {
	return &shareRoutes{
		shared:   map[string]restapi.ShareDeviceRequest{},
		unshared: map[string]restapi.ShareDeviceRequest{},
		deniedID: "denied",
	}
}

// TestShareDevice_PostsServerBody proves ShareDevice and UnshareDevice post
// the body the server's handlers decode to the device's escaped share and
// unshare routes, refuse an empty ID that names no route, and return the
// server's 403 as an error.
func TestShareDevice_PostsServerBody(t *testing.T) {
	routes := newShareRoutes()
	tr := newDeviceTestTransport(t, routes.handler())
	ctx := context.Background()

	require.NoError(t, tr.ShareDevice(ctx, "phone 1/a", "alice@example.com"))
	require.NoError(t, tr.UnshareDevice(ctx, "phone 1/a", "bob@example.com"))
	routes.mu.Lock()
	assert.Equal(t, map[string]restapi.ShareDeviceRequest{"phone 1/a": {Subject: "alice@example.com"}}, routes.shared)
	assert.Equal(t, map[string]restapi.ShareDeviceRequest{"phone 1/a": {Subject: "bob@example.com"}}, routes.unshared)
	routes.mu.Unlock()

	require.ErrorIs(t, tr.ShareDevice(ctx, "", "alice@example.com"), transport.ErrInvalidRequest)
	require.ErrorIs(t, tr.UnshareDevice(ctx, "", "alice@example.com"), transport.ErrInvalidRequest)

	err := tr.ShareDevice(ctx, "denied", "alice@example.com")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "device:share required")
	err = tr.UnshareDevice(ctx, "denied", "alice@example.com")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "device:share required")
}

// TestSyncDevices_ReadsServerRecords proves SyncDevices reads every field of
// the records the server's SyncDevicesHandler writes, its revocation time and
// its shares, reads an empty list as no devices, and returns the server's
// 403 as an error.
func TestSyncDevices_ReadsServerRecords(t *testing.T) {
	paired := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	revoked := paired.Add(time.Hour)
	shared := paired.Add(time.Minute)
	routes := newShareRoutes()
	routes.devices = []*devicereg.Device{
		{
			ID: "phone-1", Name: "Phone", IdentityKey: []byte{1, 2, 3}, AttestationProtocolVersion: 2,
			PairedAt: paired, PairedBy: "admin",
			Shares: []devicereg.Share{{Subject: "alice@example.com", SharedAt: shared, SharedBy: "admin"}},
		},
		{ID: "phone-2", IdentityKey: []byte{4}, PairedAt: paired, RevokedAt: &revoked},
	}
	tr := newDeviceTestTransport(t, routes.handler())
	ctx := context.Background()

	resp, err := tr.SyncDevices(ctx)
	require.NoError(t, err)
	assert.Equal(t, []transport.DeviceRecord{
		{
			ID: "phone-1", Name: "Phone", IdentityKey: []byte{1, 2, 3}, AttestationProtocolVersion: 2,
			PairedAt: paired, PairedBy: "admin",
			Shares: []transport.DeviceShare{{Subject: "alice@example.com", SharedAt: shared, SharedBy: "admin"}},
		},
		{ID: "phone-2", IdentityKey: []byte{4}, PairedAt: paired, RevokedAt: &revoked},
	}, resp.Devices)

	routes.mu.Lock()
	routes.devices = nil
	routes.mu.Unlock()
	resp, err = tr.SyncDevices(ctx)
	require.NoError(t, err)
	assert.Empty(t, resp.Devices)

	routes.mu.Lock()
	routes.denySync = true
	routes.mu.Unlock()
	_, err = tr.SyncDevices(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "device:sync required")
}
