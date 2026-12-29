// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package rest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// deviceRoutes serves the device routes pkg/api/rest registers, recording
// each body and path ID; a revoke of deniedID is refused with 403 as the
// server refuses a caller without device:revoke.
type deviceRoutes struct {
	mu        sync.Mutex
	pairBody  map[string]any
	pairs     int
	revokedID string
	deniedID  string
}

func (d *deviceRoutes) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /api/v1/devices", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		d.mu.Lock()
		d.pairBody = body
		d.pairs++
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": body["id"]})
	})
	mux.HandleFunc("POST /api/v1/devices/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if id == d.deniedID {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "device:revoke required"})
			return
		}
		d.mu.Lock()
		d.revokedID = id
		d.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// TestPairDevice_PostsServerBody proves PairDevice posts the body the
// server's PairDeviceHandler decodes (its JSON field names) to
// /api/v1/devices and returns the paired ID.
func TestPairDevice_PostsServerBody(t *testing.T) {
	routes := &deviceRoutes{}
	tr := newDeviceTestTransport(t, routes.handler())

	resp, err := tr.PairDevice(context.Background(), &transport.PairDeviceRequest{
		ID: "phone-1", Name: "Phone", IdentityKey: []byte{1, 2, 3}, AttestationProtocolVersion: 2,
	})
	require.NoError(t, err)
	assert.Equal(t, "phone-1", resp.ID)

	routes.mu.Lock()
	defer routes.mu.Unlock()
	assert.Equal(t, map[string]any{
		"id":                           "phone-1",
		"name":                         "Phone",
		"identity_key":                 "AQID",
		"attestation_protocol_version": float64(2),
	}, routes.pairBody)
}

// TestPairDevice_NilRequestRefused proves a nil request never reaches the
// server.
func TestPairDevice_NilRequestRefused(t *testing.T) {
	routes := &deviceRoutes{}
	tr := newDeviceTestTransport(t, routes.handler())

	_, err := tr.PairDevice(context.Background(), nil)
	require.ErrorIs(t, err, transport.ErrInvalidRequest)
	routes.mu.Lock()
	defer routes.mu.Unlock()
	assert.Zero(t, routes.pairs)
}

// TestRevokeDevice_EscapesIDAndSurfacesRefusal proves RevokeDevice posts to
// the device's escaped revoke route, refuses an empty ID that names no route,
// and returns the server's 403 as an error.
func TestRevokeDevice_EscapesIDAndSurfacesRefusal(t *testing.T) {
	routes := &deviceRoutes{deniedID: "denied"}
	tr := newDeviceTestTransport(t, routes.handler())

	require.NoError(t, tr.RevokeDevice(context.Background(), "phone 1/a"))
	routes.mu.Lock()
	assert.Equal(t, "phone 1/a", routes.revokedID)
	routes.mu.Unlock()

	require.ErrorIs(t, tr.RevokeDevice(context.Background(), ""), transport.ErrInvalidRequest)

	err := tr.RevokeDevice(context.Background(), "denied")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "device:revoke required")
}

func newDeviceTestTransport(t *testing.T, h http.Handler) *Transport {
	t.Helper()
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	tr, err := NewWithConfig(&transport.Config{Address: server.URL, TLSEnabled: false})
	require.NoError(t, err)
	require.NoError(t, tr.Connect(context.Background()))
	return tr
}
