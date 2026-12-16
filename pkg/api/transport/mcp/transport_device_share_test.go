// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
)

// shareMCPServer answers device.share, device.unshare and device.sync the
// way pkg/api/mcp does, decoding params into the server's own types and
// answering sync with the server's own result; a share or unshare of
// "denied", and every sync while denySync is set, is refused with the
// permission-denied envelope.
type shareMCPServer struct {
	mu       sync.Mutex
	devices  []*devicereg.Device
	denySync bool
}

func (m *shareMCPServer) start(t *testing.T, got *deviceCalls) *Transport {
	t.Helper()
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		got.record(req.Method, req.Params)
		switch req.Method {
		case "health":
			d, _ := json.Marshal(map[string]string{"status": "ok"})
			return jsonrpcResponse{Result: d}
		case "device.share", "device.unshare":
			var p xkmsmcp.ShareDeviceParams
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return jsonrpcResponse{ErrorText: err.Error(), Envelope: qrdbsdk.MCPCodeInvalidArgument}
			}
			if p.ID == "denied" {
				return jsonrpcResponse{ErrorText: "device:share required", Envelope: qrdbsdk.MCPCodePermissionDenied}
			}
			d, _ := json.Marshal(xkmsmcp.ShareDeviceResult(p))
			return jsonrpcResponse{Result: d}
		case "device.sync":
			var p xkmsmcp.SyncDevicesParams
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return jsonrpcResponse{ErrorText: err.Error(), Envelope: qrdbsdk.MCPCodeInvalidArgument}
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.denySync {
				return jsonrpcResponse{ErrorText: "device:sync required", Envelope: qrdbsdk.MCPCodePermissionDenied}
			}
			devices := m.devices
			if devices == nil {
				devices = []*devicereg.Device{}
			}
			d, _ := json.Marshal(xkmsmcp.SyncDevicesResult{Devices: devices})
			return jsonrpcResponse{Result: d}
		}
		return jsonrpcResponse{ErrorText: "unexpected method " + req.Method, Envelope: qrdbsdk.MCPCodeUnimplemented}
	})
	t.Cleanup(cleanup)
	tr := connectToMockServer(t, addr)
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// TestShareDevice_SendsServerParams proves ShareDevice and UnshareDevice send
// the params the server's handlers decode, and surface its permission-denied
// refusal as a forbidden *RPCError.
func TestShareDevice_SendsServerParams(t *testing.T) {
	got := &deviceCalls{params: map[string]json.RawMessage{}}
	tr := (&shareMCPServer{}).start(t, got)
	ctx := context.Background()

	require.NoError(t, tr.ShareDevice(ctx, "phone-1", "alice@example.com"))
	var sent xkmsmcp.ShareDeviceParams
	require.NoError(t, json.Unmarshal(mustCall(t, got, "device.share"), &sent))
	assert.Equal(t, xkmsmcp.ShareDeviceParams{ID: "phone-1", Subject: "alice@example.com"}, sent)

	require.NoError(t, tr.UnshareDevice(ctx, "phone-2", "bob@example.com"))
	sent = xkmsmcp.ShareDeviceParams{}
	require.NoError(t, json.Unmarshal(mustCall(t, got, "device.unshare"), &sent))
	assert.Equal(t, xkmsmcp.ShareDeviceParams{ID: "phone-2", Subject: "bob@example.com"}, sent)

	for _, call := range []func(context.Context, string, string) error{tr.ShareDevice, tr.UnshareDevice} {
		err := call(ctx, "denied", "alice@example.com")
		var rpcErr *RPCError
		require.True(t, errors.As(err, &rpcErr), "want *RPCError, got %v", err)
		assert.Equal(t, xkmsmcp.ErrCodeForbidden, rpcErr.Code)
	}
}

// TestSyncDevices_ReadsServerResult proves SyncDevices reads every field of
// the records the server's device.sync handler returns, reads an empty list
// as no devices, and surfaces its permission-denied refusal.
func TestSyncDevices_ReadsServerResult(t *testing.T) {
	paired := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	revoked := paired.Add(time.Hour)
	shared := paired.Add(time.Minute)
	srv := &shareMCPServer{devices: []*devicereg.Device{
		{
			ID: "phone-1", Name: "Phone", IdentityKey: []byte{1, 2, 3}, AttestationProtocolVersion: 2,
			PairedAt: paired, PairedBy: "admin",
			Shares: []devicereg.Share{{Subject: "alice@example.com", SharedAt: shared, SharedBy: "admin"}},
		},
		{ID: "phone-2", IdentityKey: []byte{4}, PairedAt: paired, RevokedAt: &revoked},
	}}
	got := &deviceCalls{params: map[string]json.RawMessage{}}
	tr := srv.start(t, got)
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

	srv.mu.Lock()
	srv.devices = nil
	srv.mu.Unlock()
	resp, err = tr.SyncDevices(ctx)
	require.NoError(t, err)
	assert.Empty(t, resp.Devices)

	srv.mu.Lock()
	srv.denySync = true
	srv.mu.Unlock()
	_, err = tr.SyncDevices(ctx)
	var rpcErr *RPCError
	require.True(t, errors.As(err, &rpcErr), "want *RPCError, got %v", err)
	assert.Equal(t, xkmsmcp.ErrCodeForbidden, rpcErr.Code)
}
