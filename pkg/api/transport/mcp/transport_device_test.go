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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// deviceCalls records the params of each call the mock server answered.
type deviceCalls struct {
	mu     sync.Mutex
	params map[string]json.RawMessage
}

func (c *deviceCalls) record(method string, params json.RawMessage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.params[method] = params
}

func (c *deviceCalls) get(method string) (json.RawMessage, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.params[method]
	return p, ok
}

// deviceMCPServer answers device.pair and device.revoke, recording the params
// each call carried; a revoke of deniedID is refused as the server refuses a
// caller without device:revoke.
func deviceMCPServer(t *testing.T, got *deviceCalls, deniedID string) *Transport {
	t.Helper()
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		got.record(req.Method, req.Params)
		switch req.Method {
		case "health":
			d, _ := json.Marshal(map[string]string{"status": "ok"})
			return jsonrpcResponse{Result: d}
		case "device.pair":
			var p xkmsmcp.PairDeviceParams
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return jsonrpcResponse{ErrorText: err.Error(), Envelope: qrdbsdk.MCPCodeInvalidArgument}
			}
			d, _ := json.Marshal(xkmsmcp.DeviceResult{ID: p.ID})
			return jsonrpcResponse{Result: d}
		case "device.revoke":
			var p xkmsmcp.RevokeDeviceParams
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return jsonrpcResponse{ErrorText: err.Error(), Envelope: qrdbsdk.MCPCodeInvalidArgument}
			}
			if p.ID == deniedID {
				return jsonrpcResponse{ErrorText: "device:revoke required", Envelope: qrdbsdk.MCPCodePermissionDenied}
			}
			d, _ := json.Marshal(xkmsmcp.DeviceResult{ID: p.ID})
			return jsonrpcResponse{Result: d}
		}
		return jsonrpcResponse{ErrorText: "unexpected method " + req.Method, Envelope: qrdbsdk.MCPCodeUnimplemented}
	})
	t.Cleanup(cleanup)
	tr := connectToMockServer(t, addr)
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

func mustCall(t *testing.T, got *deviceCalls, method string) json.RawMessage {
	t.Helper()
	p, ok := got.get(method)
	require.True(t, ok, "%s was not called", method)
	return p
}

// TestPairDevice_SendsServerParams proves the client calls device.pair with
// the params the server's handler decodes, and returns the paired ID.
func TestPairDevice_SendsServerParams(t *testing.T) {
	got := &deviceCalls{params: map[string]json.RawMessage{}}
	tr := deviceMCPServer(t, got, "")

	resp, err := tr.PairDevice(context.Background(), &transport.PairDeviceRequest{
		ID: "phone-1", Name: "Phone", IdentityKey: []byte{1, 2, 3}, AttestationProtocolVersion: 2,
	})
	require.NoError(t, err)
	assert.Equal(t, "phone-1", resp.ID)

	var sent xkmsmcp.PairDeviceParams
	require.NoError(t, json.Unmarshal(mustCall(t, got, "device.pair"), &sent))
	assert.Equal(t, xkmsmcp.PairDeviceParams{
		ID: "phone-1", Name: "Phone", IdentityKey: []byte{1, 2, 3}, AttestationProtocolVersion: 2,
	}, sent)
}

// TestPairDevice_NilRequestRefused proves a nil request never reaches the
// server.
func TestPairDevice_NilRequestRefused(t *testing.T) {
	got := &deviceCalls{params: map[string]json.RawMessage{}}
	tr := deviceMCPServer(t, got, "")

	_, err := tr.PairDevice(context.Background(), nil)
	require.ErrorIs(t, err, transport.ErrInvalidRequest)
	_, called := got.get("device.pair")
	assert.False(t, called)
}

// TestRevokeDevice_SendsIDAndSurfacesRefusal proves the client calls
// device.revoke with the device ID, and that the server's permission refusal
// reaches the caller as ErrCodeForbidden.
func TestRevokeDevice_SendsIDAndSurfacesRefusal(t *testing.T) {
	got := &deviceCalls{params: map[string]json.RawMessage{}}
	tr := deviceMCPServer(t, got, "denied")

	require.NoError(t, tr.RevokeDevice(context.Background(), "phone-1"))
	var sent xkmsmcp.RevokeDeviceParams
	require.NoError(t, json.Unmarshal(mustCall(t, got, "device.revoke"), &sent))
	assert.Equal(t, "phone-1", sent.ID)

	err := tr.RevokeDevice(context.Background(), "denied")
	var rpcErr *RPCError
	require.True(t, errors.As(err, &rpcErr), "want *RPCError, got %v", err)
	assert.Equal(t, xkmsmcp.ErrCodeForbidden, rpcErr.Code)
}
