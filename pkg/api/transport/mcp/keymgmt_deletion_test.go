package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestTransport_ScheduleThenCancelKeyDeletion drives the two deletion calls
// through the MCP client and reads back the deletion date and restored state.
func TestTransport_ScheduleThenCancelKeyDeletion(t *testing.T) {
	const deletionDate = int64(1900000000)
	var seen []string
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		var resp transport.KeyDeletionResponse
		switch req.Method {
		case "xkms.scheduleKeyDeletion":
			var p transport.ScheduleKeyDeletionRequest
			if err := json.Unmarshal(req.Params, &p); err != nil || p.WindowSeconds != 691200 {
				return jsonrpcResponse{ErrorText: "bad schedule params"}
			}
			resp = transport.KeyDeletionResponse{KeyID: p.KeyID, Status: transport.KeyStatusPendingDeletion, DeletionDate: deletionDate}
		case "xkms.cancelKeyDeletion":
			var p transport.KeyManagementRequest
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return jsonrpcResponse{ErrorText: "bad cancel params"}
			}
			resp = transport.KeyDeletionResponse{KeyID: p.KeyID, Status: transport.KeyStatusEnabled}
		default:
			return jsonrpcResponse{Result: json.RawMessage(`{"status":"ok"}`)}
		}
		seen = append(seen, req.Method)
		data, _ := json.Marshal(resp)
		return jsonrpcResponse{Result: data}
	})
	defer cleanup()

	tr := connectToMockServer(t, addr)
	defer tr.Close()
	ctx := context.Background()

	scheduled, err := tr.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer", WindowSeconds: 691200})
	require.NoError(t, err)
	assert.Equal(t, "signer", scheduled.KeyID)
	assert.Equal(t, transport.KeyStatusPendingDeletion, scheduled.Status)
	assert.Equal(t, deletionDate, scheduled.DeletionDate)

	cancelled, err := tr.CancelKeyDeletion(ctx, &transport.KeyManagementRequest{Backend: "software", KeyID: "signer"})
	require.NoError(t, err)
	assert.Equal(t, transport.KeyStatusEnabled, cancelled.Status)
	assert.Zero(t, cancelled.DeletionDate)
	assert.Equal(t, []string{"xkms.scheduleKeyDeletion", "xkms.cancelKeyDeletion"}, seen)

	_, err = tr.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer", WindowSeconds: 1})
	require.Error(t, err)
}

// TestTransport_KeyDeletion_NotConnected refuses both calls before Connect.
func TestTransport_KeyDeletion_NotConnected(t *testing.T) {
	tr, err := New()
	require.NoError(t, err)
	_, err = tr.ScheduleKeyDeletion(context.Background(), &transport.ScheduleKeyDeletionRequest{KeyID: "signer"})
	assert.ErrorIs(t, err, ErrNotConnected)
	_, err = tr.CancelKeyDeletion(context.Background(), &transport.KeyManagementRequest{KeyID: "signer"})
	assert.ErrorIs(t, err, ErrNotConnected)
}
