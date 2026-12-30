package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestTransport_ScheduleThenCancelKeyDeletion drives the two deletion calls
// through the MCP client and reads back the deletion date and restored state.
func TestTransport_ScheduleThenCancelKeyDeletion(t *testing.T) {
	const deletionDate = int64(1900000000)
	var seen []string
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		var resp *pb.KeyDeletionResponse
		switch req.Method {
		case "ScheduleKeyDeletion":
			var p pb.ScheduleKeyDeletionRequest
			if err := protoParams(req, &p); err != nil || p.GetWindowSeconds() != 691200 {
				return jsonrpcResponse{ErrorText: "bad schedule params"}
			}
			resp = &pb.KeyDeletionResponse{KeyId: p.GetKeyId(), Status: pb.KeyStatus_KEY_STATUS_PENDING_DELETION, DeletionDate: deletionDate}
		case "CancelKeyDeletion":
			var p pb.CancelKeyDeletionRequest
			if err := protoParams(req, &p); err != nil {
				return jsonrpcResponse{ErrorText: "bad cancel params"}
			}
			resp = &pb.KeyDeletionResponse{KeyId: p.GetKeyId(), Status: pb.KeyStatus_KEY_STATUS_ENABLED}
		default:
			return jsonrpcResponse{Result: json.RawMessage(`{"status":"ok"}`)}
		}
		seen = append(seen, req.Method)
		return protoResult(resp)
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
	assert.Equal(t, []string{"ScheduleKeyDeletion", "CancelKeyDeletion"}, seen)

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
