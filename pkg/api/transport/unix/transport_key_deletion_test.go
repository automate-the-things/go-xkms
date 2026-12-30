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

package unix

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

const mockDeletionDate = int64(1900000000)

func (m *mockKeystoreServer) ScheduleKeyDeletion(_ context.Context, req *pb.ScheduleKeyDeletionRequest) (*pb.KeyDeletionResponse, error) {
	return &pb.KeyDeletionResponse{
		KeyId:        req.GetKeyId(),
		Status:       pb.KeyStatus_KEY_STATUS_PENDING_DELETION,
		DeletionDate: mockDeletionDate + req.GetWindowSeconds(),
		Timestamp:    1,
	}, nil
}

func (m *mockKeystoreServer) CancelKeyDeletion(_ context.Context, req *pb.CancelKeyDeletionRequest) (*pb.KeyDeletionResponse, error) {
	return &pb.KeyDeletionResponse{
		KeyId:     req.GetKeyId(),
		Status:    pb.KeyStatus_KEY_STATUS_ENABLED,
		Timestamp: 2,
	}, nil
}

// TestKeyDeletion_ReachTheServer schedules and cancels a deletion over the
// unix socket transport and reads the deletion date back.
func TestKeyDeletion_ReachTheServer(t *testing.T) {
	tr, cleanup := newBufconnTransport(t)
	defer cleanup()
	ctx := context.Background()

	scheduled, err := tr.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer", WindowSeconds: 60})
	require.NoError(t, err)
	assert.Equal(t, "signer", scheduled.KeyID)
	assert.Equal(t, transport.KeyStatusPendingDeletion, scheduled.Status)
	assert.Equal(t, mockDeletionDate+60, scheduled.DeletionDate)

	cancelled, err := tr.CancelKeyDeletion(ctx, &transport.KeyManagementRequest{Backend: "software", KeyID: "signer"})
	require.NoError(t, err)
	assert.Equal(t, "signer", cancelled.KeyID)
	assert.Equal(t, transport.KeyStatusEnabled, cancelled.Status)
	assert.Zero(t, cancelled.DeletionDate)
}

// TestKeyDeletion_NotConnected proves both calls refuse before connecting.
func TestKeyDeletion_NotConnected(t *testing.T) {
	tr := newDisconnected(t)
	ctx := context.Background()
	_, err := tr.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{KeyID: "signer"})
	assert.ErrorIs(t, err, ErrNotConnected)
	_, err = tr.CancelKeyDeletion(ctx, &transport.KeyManagementRequest{KeyID: "signer"})
	assert.ErrorIs(t, err, ErrNotConnected)
}
