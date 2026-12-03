package embedded

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// keyDeletionService records the deletion requests the transport forwards.
type keyDeletionService struct {
	*mockService
	scheduled *transport.ScheduleKeyDeletionRequest
	cancelled *transport.KeyManagementRequest
}

func (s *keyDeletionService) ScheduleKeyDeletion(_ context.Context, req *transport.ScheduleKeyDeletionRequest) (*transport.KeyDeletionResponse, error) {
	s.scheduled = req
	return &transport.KeyDeletionResponse{KeyID: req.KeyID, Status: transport.KeyStatusPendingDeletion, DeletionDate: 1700000000}, nil
}

func (s *keyDeletionService) CancelKeyDeletion(_ context.Context, req *transport.KeyManagementRequest) (*transport.KeyDeletionResponse, error) {
	s.cancelled = req
	return &transport.KeyDeletionResponse{KeyID: req.KeyID, Status: transport.KeyStatusDisabled}, nil
}

func TestKeyDeletion_CallsTheService(t *testing.T) {
	svc := &keyDeletionService{mockService: &mockService{}}
	tr, err := New(svc)
	require.NoError(t, err)
	ctx := context.Background()

	schedule := &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer", WindowSeconds: 604800}
	scheduled, err := tr.ScheduleKeyDeletion(ctx, schedule)
	require.NoError(t, err)
	assert.Same(t, schedule, svc.scheduled)
	assert.Equal(t, transport.KeyStatusPendingDeletion, scheduled.Status)
	assert.Equal(t, int64(1700000000), scheduled.DeletionDate)

	cancel := &transport.KeyManagementRequest{Backend: "software", KeyID: "signer"}
	cancelled, err := tr.CancelKeyDeletion(ctx, cancel)
	require.NoError(t, err)
	assert.Same(t, cancel, svc.cancelled)
	assert.Equal(t, transport.KeyStatusDisabled, cancelled.Status)
	assert.Zero(t, cancelled.DeletionDate)
}

func TestKeyDeletion_NotConnected(t *testing.T) {
	tr, err := New(&mockService{})
	require.NoError(t, err)
	require.NoError(t, tr.Close())
	ctx := context.Background()

	_, err = tr.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{KeyID: "signer"})
	assert.ErrorIs(t, err, ErrNotConnected)
	_, err = tr.CancelKeyDeletion(ctx, &transport.KeyManagementRequest{KeyID: "signer"})
	assert.ErrorIs(t, err, ErrNotConnected)
}
