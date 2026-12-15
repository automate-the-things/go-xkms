// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package embedded

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

var errDeviceRevokeDenied = errors.New("device:revoke required")

// deviceService records the device calls the transport forwards; a revoke
// of "denied" is refused as the service refuses a caller without
// device:revoke.
type deviceService struct {
	*mockService
	paired  *transport.PairDeviceRequest
	revoked string
}

func (s *deviceService) PairDevice(_ context.Context, req *transport.PairDeviceRequest) (*transport.PairDeviceResponse, error) {
	s.paired = req
	return &transport.PairDeviceResponse{ID: req.ID}, nil
}

func (s *deviceService) RevokeDevice(_ context.Context, deviceID string) error {
	if deviceID == "denied" {
		return errDeviceRevokeDenied
	}
	s.revoked = deviceID
	return nil
}

func TestDevice_CallsTheService(t *testing.T) {
	svc := &deviceService{mockService: &mockService{}}
	tr, err := New(svc)
	require.NoError(t, err)
	ctx := context.Background()

	req := &transport.PairDeviceRequest{ID: "phone-1", IdentityKey: []byte{1}}
	resp, err := tr.PairDevice(ctx, req)
	require.NoError(t, err)
	assert.Same(t, req, svc.paired)
	assert.Equal(t, "phone-1", resp.ID)

	require.NoError(t, tr.RevokeDevice(ctx, "phone-1"))
	assert.Equal(t, "phone-1", svc.revoked)
	require.ErrorIs(t, tr.RevokeDevice(ctx, "denied"), errDeviceRevokeDenied)
}

func TestDevice_NotConnected(t *testing.T) {
	svc := &deviceService{mockService: &mockService{}}
	tr, err := New(svc)
	require.NoError(t, err)
	require.NoError(t, tr.Close())
	ctx := context.Background()

	_, err = tr.PairDevice(ctx, &transport.PairDeviceRequest{ID: "phone-1"})
	assert.ErrorIs(t, err, ErrNotConnected)
	assert.ErrorIs(t, tr.RevokeDevice(ctx, "phone-1"), ErrNotConnected)
	assert.Nil(t, svc.paired)
	assert.Empty(t, svc.revoked)
}
