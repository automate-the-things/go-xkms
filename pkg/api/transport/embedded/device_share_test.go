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

var errDeviceShareDenied = errors.New("device:share required")

// shareService records the share, unshare and sync calls the transport
// forwards; a share or unshare of "denied" is refused as the service refuses
// a caller without device:share.
type shareService struct {
	*mockService
	shared   [2]string
	unshared [2]string
	syncs    int
	records  *transport.SyncDevicesResponse
}

func (s *shareService) ShareDevice(_ context.Context, deviceID, subject string) error {
	if deviceID == "denied" {
		return errDeviceShareDenied
	}
	s.shared = [2]string{deviceID, subject}
	return nil
}

func (s *shareService) UnshareDevice(_ context.Context, deviceID, subject string) error {
	if deviceID == "denied" {
		return errDeviceShareDenied
	}
	s.unshared = [2]string{deviceID, subject}
	return nil
}

func (s *shareService) SyncDevices(context.Context) (*transport.SyncDevicesResponse, error) {
	s.syncs++
	return s.records, nil
}

func TestDeviceShare_CallsTheService(t *testing.T) {
	records := &transport.SyncDevicesResponse{Devices: []transport.DeviceRecord{{ID: "phone-1"}}}
	svc := &shareService{mockService: &mockService{}, records: records}
	tr, err := New(svc)
	require.NoError(t, err)
	ctx := context.Background()

	require.NoError(t, tr.ShareDevice(ctx, "phone-1", "alice@example.com"))
	assert.Equal(t, [2]string{"phone-1", "alice@example.com"}, svc.shared)
	require.NoError(t, tr.UnshareDevice(ctx, "phone-2", "bob@example.com"))
	assert.Equal(t, [2]string{"phone-2", "bob@example.com"}, svc.unshared)
	require.ErrorIs(t, tr.ShareDevice(ctx, "denied", "alice@example.com"), errDeviceShareDenied)
	require.ErrorIs(t, tr.UnshareDevice(ctx, "denied", "alice@example.com"), errDeviceShareDenied)

	resp, err := tr.SyncDevices(ctx)
	require.NoError(t, err)
	assert.Same(t, records, resp)
	assert.Equal(t, 1, svc.syncs)
}

func TestDeviceShare_NotConnected(t *testing.T) {
	svc := &shareService{mockService: &mockService{}}
	tr, err := New(svc)
	require.NoError(t, err)
	require.NoError(t, tr.Close())
	ctx := context.Background()

	assert.ErrorIs(t, tr.ShareDevice(ctx, "phone-1", "alice@example.com"), ErrNotConnected)
	assert.ErrorIs(t, tr.UnshareDevice(ctx, "phone-1", "alice@example.com"), ErrNotConnected)
	_, err = tr.SyncDevices(ctx)
	assert.ErrorIs(t, err, ErrNotConnected)
	assert.Empty(t, svc.shared)
	assert.Empty(t, svc.unshared)
	assert.Zero(t, svc.syncs)
}
