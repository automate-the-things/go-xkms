// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package grpc

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// shareKeystoreServer answers ShareDevice, UnshareDevice and SyncDevices,
// recording each request; a share or unshare of deniedID, and every sync
// while denySync is set, is refused with PermissionDenied as the server
// refuses a caller without device:share or device:sync.
type shareKeystoreServer struct {
	pb.UnimplementedKeystoreServiceServer
	mu       sync.Mutex
	share    *pb.ShareDeviceRequest
	unshare  *pb.UnshareDeviceRequest
	syncs    int
	records  []*pb.DeviceRecord
	deniedID string
	denySync bool
}

func (s *shareKeystoreServer) ShareDevice(_ context.Context, req *pb.ShareDeviceRequest) (*pb.ShareDeviceResponse, error) {
	if req.GetId() == s.deniedID {
		return nil, status.Error(codes.PermissionDenied, "device:share required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.share = req
	return &pb.ShareDeviceResponse{Id: req.GetId(), Subject: req.GetSubject()}, nil
}

func (s *shareKeystoreServer) UnshareDevice(_ context.Context, req *pb.UnshareDeviceRequest) (*pb.UnshareDeviceResponse, error) {
	if req.GetId() == s.deniedID {
		return nil, status.Error(codes.PermissionDenied, "device:share required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unshare = req
	return &pb.UnshareDeviceResponse{Id: req.GetId(), Subject: req.GetSubject()}, nil
}

func (s *shareKeystoreServer) SyncDevices(_ context.Context, _ *pb.SyncDevicesRequest) (*pb.SyncDevicesResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.denySync {
		return nil, status.Error(codes.PermissionDenied, "device:sync required")
	}
	s.syncs++
	return &pb.SyncDevicesResponse{Devices: s.records}, nil
}

// TestShareDevice_SendsIDAndSubject proves ShareDevice and UnshareDevice
// name the device and the subject to KeystoreService.ShareDevice and
// UnshareDevice, keep the server's PermissionDenied code on their error, and
// report ErrNotConnected without a client.
func TestShareDevice_SendsIDAndSubject(t *testing.T) {
	srv := &shareKeystoreServer{deniedID: "denied"}
	tr := newDeviceBufconnTransport(t, srv)
	ctx := context.Background()

	require.NoError(t, tr.ShareDevice(ctx, "phone-1", "alice@example.com"))
	require.NoError(t, tr.UnshareDevice(ctx, "phone-1", "bob@example.com"))
	srv.mu.Lock()
	assert.True(t, proto.Equal(&pb.ShareDeviceRequest{Id: "phone-1", Subject: "alice@example.com"}, srv.share), "server got %v", srv.share)
	assert.True(t, proto.Equal(&pb.UnshareDeviceRequest{Id: "phone-1", Subject: "bob@example.com"}, srv.unshare), "server got %v", srv.unshare)
	srv.mu.Unlock()

	err := tr.ShareDevice(ctx, "denied", "alice@example.com")
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	err = tr.UnshareDevice(ctx, "denied", "alice@example.com")
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	require.ErrorIs(t, (&Transport{}).ShareDevice(ctx, "phone-1", "alice@example.com"), ErrNotConnected)
	require.ErrorIs(t, (&Transport{}).UnshareDevice(ctx, "phone-1", "alice@example.com"), ErrNotConnected)
}

// TestSyncDevices_ReadsEveryRecordField proves SyncDevices carries every
// field of each gRPC device record, its revocation time and its shares, onto
// the transport record, leaves RevokedAt nil for an active device, and keeps
// the server's PermissionDenied code on its error.
func TestSyncDevices_ReadsEveryRecordField(t *testing.T) {
	paired := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	revoked := paired.Add(time.Hour)
	shared := paired.Add(time.Minute)
	srv := &shareKeystoreServer{records: []*pb.DeviceRecord{
		{
			Id: "phone-1", Name: "Phone", IdentityKey: []byte{1, 2, 3}, AttestationProtocolVersion: 2,
			PairedAt: timestamppb.New(paired), PairedBy: "admin",
			Shares: []*pb.DeviceShare{{Subject: "alice@example.com", SharedAt: timestamppb.New(shared), SharedBy: "admin"}},
		},
		{Id: "phone-2", IdentityKey: []byte{4}, PairedAt: timestamppb.New(paired), RevokedAt: timestamppb.New(revoked)},
	}}
	tr := newDeviceBufconnTransport(t, srv)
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
	srv.records = nil
	srv.mu.Unlock()
	resp, err = tr.SyncDevices(ctx)
	require.NoError(t, err)
	assert.NotNil(t, resp.Devices)
	assert.Empty(t, resp.Devices)

	srv.mu.Lock()
	srv.denySync = true
	srv.mu.Unlock()
	_, err = tr.SyncDevices(ctx)
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	_, err = (&Transport{}).SyncDevices(ctx)
	require.ErrorIs(t, err, ErrNotConnected)
}
