// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package grpc

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

var (
	grpcPermDeviceShare = auth.ResourceDevice + ":" + auth.ActionShare
	grpcPermDeviceSync  = auth.ResourceDevice + ":" + auth.ActionSync
)

func shareReq(id, subject string) *pb.ShareDeviceRequest {
	return &pb.ShareDeviceRequest{Id: id, Subject: subject}
}

func unshareReq(id, subject string) *pb.UnshareDeviceRequest {
	return &pb.UnshareDeviceRequest{Id: id, Subject: subject}
}

// TestDeviceRPCs_ShareUnshareSync holds that a caller granted device:share
// and device:sync shares its own tenant's device, reads the record with the
// share back through SyncDevices, and withdraws it; the sync carries the
// caller's tenant's records only, a revoked one with its revocation time.
func TestDeviceRPCs_ShareUnshareSync(t *testing.T) {
	s, reg := newDeviceGRPC(t, true, grpcPermDeviceShare, grpcPermDeviceSync)
	ctx := context.Background()
	pairedAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	require.NoError(t, reg.Pair(ctx, "initech", &devicereg.Device{
		ID: "phone-1", Name: "phone", IdentityKey: []byte{0x30, 1}, AttestationProtocolVersion: 2,
		PairedAt: pairedAt, PairedBy: "owner@initech",
	}))
	require.NoError(t, reg.Pair(ctx, "initech", &devicereg.Device{ID: "phone-2", IdentityKey: []byte{2}}))
	revokedAt := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	require.NoError(t, reg.Revoke(ctx, "initech", "phone-2", revokedAt))
	require.NoError(t, reg.Pair(ctx, "globex", &devicereg.Device{ID: "phone-9", IdentityKey: []byte{9}}))

	resp, err := s.ShareDevice(platformScopeCtx("initech"), shareReq("phone-1", "bob"))
	require.NoError(t, err)
	assert.Equal(t, "phone-1", resp.GetId())
	assert.Equal(t, "bob", resp.GetSubject())
	got, err := reg.Get(ctx, "initech", "phone-1")
	require.NoError(t, err)
	require.Len(t, got.Shares, 1)
	assert.Equal(t, "bob", got.Shares[0].Subject)
	assert.Equal(t, "admin@initech", got.Shares[0].SharedBy, "the service stamps the caller")

	sync, err := s.SyncDevices(platformScopeCtx("initech"), &pb.SyncDevicesRequest{})
	require.NoError(t, err)
	require.Len(t, sync.GetDevices(), 2, "the caller's tenant's records only, active and revoked")
	first, second := sync.GetDevices()[0], sync.GetDevices()[1]
	assert.Equal(t, "phone-1", first.GetId())
	assert.Equal(t, "phone", first.GetName())
	assert.Equal(t, []byte{0x30, 1}, first.GetIdentityKey())
	assert.Equal(t, int64(2), first.GetAttestationProtocolVersion())
	assert.True(t, pairedAt.Equal(first.GetPairedAt().AsTime()))
	assert.Equal(t, "owner@initech", first.GetPairedBy())
	assert.Nil(t, first.GetRevokedAt(), "an active device carries no revocation time")
	require.Len(t, first.GetShares(), 1)
	assert.Equal(t, "bob", first.GetShares()[0].GetSubject())
	assert.Equal(t, "admin@initech", first.GetShares()[0].GetSharedBy())
	assert.True(t, got.Shares[0].SharedAt.Equal(first.GetShares()[0].GetSharedAt().AsTime()))
	assert.Equal(t, "phone-2", second.GetId())
	require.NotNil(t, second.GetRevokedAt())
	assert.True(t, revokedAt.Equal(second.GetRevokedAt().AsTime()))

	un, err := s.UnshareDevice(platformScopeCtx("initech"), unshareReq("phone-1", "bob"))
	require.NoError(t, err)
	assert.Equal(t, "phone-1", un.GetId())
	assert.Equal(t, "bob", un.GetSubject())
	got, err = reg.Get(ctx, "initech", "phone-1")
	require.NoError(t, err)
	assert.Empty(t, got.Shares)
}

// TestDeviceRPCs_ShareServiceRefusalIsPermissionDenied holds that the
// service's own device:share and device:sync refusals are PermissionDenied,
// not Internal, and change nothing: a device:pair and device:revoke holder
// can neither share nor sync.
func TestDeviceRPCs_ShareServiceRefusalIsPermissionDenied(t *testing.T) {
	s, reg := newDeviceGRPC(t, true, grpcPermDevicePair, grpcPermDeviceRevoke)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, "initech", &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
	require.NoError(t, reg.Share(ctx, "initech", "phone-1", devicereg.Share{Subject: "carol", SharedAt: time.Now()}))

	_, err := s.ShareDevice(platformScopeCtx("initech"), shareReq("phone-1", "bob"))
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	_, err = s.UnshareDevice(platformScopeCtx("initech"), unshareReq("phone-1", "carol"))
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	_, err = s.SyncDevices(platformScopeCtx("initech"), &pb.SyncDevicesRequest{})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)

	got, err := reg.Get(ctx, "initech", "phone-1")
	require.NoError(t, err)
	require.Len(t, got.Shares, 1, "refused share and unshare change nothing")
	assert.Equal(t, "carol", got.Shares[0].Subject)
}

// TestDeviceRPCs_ShareRefusedWithoutEnabledAuthorizer holds that with no
// Authorizer on the service, share, unshare and sync are PermissionDenied,
// never allowed as a disabled-RBAC request is elsewhere.
func TestDeviceRPCs_ShareRefusedWithoutEnabledAuthorizer(t *testing.T) {
	reg, err := devicereg.NewRegistry(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, "initech", &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
	svc := &xkms.XKMSService{}
	svc.SetDeviceRegistry(reg)
	s := NewService(nil, nil, svc)

	_, err = s.ShareDevice(platformScopeCtx("initech"), shareReq("phone-1", "bob"))
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	_, err = s.UnshareDevice(platformScopeCtx("initech"), unshareReq("phone-1", "bob"))
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	_, err = s.SyncDevices(platformScopeCtx("initech"), &pb.SyncDevicesRequest{})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)

	got, err := reg.Get(ctx, "initech", "phone-1")
	require.NoError(t, err)
	assert.Empty(t, got.Shares)
}

// TestDeviceRPCs_ShareTransportGateRefuses holds that the RPC's own
// device:share and device:sync gate refuses a caller without the grant
// before the service is reached.
func TestDeviceRPCs_ShareTransportGateRefuses(t *testing.T) {
	inner, reg := newDeviceGRPC(t, true, grpcPermDeviceShare, grpcPermDeviceSync)
	s := NewService(auth.NewAuthorizer(grpcDeviceGrants{}), nil, inner.xkmsService)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, "initech", &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))

	_, err := s.ShareDevice(platformScopeCtx("initech"), shareReq("phone-1", "bob"))
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	_, err = s.UnshareDevice(platformScopeCtx("initech"), unshareReq("phone-1", "bob"))
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	_, err = s.SyncDevices(platformScopeCtx("initech"), &pb.SyncDevicesRequest{})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	got, err := reg.Get(ctx, "initech", "phone-1")
	require.NoError(t, err)
	assert.Empty(t, got.Shares)
}

// TestDeviceRPCs_ShareMapErrors drives each share refusal to its code;
// another tenant's device is not found and stays unshared.
func TestDeviceRPCs_ShareMapErrors(t *testing.T) {
	s, reg := newDeviceGRPC(t, true, grpcPermDeviceShare)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, "initech", &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
	require.NoError(t, reg.Pair(ctx, "initech", &devicereg.Device{ID: "phone-2", IdentityKey: []byte{2}}))
	require.NoError(t, reg.Revoke(ctx, "initech", "phone-2", time.Now()))

	share := func(tenant, id, subject string) error {
		_, err := s.ShareDevice(platformScopeCtx(tenant), shareReq(id, subject))
		return err
	}
	unshare := func(tenant, id, subject string) error {
		_, err := s.UnshareDevice(platformScopeCtx(tenant), unshareReq(id, subject))
		return err
	}
	tests := []struct {
		name string
		err  error
		code codes.Code
	}{
		{"revoked device", share("initech", "phone-2", "bob"), codes.FailedPrecondition},
		{"empty subject", share("initech", "phone-1", ""), codes.InvalidArgument},
		{"control character in subject", share("initech", "phone-1", "bob\n"), codes.InvalidArgument},
		{"empty unshare subject", unshare("initech", "phone-1", ""), codes.InvalidArgument},
		{"invalid id", share("initech", "a/b", "bob"), codes.InvalidArgument},
		{"unknown device", share("initech", "phone-9", "bob"), codes.NotFound},
		{"unshare of an unknown device", unshare("initech", "phone-9", "bob"), codes.NotFound},
		{"another tenant's device", share("globex", "phone-1", "bob"), codes.NotFound},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.code, status.Code(tt.err), "%s: %v", tt.name, tt.err)
	}
	got, err := reg.Get(ctx, "initech", "phone-1")
	require.NoError(t, err)
	assert.Empty(t, got.Shares, "another tenant's share leaves the device unshared")
}

// TestDeviceRPCs_ShareUnavailable holds that a server with no device
// registry, or no service, answers share, unshare and sync with Unavailable.
func TestDeviceRPCs_ShareUnavailable(t *testing.T) {
	s, _ := newDeviceGRPC(t, false, grpcPermDeviceShare, grpcPermDeviceSync)
	bare := NewService(nil, nil, nil)
	for _, svc := range []*Service{s, bare} {
		_, err := svc.ShareDevice(platformScopeCtx("initech"), shareReq("phone-1", "bob"))
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		_, err = svc.UnshareDevice(platformScopeCtx("initech"), unshareReq("phone-1", "bob"))
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		_, err = svc.SyncDevices(platformScopeCtx("initech"), &pb.SyncDevicesRequest{})
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	}
}
