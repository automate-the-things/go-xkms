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

package grpc

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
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

// grpcDeviceGrants grants exactly its permissions and refuses every other
// one with go-qrdb's typed denial.
type grpcDeviceGrants map[string]bool

func (g grpcDeviceGrants) Authorize(_ context.Context, _ *qrdbtransport.Identity, resource, action string) error {
	if g[resource+":"+action] {
		return nil
	}
	return &qrdbsdk.PermissionDeniedError{Resource: resource, Action: action}
}

func (grpcDeviceGrants) ListPermissions(context.Context, *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (grpcDeviceGrants) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

var (
	grpcPermDevicePair   = auth.ResourceDevice + ":" + auth.ActionPair
	grpcPermDeviceRevoke = auth.ResourceDevice + ":" + auth.ActionRevoke
)

// newDeviceGRPC returns a Service with no transport gate over an
// XKMSService whose own Authorizer grants exactly perms, so the service's
// refusal is what the RPC reports; its registry is wired unless
// withRegistry is false.
func newDeviceGRPC(t *testing.T, withRegistry bool, perms ...string) (*Service, *devicereg.Registry) {
	t.Helper()
	grants := grpcDeviceGrants{}
	for _, p := range perms {
		grants[p] = true
	}
	svc := &xkms.XKMSService{}
	svc.SetAuthorizer(auth.NewAuthorizer(grants))
	var reg *devicereg.Registry
	if withRegistry {
		var err error
		reg, err = devicereg.NewRegistry(testutil.NewMemoryDAOFactory())
		require.NoError(t, err)
		svc.SetDeviceRegistry(reg)
	}
	return NewService(nil, nil, svc), reg
}

func pairDeviceReq(id string) *pb.PairDeviceRequest {
	return &pb.PairDeviceRequest{Id: id, Name: "phone", IdentityKey: []byte{0x30, 0x01, 0x02}, AttestationProtocolVersion: 2}
}

// TestDeviceRPCs_PairRevoke holds that a caller granted device:pair and
// device:revoke pairs a device into its own tenant and revokes it.
func TestDeviceRPCs_PairRevoke(t *testing.T) {
	s, reg := newDeviceGRPC(t, true, grpcPermDevicePair, grpcPermDeviceRevoke)
	ctx := context.Background()

	resp, err := s.PairDevice(platformScopeCtx("initech"), pairDeviceReq("phone-1"))
	require.NoError(t, err)
	assert.Equal(t, "phone-1", resp.GetId())
	got, err := reg.Get(ctx, "initech", "phone-1")
	require.NoError(t, err)
	assert.Equal(t, []byte{0x30, 0x01, 0x02}, got.IdentityKey)
	assert.Equal(t, 2, got.AttestationProtocolVersion)
	assert.Equal(t, "admin@initech", got.PairedBy)
	_, err = reg.Get(ctx, "globex", "phone-1")
	assert.ErrorIs(t, err, devicereg.ErrDeviceNotFound, "the pair lands in the caller's tenant only")

	rev, err := s.RevokeDevice(platformScopeCtx("initech"), &pb.RevokeDeviceRequest{Id: "phone-1"})
	require.NoError(t, err)
	assert.Equal(t, "phone-1", rev.GetId())
	active, err := reg.IsActive(ctx, "initech", "phone-1")
	require.NoError(t, err)
	assert.False(t, active)
}

// TestDeviceRPCs_ServiceRefusalIsPermissionDenied holds that the service's
// own device:pair and device:revoke refusals are PermissionDenied, not
// Internal, and change nothing.
func TestDeviceRPCs_ServiceRefusalIsPermissionDenied(t *testing.T) {
	s, reg := newDeviceGRPC(t, true)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, "initech", &devicereg.Device{ID: "phone-2", IdentityKey: []byte{1}}))

	_, err := s.PairDevice(platformScopeCtx("initech"), pairDeviceReq("phone-1"))
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	_, err = reg.Get(ctx, "initech", "phone-1")
	assert.ErrorIs(t, err, devicereg.ErrDeviceNotFound, "a refused pair records nothing")

	_, err = s.RevokeDevice(platformScopeCtx("initech"), &pb.RevokeDeviceRequest{Id: "phone-2"})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	active, err := reg.IsActive(ctx, "initech", "phone-2")
	require.NoError(t, err)
	assert.True(t, active, "a refused revoke leaves the device active")
}

// TestDeviceRPCs_TransportGateRefuses holds that the RPC's own device:*
// gate refuses a caller without the grant before the service is reached.
func TestDeviceRPCs_TransportGateRefuses(t *testing.T) {
	inner, reg := newDeviceGRPC(t, true, grpcPermDevicePair, grpcPermDeviceRevoke)
	s := NewService(auth.NewAuthorizer(grpcDeviceGrants{}), nil, inner.xkmsService)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, "initech", &devicereg.Device{ID: "phone-2", IdentityKey: []byte{1}}))

	_, err := s.PairDevice(platformScopeCtx("initech"), pairDeviceReq("phone-1"))
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	_, err = s.RevokeDevice(platformScopeCtx("initech"), &pb.RevokeDeviceRequest{Id: "phone-2"})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	active, err := reg.IsActive(ctx, "initech", "phone-2")
	require.NoError(t, err)
	assert.True(t, active)
}

// TestDeviceRPCs_MapErrors drives each registry refusal to its code; another
// tenant's device is not found and stays active.
func TestDeviceRPCs_MapErrors(t *testing.T) {
	s, reg := newDeviceGRPC(t, true, grpcPermDevicePair, grpcPermDeviceRevoke)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, "initech", &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))

	pair := func(tenant string, req *pb.PairDeviceRequest) error {
		_, err := s.PairDevice(platformScopeCtx(tenant), req)
		return err
	}
	revoke := func(tenant, id string) error {
		_, err := s.RevokeDevice(platformScopeCtx(tenant), &pb.RevokeDeviceRequest{Id: id})
		return err
	}
	tests := []struct {
		name string
		err  error
		code codes.Code
	}{
		{"duplicate pair", pair("initech", pairDeviceReq("phone-1")), codes.AlreadyExists},
		{"invalid id", pair("initech", pairDeviceReq("a/b")), codes.InvalidArgument},
		{"no identity key", pair("initech", &pb.PairDeviceRequest{Id: "phone-3"}), codes.InvalidArgument},
		{"unknown device", revoke("initech", "phone-9"), codes.NotFound},
		{"another tenant's device", revoke("globex", "phone-1"), codes.NotFound},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.code, status.Code(tt.err), "%s: %v", tt.name, tt.err)
	}
	active, err := reg.IsActive(ctx, "initech", "phone-1")
	require.NoError(t, err)
	assert.True(t, active, "another tenant's revoke leaves the device active")

	assert.Equal(t, codes.Internal, status.Code(mapDeviceError(ctx, nil, errors.New("disk on fire"))))
}

// TestDeviceRPCs_Unavailable holds that a server with no device registry, or
// no service, answers Unavailable.
func TestDeviceRPCs_Unavailable(t *testing.T) {
	s, _ := newDeviceGRPC(t, false, grpcPermDevicePair, grpcPermDeviceRevoke)
	_, err := s.PairDevice(platformScopeCtx("initech"), pairDeviceReq("phone-1"))
	assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	_, err = s.RevokeDevice(platformScopeCtx("initech"), &pb.RevokeDeviceRequest{Id: "phone-1"})
	assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)

	bare := NewService(nil, nil, nil)
	_, err = bare.PairDevice(platformScopeCtx("initech"), pairDeviceReq("phone-1"))
	assert.Equal(t, codes.Unavailable, status.Code(err))
	_, err = bare.RevokeDevice(platformScopeCtx("initech"), &pb.RevokeDeviceRequest{Id: "phone-1"})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}
