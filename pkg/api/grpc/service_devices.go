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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// mapDeviceError converts a device verb's error into a gRPC status: a
// follower's not-leader redirect, else the code of its
// apierrors.DeviceClassOf class, which the REST and MCP handlers read too.
// Anything it does not classify is an internal fault.
func mapDeviceError(ctx context.Context, xkmsService *xkms.XKMSService, err error) error {
	if translated, ok := notLeaderStatus(ctx, xkmsService, err); ok {
		return translated
	}
	if class, ok := apierrors.DeviceClassOf(err); ok {
		return status.Error(grpcCodeForClass(class), err.Error())
	}
	return status.Error(codes.Internal, err.Error())
}

// PairDevice pairs the request's device into the caller's tenant registry,
// gated on device:pair here and again by the service's Authorizer.
func (s *Service) PairDevice(ctx context.Context, req *pb.PairDeviceRequest) (*pb.PairDeviceResponse, error) {
	if err := s.authorize(ctx, auth.ResourceDevice, auth.ActionPair, req.GetId()); err != nil {
		return nil, err
	}
	if s.xkmsService == nil {
		return nil, status.Error(codes.Unavailable, xkms.ErrNotInitialized.Error())
	}
	err := s.xkmsService.DevicePair(ctx, &devicereg.Device{
		ID:                         req.GetId(),
		Name:                       req.GetName(),
		IdentityKey:                req.GetIdentityKey(),
		AttestationProtocolVersion: int(req.GetAttestationProtocolVersion()),
	})
	if err != nil {
		return nil, mapDeviceError(ctx, s.xkmsService, err)
	}
	return &pb.PairDeviceResponse{Id: req.GetId()}, nil
}

// RevokeDevice revokes the caller's tenant's device, gated on device:revoke
// here and again by the service's Authorizer.
func (s *Service) RevokeDevice(ctx context.Context, req *pb.RevokeDeviceRequest) (*pb.RevokeDeviceResponse, error) {
	if err := s.authorize(ctx, auth.ResourceDevice, auth.ActionRevoke, req.GetId()); err != nil {
		return nil, err
	}
	if s.xkmsService == nil {
		return nil, status.Error(codes.Unavailable, xkms.ErrNotInitialized.Error())
	}
	if err := s.xkmsService.DeviceRevoke(ctx, req.GetId()); err != nil {
		return nil, mapDeviceError(ctx, s.xkmsService, err)
	}
	return &pb.RevokeDeviceResponse{Id: req.GetId()}, nil
}
