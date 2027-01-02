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
	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// The CryptoPolicy* handlers are the gRPC (and, over the same generated
// client, Unix) server side of the crypto policies. They gate on the
// crypto_policy resource; the service binds the tenant.

// CryptoPolicyGet returns one crypto policy and its revision.
func (s *Service) CryptoPolicyGet(ctx context.Context, req *pb.CryptoPolicyRequest) (*pb.CryptoPolicy, error) {
	if err := s.authorize(ctx, auth.ResourceCryptoPolicy, auth.ActionGet, req.GetScope()); err != nil {
		return nil, err
	}
	if s.xkmsService == nil {
		return nil, status.Error(codes.Unavailable, "xkms service not initialized")
	}
	resp, err := s.xkmsService.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: req.GetScope(), Tenant: req.GetTenant()})
	if err != nil {
		return nil, mapCryptoPolicyError(err)
	}
	return cryptoPolicyResponse(resp)
}

// CryptoPolicySet replaces one crypto policy at the stored revision.
func (s *Service) CryptoPolicySet(ctx context.Context, req *pb.CryptoPolicySetRequest) (*pb.CryptoPolicy, error) {
	if err := s.authorize(ctx, auth.ResourceCryptoPolicy, auth.ActionUpdate, req.GetScope()); err != nil {
		return nil, err
	}
	if s.xkmsService == nil {
		return nil, status.Error(codes.Unavailable, "xkms service not initialized")
	}
	if req == nil {
		return nil, mapCryptoPolicyError(xkms.ErrNilRequest)
	}
	resp, err := s.xkmsService.CryptoPolicySet(ctx, pbconv.CryptoPolicySetRequestFromProto(req))
	if err != nil {
		return nil, mapCryptoPolicyError(err)
	}
	return cryptoPolicyResponse(resp)
}

// cryptoPolicyResponse converts a policy for the wire. The service stores
// only minima inside the proto's range, so a failure here is a fault.
func cryptoPolicyResponse(resp *transport.CryptoPolicy) (*pb.CryptoPolicy, error) {
	out, err := pbconv.CryptoPolicyToProto(resp)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return out, nil
}

// mapCryptoPolicyError translates a crypto-policy error into the gRPC status
// code a caller can act on, classifying it through
// apierrors.CryptoPolicySentinelClasses. Anything not in that table is an
// internal fault.
func mapCryptoPolicyError(err error) error {
	if st := unauthenticatedStatus(err); st != nil {
		return st
	}
	if class, ok := apierrors.ClassOf(apierrors.CryptoPolicySentinelClasses, err); ok {
		return status.Error(grpcCodeForClass(class), err.Error())
	}
	return status.Error(codes.Internal, err.Error())
}
