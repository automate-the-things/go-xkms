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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// grpcCAMethodOfflineRoot is the part of the CA servicer that serves a CA
// under an offline root (SPEC row ca-continuity).
type grpcCAMethodOfflineRoot interface {
	OfflineSigningRequests(ctx context.Context, req *transport.OfflineSigningRequestsRequest) (*transport.OfflineSigningRequestsResponse, error)
	ImportIssuedCA(ctx context.Context, req *transport.ImportIssuedCARequest) (*transport.ImportIssuedCAResponse, error)
}

// offlineRootCA returns the CA servicer's offline-root part, or the status
// that says why there is none.
func (s *Service) offlineRootCA() (grpcCAMethodOfflineRoot, error) {
	if s.ca == nil {
		return nil, status.Error(codes.Unavailable, ErrCANotConfigured.Error())
	}
	offline, ok := s.ca.(grpcCAMethodOfflineRoot)
	if !ok {
		return nil, status.Error(codes.Unimplemented, xkms.ErrNotSupported.Error())
	}
	return offline, nil
}

// offlineRootStatus maps an offline-root error to its gRPC status: a
// certificate the CA does not wait for is the caller's error, a CA whose
// root key is on the node has nothing to import, a call with no caller
// identity is unauthenticated, and a caller outside the system tenant reads
// as not-found.
func offlineRootStatus(err error) error {
	if st := unauthenticatedStatus(err); st != nil {
		return st
	}
	switch {
	case errors.Is(err, qrdbsdk.ErrTenantMissing):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, ca.ErrIssuedCARefused), errors.Is(err, xkms.ErrNilRequest), errors.Is(err, xkms.ErrNilData):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, ca.ErrNotOfflineRoot):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, xkms.ErrNotSupported):
		return status.Error(codes.Unimplemented, err.Error())
	case errors.Is(err, xkms.ErrNotConfigured):
		return status.Error(codes.Unavailable, err.Error())
	default:
		return status.Error(codes.Internal, err.Error())
	}
}

// OfflineSigningRequests lists the signing requests of the children of an
// offline root still waiting for their certificate, gated on certs:read.
func (s *Service) OfflineSigningRequests(ctx context.Context, _ *pb.OfflineSigningRequestsRequest) (*pb.OfflineSigningRequestsResponse, error) {
	offline, err := s.offlineRootCA()
	if err != nil {
		return nil, err
	}
	if err := s.authorizePermission(ctx, qrdbsdk.PermissionCertsRead, ""); err != nil {
		return nil, err
	}
	resp, err := offline.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
	if err != nil {
		return nil, offlineRootStatus(err)
	}
	out := &pb.OfflineSigningRequestsResponse{Awaiting: resp.Awaiting}
	for _, r := range resp.Requests {
		out.Requests = append(out.Requests, &pb.OfflineSigningRequest{CommonName: r.CommonName, CsrPem: r.CSRPEM})
	}
	return out, nil
}

// ImportIssuedCA imports one CA certificate the offline root signed, gated
// on certs:issue.
func (s *Service) ImportIssuedCA(ctx context.Context, req *pb.ImportIssuedCARequest) (*pb.ImportIssuedCAResponse, error) {
	offline, err := s.offlineRootCA()
	if err != nil {
		return nil, err
	}
	if err := s.authorizePermission(ctx, qrdbsdk.PermissionCertsIssue, ""); err != nil {
		return nil, err
	}
	resp, err := offline.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: req.GetCertificatePem()})
	if err != nil {
		return nil, offlineRootStatus(err)
	}
	return &pb.ImportIssuedCAResponse{CommonName: resp.CommonName, Awaiting: resp.Awaiting}, nil
}
