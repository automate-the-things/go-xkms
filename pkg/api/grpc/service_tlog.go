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
	"log/slog"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/internal/tlogerr"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// The TransparencyLog handlers are the gRPC (and, over the same generated
// client, Unix) server side of the transparency log verbs. The service binds
// every call to the caller's tenant.

// transparencyLogCall runs call on the service, once the RPC has authorized
// its permission, and maps its error.
func transparencyLogCall[R any](ctx context.Context, s *Service, call func(*xkms.XKMSService) (R, error)) (R, error) {
	var zero R
	if s.xkmsService == nil {
		return zero, status.Error(codes.Unavailable, xkms.ErrNotInitialized.Error())
	}
	resp, err := call(s.xkmsService)
	if err != nil {
		return zero, transparencyLogError(ctx, s.xkmsService, err)
	}
	return resp, nil
}

// transparencyLogError converts a transparency log error into a gRPC status
// error: a write on a follower is the not-leader redirect, everything else
// goes through the shared classification.
func transparencyLogError(ctx context.Context, xkmsService *xkms.XKMSService, err error) error {
	if translated, ok := notLeaderStatus(ctx, xkmsService, err); ok {
		return translated
	}
	class, shown, withheld := apierrors.TransparencyLogClientError(err)
	if withheld {
		slog.Error("transparency log error withheld from the client", slog.Any("error", err))
	}
	st := status.New(grpcCodeForClass(class), shown.Error())
	if withheld {
		return st.Err()
	}
	// The reason and the fields a client restores the typed error from.
	if reason, fields := tlogerr.Encode(err); reason != "" {
		detail := &errdetails.ErrorInfo{Reason: reason, Domain: tlogerr.Domain, Metadata: fields}
		if withDetails, detailErr := st.WithDetails(detail); detailErr == nil {
			st = withDetails
		}
	}
	return st.Err()
}

// TransparencyLogAppend appends an entry under the caller's SPIFFE ID. Only
// the body names the entry's kind, so the gate admits a reader of the log and
// the service requires the kind's own permission.
func (s *Service) TransparencyLogAppend(ctx context.Context, req *pb.TransparencyLogAppendRequest) (*pb.TransparencyLogAppendResponse, error) {
	if err := s.authorize(ctx, auth.ResourceTransparencyLog, auth.ActionGet, req.GetLog()); err != nil {
		return nil, err
	}
	return transparencyLogCall(ctx, s, func(x *xkms.XKMSService) (*pb.TransparencyLogAppendResponse, error) {
		resp, err := x.TransparencyLogAppend(ctx, pbconv.TransparencyLogAppendRequestFromProto(req))
		if err != nil {
			return nil, err
		}
		return &pb.TransparencyLogAppendResponse{Log: resp.Log, Index: resp.Index}, nil
	})
}

// TransparencyLogHead returns a log's current head and signed checkpoint.
func (s *Service) TransparencyLogHead(ctx context.Context, req *pb.TransparencyLogHeadRequest) (*pb.TransparencyLogHeadResponse, error) {
	if err := s.authorize(ctx, auth.ResourceTransparencyLog, auth.ActionGet, req.GetLog()); err != nil {
		return nil, err
	}
	return transparencyLogCall(ctx, s, func(x *xkms.XKMSService) (*pb.TransparencyLogHeadResponse, error) {
		resp, err := x.TransparencyLogHead(ctx, pbconv.TransparencyLogHeadRequestFromProto(req))
		if err != nil {
			return nil, err
		}
		return &pb.TransparencyLogHeadResponse{
			Log: resp.Log, Size: resp.Size, Root: resp.Root, Checkpoint: resp.Checkpoint,
		}, nil
	})
}

// TransparencyLogInclusionProof proves an entry is in a tree of the log.
func (s *Service) TransparencyLogInclusionProof(ctx context.Context, req *pb.TransparencyLogInclusionProofRequest) (*pb.TransparencyLogInclusionProofResponse, error) {
	if err := s.authorize(ctx, auth.ResourceTransparencyLog, auth.ActionGet, req.GetLog()); err != nil {
		return nil, err
	}
	return transparencyLogCall(ctx, s, func(x *xkms.XKMSService) (*pb.TransparencyLogInclusionProofResponse, error) {
		resp, err := x.TransparencyLogInclusionProof(ctx, pbconv.TransparencyLogInclusionProofRequestFromProto(req))
		if err != nil {
			return nil, err
		}
		return &pb.TransparencyLogInclusionProofResponse{
			Log: resp.Log, Index: resp.Index, Size: resp.Size, Hashes: resp.Hashes,
		}, nil
	})
}

// TransparencyLogConsistencyProof proves one tree of the log is a prefix of
// another.
func (s *Service) TransparencyLogConsistencyProof(ctx context.Context, req *pb.TransparencyLogConsistencyProofRequest) (*pb.TransparencyLogConsistencyProofResponse, error) {
	if err := s.authorize(ctx, auth.ResourceTransparencyLog, auth.ActionGet, req.GetLog()); err != nil {
		return nil, err
	}
	return transparencyLogCall(ctx, s, func(x *xkms.XKMSService) (*pb.TransparencyLogConsistencyProofResponse, error) {
		resp, err := x.TransparencyLogConsistencyProof(ctx, pbconv.TransparencyLogConsistencyProofRequestFromProto(req))
		if err != nil {
			return nil, err
		}
		return &pb.TransparencyLogConsistencyProofResponse{
			Log: resp.Log, Size1: resp.Size1, Size2: resp.Size2, Hashes: resp.Hashes,
		}, nil
	})
}
