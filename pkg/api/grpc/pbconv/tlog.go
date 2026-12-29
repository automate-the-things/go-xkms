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

package pbconv

import (
	"context"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/internal/tlogerr"
)

// TransparencyLogAppendRequestFromProto converts a proto request.
func TransparencyLogAppendRequestFromProto(r *pb.TransparencyLogAppendRequest) *transport.TransparencyLogAppendRequest {
	if r == nil {
		return nil
	}
	return &transport.TransparencyLogAppendRequest{
		TenantID: r.GetTenantId(),
		Log:      r.GetLog(),
		Kind:     r.GetKind(),
		Event:    r.GetEvent(),
		SHA256:   r.GetSha256(),
		Reason:   r.GetReason(),
	}
}

// TransparencyLogHeadRequestFromProto converts a proto request.
func TransparencyLogHeadRequestFromProto(r *pb.TransparencyLogHeadRequest) *transport.TransparencyLogHeadRequest {
	if r == nil {
		return nil
	}
	return &transport.TransparencyLogHeadRequest{
		TenantID: r.GetTenantId(),
		Log:      r.GetLog(),
	}
}

// TransparencyLogInclusionProofRequestFromProto converts a proto request.
func TransparencyLogInclusionProofRequestFromProto(r *pb.TransparencyLogInclusionProofRequest) *transport.TransparencyLogInclusionProofRequest {
	if r == nil {
		return nil
	}
	return &transport.TransparencyLogInclusionProofRequest{
		TenantID: r.GetTenantId(),
		Log:      r.GetLog(),
		Index:    r.GetIndex(),
		Size:     r.GetSize(),
	}
}

// TransparencyLogConsistencyProofRequestFromProto converts a proto request.
func TransparencyLogConsistencyProofRequestFromProto(r *pb.TransparencyLogConsistencyProofRequest) *transport.TransparencyLogConsistencyProofRequest {
	if r == nil {
		return nil
	}
	return &transport.TransparencyLogConsistencyProofRequest{
		TenantID: r.GetTenantId(),
		Log:      r.GetLog(),
		Size1:    r.GetSize1(),
		Size2:    r.GetSize2(),
	}
}

var _ transport.TransparencyLogService = TransparencyLogClient{}

// TransparencyLogClient serves transport.TransparencyLogService over a
// generated xkms.v1 client. The gRPC and Unix-socket transports, which both
// speak the generated protocol, delegate to it once they hold a connection.
// An error is the server's gRPC status error; one that carries a known reason
// is also the typed error of the verb.
type TransparencyLogClient struct {
	// Client is the connected generated client.
	Client pb.KeystoreServiceClient
}

// TransparencyLogAppend appends an entry under the caller's SPIFFE ID.
func (c TransparencyLogClient) TransparencyLogAppend(ctx context.Context, req *transport.TransparencyLogAppendRequest) (*transport.TransparencyLogAppendResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	resp, err := c.Client.TransparencyLogAppend(ctx, &pb.TransparencyLogAppendRequest{
		TenantId: req.TenantID,
		Log:      req.Log,
		Kind:     req.Kind,
		Event:    req.Event,
		Sha256:   req.SHA256,
		Reason:   req.Reason,
	})
	if err != nil {
		return nil, restoreTransparencyLogError(err)
	}
	return &transport.TransparencyLogAppendResponse{
		Log:   resp.GetLog(),
		Index: resp.GetIndex(),
	}, nil
}

// TransparencyLogHead returns a log's current head and signed checkpoint.
func (c TransparencyLogClient) TransparencyLogHead(ctx context.Context, req *transport.TransparencyLogHeadRequest) (*transport.TransparencyLogHeadResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	resp, err := c.Client.TransparencyLogHead(ctx, &pb.TransparencyLogHeadRequest{
		TenantId: req.TenantID,
		Log:      req.Log,
	})
	if err != nil {
		return nil, restoreTransparencyLogError(err)
	}
	return &transport.TransparencyLogHeadResponse{
		Log:        resp.GetLog(),
		Size:       resp.GetSize(),
		Root:       resp.GetRoot(),
		Checkpoint: resp.GetCheckpoint(),
	}, nil
}

// TransparencyLogInclusionProof proves an entry is in a tree of the log.
func (c TransparencyLogClient) TransparencyLogInclusionProof(ctx context.Context, req *transport.TransparencyLogInclusionProofRequest) (*transport.TransparencyLogInclusionProofResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	resp, err := c.Client.TransparencyLogInclusionProof(ctx, &pb.TransparencyLogInclusionProofRequest{
		TenantId: req.TenantID,
		Log:      req.Log,
		Index:    req.Index,
		Size:     req.Size,
	})
	if err != nil {
		return nil, restoreTransparencyLogError(err)
	}
	return &transport.TransparencyLogInclusionProofResponse{
		Log:    resp.GetLog(),
		Index:  resp.GetIndex(),
		Size:   resp.GetSize(),
		Hashes: resp.GetHashes(),
	}, nil
}

// TransparencyLogConsistencyProof proves one tree of the log is a prefix of
// another.
func (c TransparencyLogClient) TransparencyLogConsistencyProof(ctx context.Context, req *transport.TransparencyLogConsistencyProofRequest) (*transport.TransparencyLogConsistencyProofResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	resp, err := c.Client.TransparencyLogConsistencyProof(ctx, &pb.TransparencyLogConsistencyProofRequest{
		TenantId: req.TenantID,
		Log:      req.Log,
		Size1:    req.Size1,
		Size2:    req.Size2,
	})
	if err != nil {
		return nil, restoreTransparencyLogError(err)
	}
	return &transport.TransparencyLogConsistencyProofResponse{
		Log:    resp.GetLog(),
		Size1:  resp.GetSize1(),
		Size2:  resp.GetSize2(),
		Hashes: resp.GetHashes(),
	}, nil
}

// restoreTransparencyLogError restores the typed error a transparency log
// refusal names in its details. Any other error stays unchanged.
func restoreTransparencyLogError(err error) error {
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	for _, detail := range st.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.GetDomain() == tlogerr.Domain {
			return tlogerr.Restore(err, info.GetReason(), info.GetMetadata())
		}
	}
	return err
}
