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
	"fmt"
	"testing"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// tlogRPCs calls every transparency log RPC of s, each naming tenant.
func tlogRPCs(ctx context.Context, s *Service, tenant string) map[string]error {
	const log = "external"
	_, appendErr := s.TransparencyLogAppend(ctx, &pb.TransparencyLogAppendRequest{
		TenantId: tenant, Kind: tlog.KindExternal, Event: "deploy", Sha256: tlogtest.SHA256,
	})
	_, headErr := s.TransparencyLogHead(ctx, &pb.TransparencyLogHeadRequest{TenantId: tenant, Log: log})
	_, inclusionErr := s.TransparencyLogInclusionProof(ctx, &pb.TransparencyLogInclusionProofRequest{TenantId: tenant, Log: log, Size: 1})
	_, consistencyErr := s.TransparencyLogConsistencyProof(ctx, &pb.TransparencyLogConsistencyProofRequest{TenantId: tenant, Log: log, Size1: 1, Size2: 1})
	return map[string]error{
		"append": appendErr, "head": headErr, "inclusion proof": inclusionErr, "consistency proof": consistencyErr,
	}
}

func assertCodes(t *testing.T, want codes.Code, errs map[string]error) {
	t.Helper()
	for name, err := range errs {
		assert.Equal(t, want, status.Code(err), "%s: %v", name, err)
		assert.NotContains(t, status.Convert(err).Message(), tlogtest.DenialReason, name)
	}
}

// TestTransparencyLogRPCs_Refusals proves every RPC refuses a caller without
// transparency_log:get, a caller without an identity, another tenant's log
// and a server without the log.
func TestTransparencyLogRPCs_Refusals(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), tlogtest.Caller())
	svc, authorizer := tlogtest.NewService(t, auth.ActionGet, auth.ActionAppendExternal)
	admitted := NewService(authorizer, nil, svc)

	assertCodes(t, codes.NotFound, tlogRPCs(ctx, admitted, tlogtest.ForeignTenant))
	assertCodes(t, codes.Unauthenticated, tlogRPCs(context.Background(), admitted, ""))

	svc, authorizer = tlogtest.NewService(t, auth.ActionAppendExternal)
	assertCodes(t, codes.PermissionDenied, tlogRPCs(ctx, NewService(authorizer, nil, svc), ""))

	allow, _ := allowAuthorizer()
	assertCodes(t, codes.Unavailable, tlogRPCs(ctx, NewService(allow, nil, nil), ""))
	assertCodes(t, codes.Unavailable, tlogRPCs(ctx, NewService(allow, nil, &xkms.XKMSService{}), ""))
}

// TestTransparencyLogAppendRPC_NeedsTheKindsPermission proves the RPC's gate
// admits a reader and the service still refuses a kind the caller may not
// append, and a kind only go-xkms writes.
func TestTransparencyLogAppendRPC_NeedsTheKindsPermission(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), tlogtest.Caller())
	svc, authorizer := tlogtest.NewService(t, auth.ActionGet, auth.ActionAppendExternal)
	s := NewService(authorizer, nil, svc)

	_, err := s.TransparencyLogAppend(ctx, &pb.TransparencyLogAppendRequest{Kind: tlog.KindManifestHead, Sha256: tlogtest.SHA256})
	assertCodes(t, codes.PermissionDenied, map[string]error{"manifest head": err})
	_, err = s.TransparencyLogAppend(ctx, &pb.TransparencyLogAppendRequest{Kind: tlog.KindCertIssued, Sha256: tlogtest.SHA256})
	assertCodes(t, codes.InvalidArgument, map[string]error{"reserved kind": err})
}

// TestTransparencyLogError_WithholdsAnInternalFault proves an unclassified
// failure is Internal and keeps its text on the server.
func TestTransparencyLogError_WithholdsAnInternalFault(t *testing.T) {
	st := status.Convert(transparencyLogError(context.Background(), &xkms.XKMSService{}, errors.New("disk path detail")))
	assert.Equal(t, codes.Internal, st.Code())
	assert.NotContains(t, st.Message(), "disk path detail")
}

// TestTransparencyLogError_FollowerWriteRedirects proves an append a follower
// refuses names the leader.
func TestTransparencyLogError_FollowerWriteRedirects(t *testing.T) {
	st := status.Convert(transparencyLogError(context.Background(), nil,
		fmt.Errorf("append: %w", &qrdbtransport.NotLeaderError{ShardID: 1, LeaderID: 2, LeaderAddress: "10.0.0.2:63001"})))
	assert.Equal(t, codes.FailedPrecondition, st.Code())
	require.Len(t, st.Details(), 1)
	info, ok := st.Details()[0].(*errdetails.ErrorInfo)
	require.True(t, ok)
	assert.Equal(t, notLeaderReason, info.GetReason())
	assert.Equal(t, "10.0.0.2:63001", info.GetMetadata()["leader_address"])
}
