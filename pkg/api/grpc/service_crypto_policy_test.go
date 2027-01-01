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
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newCryptoPolicyGRPC returns a gRPC service over an in-memory policy store.
func newCryptoPolicyGRPC(t *testing.T) *Service {
	t.Helper()
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc := &xkms.XKMSService{}
	svc.SetCryptoPolicyStore(store)
	svc.SetAuditLogger(audittest.Discard{})
	return NewService(nil, nil, svc)
}

// digestPolicyProto is a set request allowing digests for the
// measurement-log digest use.
func digestPolicyProto(scope string, revision uint64, digests ...string) *pb.CryptoPolicySetRequest {
	return &pb.CryptoPolicySetRequest{
		Scope:    scope,
		Revision: revision,
		Policy: &pb.CryptoPolicyDocument{Uses: []*pb.CryptoPolicyUse{
			{Use: "measurement-log-digest", Allowed: digests},
		}},
	}
}

// TestCryptoPolicyGRPC_RoundTrip proves the RPCs write and read back both
// policies, every field of a use included.
func TestCryptoPolicyGRPC_RoundTrip(t *testing.T) {
	s := newCryptoPolicyGRPC(t)
	sys := platformScopeCtx(qrdbsdk.SystemTenantID)
	until := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

	set, err := s.CryptoPolicySet(sys, &pb.CryptoPolicySetRequest{
		Scope: "operator",
		Policy: &pb.CryptoPolicyDocument{DefaultClass: "hybrid", Uses: []*pb.CryptoPolicyUse{{
			Use:           "key-service-signature",
			Allowed:       []string{"ECDSA-SHA384", "ECDSA-SHA256"},
			MinStrength:   128,
			MinRsaModulus: 3072,
			MinHashOutput: 256,
			RequiredClass: "classical",
			Class:         "classical",
			Default:       "ECDSA-SHA384",
			Retired:       []*pb.CryptoPolicyRetirement{{Name: "ECDSA-SHA256", VerifyUntil: timestamppb.New(until)}},
		}}},
	})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), set.GetRevision())

	got, err := s.CryptoPolicyGet(sys, &pb.CryptoPolicyRequest{Scope: "operator"})
	require.NoError(t, err)
	require.Len(t, got.GetPolicy().GetUses(), 1)
	use := got.GetPolicy().GetUses()[0]
	assert.Equal(t, "key-service-signature", use.GetUse())
	assert.Equal(t, []string{"ECDSA-SHA384", "ECDSA-SHA256"}, use.GetAllowed())
	assert.Equal(t, int32(128), use.GetMinStrength())
	assert.Equal(t, int32(3072), use.GetMinRsaModulus())
	assert.Equal(t, int32(256), use.GetMinHashOutput())
	assert.Equal(t, "classical", use.GetRequiredClass())
	assert.Equal(t, "classical", use.GetClass())
	assert.Equal(t, "ECDSA-SHA384", use.GetDefault())
	assert.Equal(t, "hybrid", got.GetPolicy().GetDefaultClass())
	require.Len(t, use.GetRetired(), 1)
	assert.True(t, until.Equal(use.GetRetired()[0].GetVerifyUntil().AsTime()))

	tenant := platformScopeCtx("tenant-a")
	_, err = s.CryptoPolicySet(tenant, &pb.CryptoPolicySetRequest{
		Scope:  "tenant",
		Policy: &pb.CryptoPolicyDocument{Uses: []*pb.CryptoPolicyUse{{Use: "key-service-signature", Allowed: []string{"ECDSA-SHA384"}}}},
	})
	require.NoError(t, err)
	mine, err := s.CryptoPolicyGet(tenant, &pb.CryptoPolicyRequest{Scope: "tenant"})
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", mine.GetTenant())
	assert.Equal(t, []string{"ECDSA-SHA384"}, mine.GetPolicy().GetUses()[0].GetAllowed())
}

// TestCryptoPolicyGRPC_MapsErrors proves each refusal reaches the wire with
// the code its class maps to.
func TestCryptoPolicyGRPC_MapsErrors(t *testing.T) {
	s := newCryptoPolicyGRPC(t)
	sys := platformScopeCtx(qrdbsdk.SystemTenantID)
	tenant := platformScopeCtx("tenant-a")
	_, err := s.CryptoPolicySet(sys, digestPolicyProto("operator", 0, "SHA-384"))
	require.NoError(t, err)

	tests := map[string]struct {
		err  error
		want codes.Code
	}{
		"wider tenant":           {rpcErr(s.CryptoPolicySet(tenant, digestPolicyProto("tenant", 0, "SHA-256"))), codes.InvalidArgument},
		"tenant writes operator": {rpcErr(s.CryptoPolicySet(tenant, digestPolicyProto("operator", 1, "SHA-384"))), codes.NotFound},
		"another tenant":         {rpcErr(s.CryptoPolicyGet(tenant, &pb.CryptoPolicyRequest{Scope: "tenant", Tenant: "tenant-b"})), codes.NotFound},
		"stale revision":         {rpcErr(s.CryptoPolicySet(sys, digestPolicyProto("operator", 0, "SHA-384"))), codes.FailedPrecondition},
		"unknown scope":          {rpcErr(s.CryptoPolicyGet(sys, &pb.CryptoPolicyRequest{Scope: "bogus"})), codes.InvalidArgument},
		"nil request":            {rpcErr(s.CryptoPolicySet(sys, nil)), codes.InvalidArgument},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.want, status.Code(tt.err), "%v", tt.err)
		})
	}
}

// TestCryptoPolicyGRPC_ClassChangeNeedsACaller proves a class change by a
// caller with no identity answers Unauthenticated, not Internal.
func TestCryptoPolicyGRPC_ClassChangeNeedsACaller(t *testing.T) {
	s := newCryptoPolicyGRPC(t)
	_, err := s.CryptoPolicySet(context.Background(), &pb.CryptoPolicySetRequest{
		Scope:  "operator",
		Policy: &pb.CryptoPolicyDocument{DefaultClass: "classical"},
	})
	assert.Equal(t, codes.Unauthenticated, status.Code(err), "%v", err)
}

// TestCryptoPolicyGRPC_Unavailable proves an unwired store, or no service at
// all, answers Unavailable.
func TestCryptoPolicyGRPC_Unavailable(t *testing.T) {
	ctx := platformScopeCtx(qrdbsdk.SystemTenantID)
	for name, s := range map[string]*Service{
		"no store":   NewService(nil, nil, &xkms.XKMSService{}),
		"no service": NewService(nil, nil, nil),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := s.CryptoPolicyGet(ctx, &pb.CryptoPolicyRequest{Scope: "operator"})
			assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
			_, err = s.CryptoPolicySet(ctx, digestPolicyProto("operator", 0, "SHA-384"))
			assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		})
	}
}
