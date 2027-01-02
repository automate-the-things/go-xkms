//go:build grpc

// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package grpc

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// mockKubernetesClient records the last Kubernetes cluster CA request of a
// mock admin client and answers it with cas and err.
type mockKubernetesClient struct {
	cas *pb.KubernetesClusterCAs
	err error

	ctx context.Context
	req any
}

func (k *mockKubernetesClient) answer(ctx context.Context, req any) (*pb.KubernetesClusterCAs, error) {
	k.ctx, k.req = ctx, req
	return k.cas, k.err
}

func (m *mockAdminServiceClient) CreateKubernetesClusterCAs(ctx context.Context, in *pb.CreateKubernetesClusterCAsRequest, _ ...grpc.CallOption) (*pb.KubernetesClusterCAs, error) {
	return m.kubernetes.answer(ctx, in)
}

func (m *mockAdminServiceClient) GetKubernetesClusterCAs(ctx context.Context, in *pb.GetKubernetesClusterCAsRequest, _ ...grpc.CallOption) (*pb.KubernetesClusterCAs, error) {
	return m.kubernetes.answer(ctx, in)
}

func (m *mockAdminServiceClient) RotateKubernetesClusterCAs(ctx context.Context, in *pb.RotateKubernetesClusterCAsRequest, _ ...grpc.CallOption) (*pb.KubernetesClusterCAs, error) {
	return m.kubernetes.answer(ctx, in)
}

func (m *mockAdminServiceClient) SweepKubernetesClusterCAs(ctx context.Context, in *pb.SweepKubernetesClusterCAsRequest, _ ...grpc.CallOption) (*pb.KubernetesClusterCAs, error) {
	return m.kubernetes.answer(ctx, in)
}

func (m *mockAdminServiceClient) DeleteKubernetesClusterCAs(ctx context.Context, in *pb.DeleteKubernetesClusterCAsRequest, _ ...grpc.CallOption) (*emptypb.Empty, error) {
	_, err := m.kubernetes.answer(ctx, in)
	return &emptypb.Empty{}, err
}

// kubernetesCalls calls each Kubernetes cluster CA method of adapter.
func kubernetesCalls(adapter *Adapter) map[string]func() (*admin.KubernetesClusterCAs, error) {
	ctx := context.Background()
	req := &admin.KubernetesClusterCAsRequest{ClusterName: "prod", ValidityYears: 3, KeyAlgorithm: "ECDSA-P384"}
	return map[string]func() (*admin.KubernetesClusterCAs, error){
		"create": func() (*admin.KubernetesClusterCAs, error) { return adapter.CreateKubernetesClusterCAs(ctx, "t1", req) },
		"get":    func() (*admin.KubernetesClusterCAs, error) { return adapter.GetKubernetesClusterCAs(ctx, "t1", "prod") },
		"rotate": func() (*admin.KubernetesClusterCAs, error) { return adapter.RotateKubernetesClusterCAs(ctx, "t1", req) },
		"sweep": func() (*admin.KubernetesClusterCAs, error) {
			return adapter.SweepKubernetesClusterCAs(ctx, "t1", "prod")
		},
		"delete": func() (*admin.KubernetesClusterCAs, error) {
			return nil, adapter.DeleteKubernetesClusterCAs(ctx, "t1", "prod")
		},
	}
}

func TestAdapter_KubernetesClusterCAs_PassesRequestAndAnswer(t *testing.T) {
	issued := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	requests := map[string]any{
		"create": &pb.CreateKubernetesClusterCAsRequest{TenantId: "t1", ClusterName: "prod", ValidityYears: 3, KeyAlgorithm: "ECDSA-P384"},
		"get":    &pb.GetKubernetesClusterCAsRequest{TenantId: "t1", ClusterName: "prod"},
		"rotate": &pb.RotateKubernetesClusterCAsRequest{TenantId: "t1", ClusterName: "prod", ValidityYears: 3, KeyAlgorithm: "ECDSA-P384"},
		"sweep":  &pb.SweepKubernetesClusterCAsRequest{TenantId: "t1", ClusterName: "prod"},
		"delete": &pb.DeleteKubernetesClusterCAsRequest{TenantId: "t1", ClusterName: "prod"},
	}
	want := &admin.KubernetesClusterCAs{
		ClusterName: "prod",
		ClusterCA: &admin.KubernetesCAInfo{
			ID: "ca-1", Purpose: "kubernetes-cluster", CommonName: "prod cluster CA", SerialNumber: "17",
			KeyAlgorithm: "ECDSA-P256", NotBefore: issued, NotAfter: issued.AddDate(3, 0, 0),
			Status: "active", CertificatePEM: "PEM", CreatedAt: issued,
		},
		Previous:        []*admin.KubernetesCAInfo{{ID: "ca-0"}},
		PendingDeletion: []*admin.KubernetesCAInfo{{ID: "ca-old"}},
	}
	for op, request := range requests {
		t.Run(op, func(t *testing.T) {
			client := &mockAdminServiceClient{kubernetes: mockKubernetesClient{cas: &pb.KubernetesClusterCAs{
				ClusterName: "prod",
				ClusterCa: &pb.KubernetesCAInfo{
					Id: "ca-1", Purpose: "kubernetes-cluster", CommonName: "prod cluster CA", SerialNumber: "17",
					KeyAlgorithm: "ECDSA-P256", NotBefore: timestamppb.New(issued), NotAfter: timestamppb.New(issued.AddDate(3, 0, 0)),
					Status: "active", CertificatePem: "PEM", CreatedAt: timestamppb.New(issued),
				},
				Previous:        []*pb.KubernetesCAInfo{{Id: "ca-0"}},
				PendingDeletion: []*pb.KubernetesCAInfo{{Id: "ca-old"}},
			}}}
			got, err := kubernetesCalls(newTestAdapter(client, "token"))[op]()
			require.NoError(t, err)
			assert.Equal(t, request, client.kubernetes.req)
			sent, _ := metadata.FromOutgoingContext(client.kubernetes.ctx)
			assert.NotEmpty(t, sent.Get("authorization"), "the call carries the caller's token")
			if op != "delete" {
				assert.Equal(t, want, got)
			}
		})
	}
}

func TestAdapter_KubernetesClusterCAs_TypedErrors(t *testing.T) {
	for _, refusal := range []error{
		admin.ErrKubernetesNotBuiltIn,
		admin.ErrKubernetesClusterExists,
		admin.ErrKubernetesClusterInterrupted,
		admin.ErrKubernetesKeyAlgorithmNotAllowed,
		admin.ErrKubernetesClusterNotFound,
		admin.ErrTenantRootCANotFound,
		admin.ErrTenantNotFound,
	} {
		client := &mockAdminServiceClient{kubernetes: mockKubernetesClient{err: status.Error(codes.Unknown, refusal.Error())}}
		for op, call := range kubernetesCalls(newTestAdapter(client, "")) {
			_, err := call()
			assert.ErrorIs(t, err, refusal, op)
		}
	}

	client := &mockAdminServiceClient{kubernetes: mockKubernetesClient{err: status.Error(codes.Internal, "internal error")}}
	for op, call := range kubernetesCalls(newTestAdapter(client, "")) {
		_, err := call()
		assert.Equal(t, codes.Internal, status.Code(err), op)
	}
}

// TestAdapter_KubernetesClusterCAs_ValidityOutOfRange checks that a validity
// the message cannot carry is refused rather than sent as another number.
func TestAdapter_KubernetesClusterCAs_ValidityOutOfRange(t *testing.T) {
	client := &mockAdminServiceClient{}
	adapter := newTestAdapter(client, "")
	for _, years := range []int{math.MaxInt32 + 1, math.MinInt32 - 1} {
		req := &admin.KubernetesClusterCAsRequest{ClusterName: "prod", ValidityYears: years}
		_, err := adapter.CreateKubernetesClusterCAs(context.Background(), "t1", req)
		assert.True(t, caerrors.IsType(err, caerrors.Malformed))
		_, err = adapter.RotateKubernetesClusterCAs(context.Background(), "t1", req)
		assert.True(t, caerrors.IsType(err, caerrors.Malformed))
	}
	assert.Nil(t, client.kubernetes.req, "nothing was sent")
}
