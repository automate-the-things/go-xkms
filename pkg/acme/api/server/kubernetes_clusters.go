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

package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
)

// CreateKubernetesClusterCAs makes the CAs of one of the tenant's Kubernetes
// clusters. The tenant service checks that the caller may reach the tenant.
func (s *adminServiceServer) CreateKubernetesClusterCAs(ctx context.Context, req *adminv1.CreateKubernetesClusterCAsRequest) (*adminv1.KubernetesClusterCAs, error) {
	if s.tenantService == nil {
		return nil, status.Error(codes.Unimplemented, "tenant service not available")
	}
	cas, err := s.tenantService.CreateKubernetesClusterCAs(ctx, req.TenantId, admin.KubernetesClusterCAsRequest{
		ClusterName:   req.ClusterName,
		ValidityYears: int(req.ValidityYears),
		KeyAlgorithm:  req.KeyAlgorithm,
	})
	if err != nil {
		return nil, s.kubernetesErrorToGRPC(ctx, adminv1.AdminService_CreateKubernetesClusterCAs_FullMethodName, err)
	}
	return kubernetesClusterCAsToProto(cas), nil
}

// GetKubernetesClusterCAs returns the CAs of one of the tenant's clusters.
func (s *adminServiceServer) GetKubernetesClusterCAs(ctx context.Context, req *adminv1.GetKubernetesClusterCAsRequest) (*adminv1.KubernetesClusterCAs, error) {
	if s.tenantService == nil {
		return nil, status.Error(codes.Unimplemented, "tenant service not available")
	}
	cas, err := s.tenantService.GetKubernetesClusterCAs(ctx, req.TenantId, req.ClusterName)
	if err != nil {
		return nil, s.kubernetesErrorToGRPC(ctx, adminv1.AdminService_GetKubernetesClusterCAs_FullMethodName, err)
	}
	return kubernetesClusterCAsToProto(cas), nil
}

// RotateKubernetesClusterCAs replaces the CAs of one of the tenant's clusters.
func (s *adminServiceServer) RotateKubernetesClusterCAs(ctx context.Context, req *adminv1.RotateKubernetesClusterCAsRequest) (*adminv1.KubernetesClusterCAs, error) {
	if s.tenantService == nil {
		return nil, status.Error(codes.Unimplemented, "tenant service not available")
	}
	cas, err := s.tenantService.RotateKubernetesClusterCAs(ctx, req.TenantId, admin.KubernetesClusterCAsRequest{
		ClusterName:   req.ClusterName,
		ValidityYears: int(req.ValidityYears),
		KeyAlgorithm:  req.KeyAlgorithm,
	})
	if err != nil {
		return nil, s.kubernetesErrorToGRPC(ctx, adminv1.AdminService_RotateKubernetesClusterCAs_FullMethodName, err)
	}
	return kubernetesClusterCAsToProto(cas), nil
}

// SweepKubernetesClusterCAs deletes the keys of replaced CAs that an earlier
// rotation could not delete.
func (s *adminServiceServer) SweepKubernetesClusterCAs(ctx context.Context, req *adminv1.SweepKubernetesClusterCAsRequest) (*adminv1.KubernetesClusterCAs, error) {
	if s.tenantService == nil {
		return nil, status.Error(codes.Unimplemented, "tenant service not available")
	}
	cas, err := s.tenantService.SweepKubernetesClusterCAs(ctx, req.TenantId, req.ClusterName)
	if err != nil {
		return nil, s.kubernetesErrorToGRPC(ctx, adminv1.AdminService_SweepKubernetesClusterCAs_FullMethodName, err)
	}
	return kubernetesClusterCAsToProto(cas), nil
}

// DeleteKubernetesClusterCAs revokes the CAs of one of the tenant's clusters
// and destroys their keys.
func (s *adminServiceServer) DeleteKubernetesClusterCAs(ctx context.Context, req *adminv1.DeleteKubernetesClusterCAsRequest) (*emptypb.Empty, error) {
	if s.tenantService == nil {
		return nil, status.Error(codes.Unimplemented, "tenant service not available")
	}
	if err := s.tenantService.DeleteKubernetesClusterCAs(ctx, req.TenantId, req.ClusterName); err != nil {
		return nil, s.kubernetesErrorToGRPC(ctx, adminv1.AdminService_DeleteKubernetesClusterCAs_FullMethodName, err)
	}
	return &emptypb.Empty{}, nil
}

// kubernetesErrorToGRPC maps the error of a Kubernetes cluster CA operation to
// its gRPC status. A refusal keeps its text, which the client adapter reads
// back into the typed error. Any other fault is logged here and answered with
// a fixed message, so no backend detail reaches the caller.
func (s *adminServiceServer) kubernetesErrorToGRPC(ctx context.Context, rpc string, err error) error {
	refusal := admin.KubernetesClusterRefusal(err)
	switch {
	case refusal == nil:
		if s.logger != nil {
			s.logger.ErrorContext(ctx, "ACME admin gRPC internal error withheld from client",
				slog.String("method", rpc), slog.Any("error", err))
		}
		return status.Error(codes.Internal, "internal error")
	case admin.IsKubernetesClusterUnserved(refusal):
		return status.Error(codes.Unimplemented, refusal.Error())
	case errors.Is(refusal, admin.ErrKubernetesClusterInterrupted):
		return status.Error(codes.Aborted, refusal.Error())
	case errors.Is(refusal, admin.ErrKubernetesKeyAlgorithmNotAllowed):
		return status.Error(codes.InvalidArgument, refusal.Error())
	}
	return convertAdminErrorToGRPC(refusal)
}

// kubernetesClusterCAsToProto converts the CAs of a cluster to their message.
func kubernetesClusterCAsToProto(cas *admin.KubernetesClusterCAs) *adminv1.KubernetesClusterCAs {
	if cas == nil {
		return nil
	}
	msg := &adminv1.KubernetesClusterCAs{
		ClusterName:  cas.ClusterName,
		ClusterCa:    kubernetesCAToProto(cas.ClusterCA),
		FrontProxyCa: kubernetesCAToProto(cas.FrontProxyCA),
	}
	for _, previous := range cas.Previous {
		msg.Previous = append(msg.Previous, kubernetesCAToProto(previous))
	}
	for _, pending := range cas.PendingDeletion {
		msg.PendingDeletion = append(msg.PendingDeletion, kubernetesCAToProto(pending))
	}
	return msg
}

// kubernetesCAToProto converts one CA of a cluster to its message.
func kubernetesCAToProto(info *admin.KubernetesCAInfo) *adminv1.KubernetesCAInfo {
	if info == nil {
		return nil
	}
	return &adminv1.KubernetesCAInfo{
		Id:             info.ID,
		Purpose:        info.Purpose,
		CommonName:     info.CommonName,
		SerialNumber:   info.SerialNumber,
		KeyAlgorithm:   info.KeyAlgorithm,
		NotBefore:      setTimestamp(info.NotBefore),
		NotAfter:       setTimestamp(info.NotAfter),
		Status:         info.Status,
		CertificatePem: info.CertificatePEM,
		CreatedAt:      setTimestamp(info.CreatedAt),
	}
}

// setTimestamp returns t as a timestamp, or nil for the zero time: a CA still
// being created has no validity yet.
func setTimestamp(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}
