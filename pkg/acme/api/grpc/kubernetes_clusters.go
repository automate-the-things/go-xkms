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
	"time"

	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// CreateKubernetesClusterCAs makes the CAs of one of the tenant's Kubernetes
// clusters.
func (a *Adapter) CreateKubernetesClusterCAs(ctx context.Context, tenantID string, req *admin.KubernetesClusterCAsRequest) (*admin.KubernetesClusterCAs, error) {
	years, err := kubernetesValidityToPb(req.ValidityYears)
	if err != nil {
		return nil, err
	}
	resp, err := a.client.CreateKubernetesClusterCAs(a.withAuth(ctx), &pb.CreateKubernetesClusterCAsRequest{
		TenantId:      tenantID,
		ClusterName:   req.ClusterName,
		ValidityYears: years,
		KeyAlgorithm:  req.KeyAlgorithm,
	})
	if err != nil {
		return nil, kubernetesGRPCError(err)
	}
	return kubernetesClusterCAsFromPb(resp), nil
}

// GetKubernetesClusterCAs returns the CAs of one of the tenant's clusters.
func (a *Adapter) GetKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) (*admin.KubernetesClusterCAs, error) {
	resp, err := a.client.GetKubernetesClusterCAs(a.withAuth(ctx), &pb.GetKubernetesClusterCAsRequest{
		TenantId:    tenantID,
		ClusterName: cluster,
	})
	if err != nil {
		return nil, kubernetesGRPCError(err)
	}
	return kubernetesClusterCAsFromPb(resp), nil
}

// RotateKubernetesClusterCAs replaces the CAs of one of the tenant's clusters.
func (a *Adapter) RotateKubernetesClusterCAs(ctx context.Context, tenantID string, req *admin.KubernetesClusterCAsRequest) (*admin.KubernetesClusterCAs, error) {
	years, err := kubernetesValidityToPb(req.ValidityYears)
	if err != nil {
		return nil, err
	}
	resp, err := a.client.RotateKubernetesClusterCAs(a.withAuth(ctx), &pb.RotateKubernetesClusterCAsRequest{
		TenantId:      tenantID,
		ClusterName:   req.ClusterName,
		ValidityYears: years,
		KeyAlgorithm:  req.KeyAlgorithm,
	})
	if err != nil {
		return nil, kubernetesGRPCError(err)
	}
	return kubernetesClusterCAsFromPb(resp), nil
}

// SweepKubernetesClusterCAs deletes the keys of replaced CAs that an earlier
// rotation could not delete.
func (a *Adapter) SweepKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) (*admin.KubernetesClusterCAs, error) {
	resp, err := a.client.SweepKubernetesClusterCAs(a.withAuth(ctx), &pb.SweepKubernetesClusterCAsRequest{
		TenantId:    tenantID,
		ClusterName: cluster,
	})
	if err != nil {
		return nil, kubernetesGRPCError(err)
	}
	return kubernetesClusterCAsFromPb(resp), nil
}

// DeleteKubernetesClusterCAs revokes the CAs of one of the tenant's clusters
// and destroys their keys.
func (a *Adapter) DeleteKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) error {
	_, err := a.client.DeleteKubernetesClusterCAs(a.withAuth(ctx), &pb.DeleteKubernetesClusterCAsRequest{
		TenantId:    tenantID,
		ClusterName: cluster,
	})
	return kubernetesGRPCError(err)
}

// kubernetesValidityToPb refuses a validity the message cannot carry, which
// would otherwise wrap to another number of years.
func kubernetesValidityToPb(years int) (int32, error) {
	if years < math.MinInt32 || years > math.MaxInt32 {
		return 0, caerrors.MalformedError("admin: invalid input - validity_years: %d is out of range", years)
	}
	return int32(years), nil
}

// kubernetesGRPCError maps the status of a refused Kubernetes cluster CA
// operation back to the typed admin error. Any other error passes unchanged.
func kubernetesGRPCError(err error) error {
	st, ok := status.FromError(err)
	if err == nil || !ok {
		return err
	}
	if typed := admin.KubernetesClusterErrorFromMessage(st.Message()); typed != nil {
		return typed
	}
	return err
}

// kubernetesClusterCAsFromPb converts the CAs of a cluster from their message.
func kubernetesClusterCAsFromPb(msg *pb.KubernetesClusterCAs) *admin.KubernetesClusterCAs {
	cas := &admin.KubernetesClusterCAs{
		ClusterName:  msg.GetClusterName(),
		ClusterCA:    kubernetesCAFromPb(msg.GetClusterCa()),
		FrontProxyCA: kubernetesCAFromPb(msg.GetFrontProxyCa()),
	}
	for _, previous := range msg.GetPrevious() {
		cas.Previous = append(cas.Previous, kubernetesCAFromPb(previous))
	}
	for _, pending := range msg.GetPendingDeletion() {
		cas.PendingDeletion = append(cas.PendingDeletion, kubernetesCAFromPb(pending))
	}
	return cas
}

// kubernetesCAFromPb converts one CA of a cluster from its message.
func kubernetesCAFromPb(msg *pb.KubernetesCAInfo) *admin.KubernetesCAInfo {
	if msg == nil {
		return nil
	}
	return &admin.KubernetesCAInfo{
		ID:             msg.Id,
		Purpose:        msg.Purpose,
		CommonName:     msg.CommonName,
		SerialNumber:   msg.SerialNumber,
		KeyAlgorithm:   msg.KeyAlgorithm,
		NotBefore:      timeFromPb(msg.NotBefore),
		NotAfter:       timeFromPb(msg.NotAfter),
		Status:         msg.Status,
		CertificatePEM: msg.CertificatePem,
		CreatedAt:      timeFromPb(msg.CreatedAt),
	}
}

// timeFromPb returns the time ts holds, or the zero time when it is not set.
func timeFromPb(ts *timestamppb.Timestamp) time.Time {
	if ts == nil {
		return time.Time{}
	}
	return ts.AsTime()
}
