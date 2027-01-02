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

//go:build !integration

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// mockKubernetesClusters records the last Kubernetes cluster CA call of a
// mock tenant service and answers it with cas and err.
type mockKubernetesClusters struct {
	cas *admin.KubernetesClusterCAs
	err error

	op, tenantID, cluster string
	validityYears         int
	keyAlgorithm          string
}

func (m *mockTenantService) CreateKubernetesClusterCAs(_ context.Context, tenantID string, req admin.KubernetesClusterCAsRequest) (*admin.KubernetesClusterCAs, error) {
	k := &m.kubernetes
	k.op, k.tenantID, k.cluster, k.validityYears = "create", tenantID, req.ClusterName, req.ValidityYears
	k.keyAlgorithm = req.KeyAlgorithm
	return k.cas, k.err
}

func (m *mockTenantService) GetKubernetesClusterCAs(_ context.Context, tenantID, cluster string) (*admin.KubernetesClusterCAs, error) {
	k := &m.kubernetes
	k.op, k.tenantID, k.cluster = "get", tenantID, cluster
	return k.cas, k.err
}

func (m *mockTenantService) RotateKubernetesClusterCAs(_ context.Context, tenantID string, req admin.KubernetesClusterCAsRequest) (*admin.KubernetesClusterCAs, error) {
	k := &m.kubernetes
	k.op, k.tenantID, k.cluster, k.validityYears = "rotate", tenantID, req.ClusterName, req.ValidityYears
	k.keyAlgorithm = req.KeyAlgorithm
	return k.cas, k.err
}

func (m *mockTenantService) SweepKubernetesClusterCAs(_ context.Context, tenantID, cluster string) (*admin.KubernetesClusterCAs, error) {
	k := &m.kubernetes
	k.op, k.tenantID, k.cluster = "sweep", tenantID, cluster
	return k.cas, k.err
}

func (m *mockTenantService) DeleteKubernetesClusterCAs(_ context.Context, tenantID, cluster string) error {
	k := &m.kubernetes
	k.op, k.tenantID, k.cluster = "delete", tenantID, cluster
	return k.err
}

// kubernetesGRPCCalls calls each Kubernetes cluster CA RPC for tenant t1 and
// cluster prod.
func kubernetesGRPCCalls(svc *adminServiceServer) map[string]func() (*adminv1.KubernetesClusterCAs, error) {
	ctx := context.Background()
	return map[string]func() (*adminv1.KubernetesClusterCAs, error){
		"create": func() (*adminv1.KubernetesClusterCAs, error) {
			return svc.CreateKubernetesClusterCAs(ctx, &adminv1.CreateKubernetesClusterCAsRequest{TenantId: "t1", ClusterName: "prod", ValidityYears: 3, KeyAlgorithm: "ECDSA-P384"})
		},
		"get": func() (*adminv1.KubernetesClusterCAs, error) {
			return svc.GetKubernetesClusterCAs(ctx, &adminv1.GetKubernetesClusterCAsRequest{TenantId: "t1", ClusterName: "prod"})
		},
		"rotate": func() (*adminv1.KubernetesClusterCAs, error) {
			return svc.RotateKubernetesClusterCAs(ctx, &adminv1.RotateKubernetesClusterCAsRequest{TenantId: "t1", ClusterName: "prod", ValidityYears: 3, KeyAlgorithm: "ECDSA-P384"})
		},
		"sweep": func() (*adminv1.KubernetesClusterCAs, error) {
			return svc.SweepKubernetesClusterCAs(ctx, &adminv1.SweepKubernetesClusterCAsRequest{TenantId: "t1", ClusterName: "prod"})
		},
		"delete": func() (*adminv1.KubernetesClusterCAs, error) {
			_, err := svc.DeleteKubernetesClusterCAs(ctx, &adminv1.DeleteKubernetesClusterCAsRequest{TenantId: "t1", ClusterName: "prod"})
			return nil, err
		},
	}
}

func TestGRPC_KubernetesClusterCAs_PassesRequestAndAnswer(t *testing.T) {
	issued := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	for op := range kubernetesGRPCCalls(nil) {
		t.Run(op, func(t *testing.T) {
			tenants := &mockTenantService{kubernetes: mockKubernetesClusters{cas: &admin.KubernetesClusterCAs{
				ClusterName: "prod",
				ClusterCA: &admin.KubernetesCAInfo{
					ID: "ca-1", Purpose: "kubernetes-cluster", CommonName: "prod cluster CA", SerialNumber: "17",
					KeyAlgorithm: "ECDSA-P256", NotBefore: issued, NotAfter: issued.AddDate(3, 0, 0),
					Status: "active", CertificatePEM: "PEM", CreatedAt: issued,
				},
				FrontProxyCA:    &admin.KubernetesCAInfo{ID: "ca-2"},
				Previous:        []*admin.KubernetesCAInfo{{ID: "ca-0"}},
				PendingDeletion: []*admin.KubernetesCAInfo{{ID: "ca-old"}},
			}}}
			got, err := kubernetesGRPCCalls(&adminServiceServer{tenantService: tenants})[op]()
			require.NoError(t, err)

			assert.Equal(t, op, tenants.kubernetes.op)
			assert.Equal(t, "t1", tenants.kubernetes.tenantID)
			assert.Equal(t, "prod", tenants.kubernetes.cluster)
			if op == "create" || op == "rotate" {
				assert.Equal(t, 3, tenants.kubernetes.validityYears)
				assert.Equal(t, "ECDSA-P384", tenants.kubernetes.keyAlgorithm)
			}
			if op == "delete" {
				return
			}
			assert.Equal(t, "prod", got.GetClusterName())
			ca := got.GetClusterCa()
			assert.Equal(t, []string{"ca-1", "kubernetes-cluster", "prod cluster CA", "17", "ECDSA-P256", "active", "PEM"},
				[]string{ca.GetId(), ca.GetPurpose(), ca.GetCommonName(), ca.GetSerialNumber(), ca.GetKeyAlgorithm(), ca.GetStatus(), ca.GetCertificatePem()})
			assert.Equal(t, issued, ca.GetNotBefore().AsTime())
			assert.Equal(t, issued.AddDate(3, 0, 0), ca.GetNotAfter().AsTime())
			assert.Equal(t, issued, ca.GetCreatedAt().AsTime())
			assert.Equal(t, "ca-2", got.GetFrontProxyCa().GetId())
			assert.Nil(t, got.GetFrontProxyCa().GetNotAfter(), "a CA without a certificate has no validity")
			require.Len(t, got.GetPrevious(), 1)
			assert.Equal(t, "ca-0", got.GetPrevious()[0].GetId())
			require.Len(t, got.GetPendingDeletion(), 1)
			assert.Equal(t, "ca-old", got.GetPendingDeletion()[0].GetId())
		})
	}
}

func TestGRPC_KubernetesClusterCAs_Refusals(t *testing.T) {
	malformed := caerrors.MalformedError("admin: invalid input - cluster_name: is empty")
	cases := []struct {
		err  error
		code codes.Code
	}{
		{admin.ErrKubernetesNotBuiltIn, codes.Unimplemented},
		{admin.ErrTenantCAKeysNotConfigured, codes.Unimplemented},
		{admin.ErrIssuerPolicyNotConfigured, codes.Unimplemented},
		{admin.ErrKubernetesClusterExists, codes.AlreadyExists},
		{admin.ErrKubernetesClusterInterrupted, codes.Aborted},
		{admin.ErrKubernetesClusterNotFound, codes.NotFound},
		{admin.ErrTenantRootCANotFound, codes.NotFound},
		{admin.ErrTenantNotFound, codes.NotFound},
		{admin.ErrKubernetesKeyAlgorithmNotAllowed, codes.InvalidArgument},
		{malformed, codes.InvalidArgument},
	}
	for op := range kubernetesGRPCCalls(nil) {
		for _, tc := range cases {
			t.Run(op+"/"+tc.err.Error(), func(t *testing.T) {
				tenants := &mockTenantService{kubernetes: mockKubernetesClusters{err: fmt.Errorf("backend detail: %w", tc.err)}}
				_, err := kubernetesGRPCCalls(&adminServiceServer{tenantService: tenants})[op]()
				assert.Equal(t, tc.code, status.Code(err))
				assert.Equal(t, tc.err.Error(), status.Convert(err).Message())
			})
		}
	}
}

func TestGRPC_KubernetesClusterCAs_WithholdsInternalError(t *testing.T) {
	for op := range kubernetesGRPCCalls(nil) {
		t.Run(op, func(t *testing.T) {
			var log bytes.Buffer
			tenants := &mockTenantService{kubernetes: mockKubernetesClusters{err: errors.New("disk /dev/sda failed")}}
			svc := &adminServiceServer{tenantService: tenants, logger: slog.New(slog.NewTextHandler(&log, nil))}
			_, err := kubernetesGRPCCalls(svc)[op]()
			assert.Equal(t, codes.Internal, status.Code(err))
			assert.Equal(t, "internal error", status.Convert(err).Message())
			assert.Contains(t, log.String(), "disk /dev/sda failed")
		})
	}
}

func TestGRPC_KubernetesClusterCAs_NoTenantService(t *testing.T) {
	for op, call := range kubernetesGRPCCalls(&adminServiceServer{}) {
		_, err := call()
		assert.Equal(t, codes.Unimplemented, status.Code(err), op)
	}
}
