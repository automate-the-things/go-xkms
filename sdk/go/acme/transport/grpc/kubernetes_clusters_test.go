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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/admin"
)

// RotateKubernetesClusterCAs answers with the tenant, cluster and validity it
// was asked for.
func (statusAdmin) RotateKubernetesClusterCAs(_ context.Context, req *adminv1.RotateKubernetesClusterCAsRequest) (*adminv1.KubernetesClusterCAs, error) {
	return &adminv1.KubernetesClusterCAs{
		ClusterName: req.GetClusterName(),
		ClusterCa: &adminv1.KubernetesCAInfo{
			Id:             req.GetTenantId(),
			CertificatePem: "PEM",
			KeyAlgorithm:   req.GetKeyAlgorithm(),
			NotAfter:       timestamppb.New(adminTestStarted.AddDate(int(req.GetValidityYears()), 0, 0)),
		},
		Previous: []*adminv1.KubernetesCAInfo{{Id: "ca-0"}},
	}, nil
}

// SweepKubernetesClusterCAs answers with the tenant and cluster it was asked
// for, and names a CA whose key is left to delete.
func (statusAdmin) SweepKubernetesClusterCAs(_ context.Context, req *adminv1.SweepKubernetesClusterCAsRequest) (*adminv1.KubernetesClusterCAs, error) {
	return &adminv1.KubernetesClusterCAs{
		ClusterName:     req.GetClusterName(),
		ClusterCa:       &adminv1.KubernetesCAInfo{Id: req.GetTenantId()},
		PendingDeletion: []*adminv1.KubernetesCAInfo{{Id: "ca-old"}},
	}, nil
}

// TestKubernetesClusterCAs_OverGRPC checks that the SDK's request and answer
// pass through the RPC's messages.
func TestKubernetesClusterCAs_OverGRPC(t *testing.T) {
	for name, tr := range newAdminGRPCTransports(t) {
		t.Run(name, func(t *testing.T) {
			got, err := admin.NewClient(tr).TenantCA().RotateKubernetesClusterCAs(context.Background(), "t1",
				&admin.KubernetesClusterCAsRequest{ClusterName: "prod", ValidityYears: 3, KeyAlgorithm: "ECDSA-P384"})
			require.NoError(t, err)
			assert.Equal(t, "prod", got.ClusterName)
			require.NotNil(t, got.ClusterCA)
			assert.Equal(t, "t1", got.ClusterCA.ID, "the tenant ID reaches the RPC")
			assert.Equal(t, "PEM", got.ClusterCA.CertificatePEM)
			assert.Equal(t, "ECDSA-P384", got.ClusterCA.KeyAlgorithm, "the key algorithm reaches the RPC")
			assert.True(t, adminTestStarted.AddDate(3, 0, 0).Equal(got.ClusterCA.NotAfter), "not_after = %v", got.ClusterCA.NotAfter)
			assert.Nil(t, got.FrontProxyCA)
			require.Len(t, got.Previous, 1)
			assert.Equal(t, "ca-0", got.Previous[0].ID)

			swept, err := admin.NewClient(tr).TenantCA().SweepKubernetesClusterCAs(context.Background(), "t1", "prod")
			require.NoError(t, err)
			assert.Equal(t, &admin.KubernetesClusterCAs{
				ClusterName:     "prod",
				ClusterCA:       &admin.KubernetesCAInfo{ID: "t1"},
				PendingDeletion: []*admin.KubernetesCAInfo{{ID: "ca-old"}},
			}, swept)
		})
	}
}
