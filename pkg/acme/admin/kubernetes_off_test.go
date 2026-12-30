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

//go:build !kubernetes

package admin

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestKubernetesClusterCAs_NotBuiltIn(t *testing.T) {
	ctx := context.Background()
	svc := &TenantAwareAdminService{}
	_, err := svc.CreateKubernetesClusterCAs(ctx, "t", KubernetesClusterCAsRequest{ClusterName: "prod"})
	require.ErrorIs(t, err, ErrKubernetesNotBuiltIn)
	_, err = svc.GetKubernetesClusterCAs(ctx, "t", "prod")
	require.ErrorIs(t, err, ErrKubernetesNotBuiltIn)
	_, err = svc.RotateKubernetesClusterCAs(ctx, "t", KubernetesClusterCAsRequest{ClusterName: "prod"})
	require.ErrorIs(t, err, ErrKubernetesNotBuiltIn)
	_, err = svc.SweepKubernetesClusterCAs(ctx, "t", "prod")
	require.ErrorIs(t, err, ErrKubernetesNotBuiltIn)
	require.ErrorIs(t, svc.DeleteKubernetesClusterCAs(ctx, "t", "prod"), ErrKubernetesNotBuiltIn)
}
