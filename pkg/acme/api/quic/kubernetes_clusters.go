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

package quic

import (
	"context"
	"net/http"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/api"
)

// CreateKubernetesClusterCAs makes the CAs of one of the tenant's Kubernetes
// clusters.
func (a *Adapter) CreateKubernetesClusterCAs(ctx context.Context, tenantID string, req *admin.KubernetesClusterCAsRequest) (*admin.KubernetesClusterCAs, error) {
	path, err := api.KubernetesClustersPath(tenantID)
	if err != nil {
		return nil, err
	}
	return a.kubernetesClusterCAs(ctx, http.MethodPost, path, req)
}

// GetKubernetesClusterCAs returns the CAs of one of the tenant's clusters.
func (a *Adapter) GetKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) (*admin.KubernetesClusterCAs, error) {
	path, err := api.KubernetesClusterPath(tenantID, cluster)
	if err != nil {
		return nil, err
	}
	return a.kubernetesClusterCAs(ctx, http.MethodGet, path, nil)
}

// RotateKubernetesClusterCAs replaces the CAs of one of the tenant's clusters.
func (a *Adapter) RotateKubernetesClusterCAs(ctx context.Context, tenantID string, req *admin.KubernetesClusterCAsRequest) (*admin.KubernetesClusterCAs, error) {
	path, err := api.KubernetesClusterPath(tenantID, req.ClusterName)
	if err != nil {
		return nil, err
	}
	return a.kubernetesClusterCAs(ctx, http.MethodPost, path+"/rotate", req)
}

// SweepKubernetesClusterCAs deletes the keys of replaced CAs that an earlier
// rotation could not delete.
func (a *Adapter) SweepKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) (*admin.KubernetesClusterCAs, error) {
	path, err := api.KubernetesClusterPath(tenantID, cluster)
	if err != nil {
		return nil, err
	}
	return a.kubernetesClusterCAs(ctx, http.MethodPost, path+"/sweep", nil)
}

// DeleteKubernetesClusterCAs revokes the CAs of one of the tenant's clusters
// and destroys their keys.
func (a *Adapter) DeleteKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) error {
	path, err := api.KubernetesClusterPath(tenantID, cluster)
	if err != nil {
		return err
	}
	return a.doKubernetesRequest(ctx, http.MethodDelete, path, nil, nil)
}

// kubernetesClusterCAs sends one Kubernetes cluster CA request that is
// answered with the cluster's CAs.
func (a *Adapter) kubernetesClusterCAs(ctx context.Context, method, path string, body any) (*admin.KubernetesClusterCAs, error) {
	var cas admin.KubernetesClusterCAs
	if err := a.doKubernetesRequest(ctx, method, path, body, &cas); err != nil {
		return nil, err
	}
	return &cas, nil
}

// doKubernetesRequest sends one Kubernetes cluster CA request and decodes its
// answer into target. A refusal is the typed admin error.
func (a *Adapter) doKubernetesRequest(ctx context.Context, method, path string, body, target any) error {
	resp, err := a.doRequest(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer func() { api.CloseResponseBody(resp) }()

	if refusal := api.KubernetesClusterProblem(resp); refusal != nil {
		return refusal
	}
	return decodeResponse(resp, target)
}
