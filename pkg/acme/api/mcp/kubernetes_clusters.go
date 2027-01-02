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

package mcp

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
)

// The methods for the CAs of a tenant's Kubernetes clusters.
const (
	methodCreateKubernetesClusterCAs = "admin.createKubernetesClusterCAs"
	methodGetKubernetesClusterCAs    = "admin.getKubernetesClusterCAs"
	methodRotateKubernetesClusterCAs = "admin.rotateKubernetesClusterCAs"
	methodSweepKubernetesClusterCAs  = "admin.sweepKubernetesClusterCAs"
	methodDeleteKubernetesClusterCAs = "admin.deleteKubernetesClusterCAs"
)

// kubernetesClusterCAsParams carries a create or rotate request.
type kubernetesClusterCAsParams struct {
	TenantID string `json:"tenantId"`
	*admin.KubernetesClusterCAsRequest
}

// CreateKubernetesClusterCAs makes the CAs of one of the tenant's Kubernetes
// clusters.
func (a *Adapter) CreateKubernetesClusterCAs(ctx context.Context, tenantID string, req *admin.KubernetesClusterCAsRequest) (*admin.KubernetesClusterCAs, error) {
	var result admin.KubernetesClusterCAs
	if err := a.call(ctx, methodCreateKubernetesClusterCAs, kubernetesClusterCAsParams{tenantID, req}, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// GetKubernetesClusterCAs returns the CAs of one of the tenant's clusters.
func (a *Adapter) GetKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) (*admin.KubernetesClusterCAs, error) {
	var result admin.KubernetesClusterCAs
	if err := a.call(ctx, methodGetKubernetesClusterCAs, map[string]string{"tenantId": tenantID, "cluster_name": cluster}, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// RotateKubernetesClusterCAs replaces the CAs of one of the tenant's
// clusters.
func (a *Adapter) RotateKubernetesClusterCAs(ctx context.Context, tenantID string, req *admin.KubernetesClusterCAsRequest) (*admin.KubernetesClusterCAs, error) {
	var result admin.KubernetesClusterCAs
	if err := a.call(ctx, methodRotateKubernetesClusterCAs, kubernetesClusterCAsParams{tenantID, req}, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// SweepKubernetesClusterCAs deletes the keys of replaced CAs that an earlier
// rotation could not delete.
func (a *Adapter) SweepKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) (*admin.KubernetesClusterCAs, error) {
	var result admin.KubernetesClusterCAs
	if err := a.call(ctx, methodSweepKubernetesClusterCAs, map[string]string{"tenantId": tenantID, "cluster_name": cluster}, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// DeleteKubernetesClusterCAs revokes the CAs of one of the tenant's clusters
// and destroys their keys.
func (a *Adapter) DeleteKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) error {
	return a.call(ctx, methodDeleteKubernetesClusterCAs, map[string]string{"tenantId": tenantID, "cluster_name": cluster}, nil)
}

// kubernetesRPCError maps the error of a Kubernetes cluster CA method back to
// the typed admin error, whose text the server sends as error data. Any other
// error, and any other method, gives nil.
func kubernetesRPCError(method string, rpcErr *JSONRPCError) error {
	switch method {
	case methodCreateKubernetesClusterCAs, methodGetKubernetesClusterCAs,
		methodRotateKubernetesClusterCAs, methodSweepKubernetesClusterCAs, methodDeleteKubernetesClusterCAs:
	default:
		return nil
	}
	msg, ok := rpcErr.Data.(string)
	if !ok {
		return nil
	}
	return admin.KubernetesClusterErrorFromMessage(msg)
}
