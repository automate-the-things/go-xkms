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

package admin

import (
	"context"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
)

// KubernetesClusterCAsRequest names a Kubernetes cluster of a tenant and the
// validity of the CAs to make for it.
type KubernetesClusterCAsRequest struct {
	// ClusterName is the cluster's name within the tenant.
	ClusterName string `json:"cluster_name"`
	// ValidityYears is the validity of the new CAs; 0 leaves it to the server.
	ValidityYears int `json:"validity_years,omitempty"`
	// KeyAlgorithm is the algorithm of the new keys, "ECDSA-P-384" for example.
	// Empty means ECDSA on P-256 for a new cluster, and on a rotation the
	// algorithm of the CA each key replaces.
	KeyAlgorithm string `json:"key_algorithm,omitempty"`
}

// KubernetesCAInfo describes one CA of a Kubernetes cluster.
type KubernetesCAInfo struct {
	ID             string    `json:"id"`
	Purpose        string    `json:"purpose"`
	CommonName     string    `json:"common_name"`
	SerialNumber   string    `json:"serial_number,omitempty"`
	KeyAlgorithm   string    `json:"key_algorithm,omitempty"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	Status         string    `json:"status"`
	CertificatePEM string    `json:"certificate_pem,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// KubernetesClusterCAs holds the CAs of one Kubernetes cluster of a tenant.
type KubernetesClusterCAs struct {
	ClusterName  string            `json:"cluster_name"`
	ClusterCA    *KubernetesCAInfo `json:"cluster_ca,omitempty"`
	FrontProxyCA *KubernetesCAInfo `json:"front_proxy_ca,omitempty"`
	// Previous lists the CAs earlier rotations replaced.
	Previous []*KubernetesCAInfo `json:"previous,omitempty"`
	// PendingDeletion holds the CAs that issue nothing but whose key the key
	// backend still holds, because deleting it failed.
	// SweepKubernetesClusterCAs deletes those keys.
	PendingDeletion []*KubernetesCAInfo `json:"pending_deletion,omitempty"`
}

// kubernetesClusterTransportRequest names the tenant and the cluster, and on
// create and rotate carries the validity and the key algorithm.
type kubernetesClusterTransportRequest struct {
	TenantID      string `json:"tenantId"`
	ClusterName   string `json:"cluster_name"`
	ValidityYears int    `json:"validity_years,omitempty"`
	KeyAlgorithm  string `json:"key_algorithm,omitempty"`
}

func (c *tenantCAClient) CreateKubernetesClusterCAs(ctx context.Context, tenantID string, req *KubernetesClusterCAsRequest) (*KubernetesClusterCAs, error) {
	const op = "admin.tenant.ca.CreateKubernetesClusterCAs"
	if req == nil {
		return nil, errors.NewInvalidInput(op, "request cannot be nil")
	}
	return c.kubernetesClusterCAs(ctx, op, "createKubernetesClusterCAs", tenantID, *req)
}

func (c *tenantCAClient) GetKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) (*KubernetesClusterCAs, error) {
	return c.kubernetesClusterCAs(ctx, "admin.tenant.ca.GetKubernetesClusterCAs", "getKubernetesClusterCAs",
		tenantID, KubernetesClusterCAsRequest{ClusterName: cluster})
}

func (c *tenantCAClient) RotateKubernetesClusterCAs(ctx context.Context, tenantID string, req *KubernetesClusterCAsRequest) (*KubernetesClusterCAs, error) {
	const op = "admin.tenant.ca.RotateKubernetesClusterCAs"
	if req == nil {
		return nil, errors.NewInvalidInput(op, "request cannot be nil")
	}
	return c.kubernetesClusterCAs(ctx, op, "rotateKubernetesClusterCAs", tenantID, *req)
}

func (c *tenantCAClient) SweepKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) (*KubernetesClusterCAs, error) {
	return c.kubernetesClusterCAs(ctx, "admin.tenant.ca.SweepKubernetesClusterCAs", "sweepKubernetesClusterCAs",
		tenantID, KubernetesClusterCAsRequest{ClusterName: cluster})
}

func (c *tenantCAClient) DeleteKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) error {
	_, err := c.requestKubernetesCluster(ctx, "admin.tenant.ca.DeleteKubernetesClusterCAs", "deleteKubernetesClusterCAs",
		tenantID, KubernetesClusterCAsRequest{ClusterName: cluster})
	return err
}

// kubernetesClusterCAs sends one operation and decodes the CAs it answers.
func (c *tenantCAClient) kubernetesClusterCAs(ctx context.Context, op, method, tenantID string, req KubernetesClusterCAsRequest) (*KubernetesClusterCAs, error) {
	raw, err := c.requestKubernetesCluster(ctx, op, method, tenantID, req)
	if err != nil {
		return nil, err
	}
	var result KubernetesClusterCAs
	if err := mapResponse(raw, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// requestKubernetesCluster sends one operation. It refuses a tenant ID or a
// cluster name that is empty or cannot stand as one URL path segment, before
// anything is sent.
func (c *tenantCAClient) requestKubernetesCluster(ctx context.Context, op, method, tenantID string, req KubernetesClusterCAsRequest) (interface{}, error) {
	if tenantID == "" {
		return nil, errors.NewInvalidInput(op, "tenant ID cannot be empty")
	}
	if err := checkTenantIDSegment(tenantID); err != nil {
		return nil, errors.NewInvalidInput(op, err.Error())
	}
	if req.ClusterName == "" {
		return nil, errors.NewInvalidInput(op, "cluster name cannot be empty")
	}
	if err := checkPathSegment("cluster name", req.ClusterName); err != nil {
		return nil, errors.NewInvalidInput(op, err.Error())
	}
	return c.transport.Request(ctx, tenantCAService, method, &kubernetesClusterTransportRequest{
		TenantID:      tenantID,
		ClusterName:   req.ClusterName,
		ValidityYears: req.ValidityYears,
		KeyAlgorithm:  req.KeyAlgorithm,
	})
}
