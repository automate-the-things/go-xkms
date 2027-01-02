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
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// mcpCodeNotServed is the JSON-RPC error code of an operation this server
// cannot carry out at all, as gRPC answers Unimplemented and REST 501.
const mcpCodeNotServed = -32005

// mcpRefusal is a refusal whose text the caller may read, with the JSON-RPC
// error code and message that answer it.
type mcpRefusal struct {
	refusal error
	code    int
	message string
}

// Error returns the text of the refusal.
func (e *mcpRefusal) Error() string { return e.refusal.Error() }

// Unwrap returns the refusal.
func (e *mcpRefusal) Unwrap() error { return e.refusal }

// mcpCreateKubernetesClusterCAs makes the CAs of one of the tenant's Kubernetes
// clusters. The tenant service checks that the caller may reach the tenant.
func (s *MultiProtocolServer) mcpCreateKubernetesClusterCAs(ctx context.Context, params json.RawMessage) (interface{}, error) {
	if s.tenantService == nil {
		return nil, caerrors.InternalServerError("tenant service not available")
	}
	var p struct {
		TenantID string `json:"tenantId"`
		admin.KubernetesClusterCAsRequest
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, fmt.Errorf("%w: %s", errMCPInvalidParams, err.Error())
	}
	cas, err := s.tenantService.CreateKubernetesClusterCAs(ctx, p.TenantID, p.KubernetesClusterCAsRequest)
	if err != nil {
		return nil, mcpKubernetesError(err)
	}
	return cas, nil
}

// mcpGetKubernetesClusterCAs returns the CAs of one of the tenant's clusters.
func (s *MultiProtocolServer) mcpGetKubernetesClusterCAs(ctx context.Context, params json.RawMessage) (interface{}, error) {
	if s.tenantService == nil {
		return nil, caerrors.InternalServerError("tenant service not available")
	}
	var p struct {
		TenantID    string `json:"tenantId"`
		ClusterName string `json:"cluster_name"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, fmt.Errorf("%w: %s", errMCPInvalidParams, err.Error())
	}
	cas, err := s.tenantService.GetKubernetesClusterCAs(ctx, p.TenantID, p.ClusterName)
	if err != nil {
		return nil, mcpKubernetesError(err)
	}
	return cas, nil
}

// mcpRotateKubernetesClusterCAs replaces the CAs of one of the tenant's
// clusters.
func (s *MultiProtocolServer) mcpRotateKubernetesClusterCAs(ctx context.Context, params json.RawMessage) (interface{}, error) {
	if s.tenantService == nil {
		return nil, caerrors.InternalServerError("tenant service not available")
	}
	var p struct {
		TenantID string `json:"tenantId"`
		admin.KubernetesClusterCAsRequest
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, fmt.Errorf("%w: %s", errMCPInvalidParams, err.Error())
	}
	cas, err := s.tenantService.RotateKubernetesClusterCAs(ctx, p.TenantID, p.KubernetesClusterCAsRequest)
	if err != nil {
		return nil, mcpKubernetesError(err)
	}
	return cas, nil
}

// mcpSweepKubernetesClusterCAs deletes the keys of replaced CAs that an
// earlier rotation could not delete.
func (s *MultiProtocolServer) mcpSweepKubernetesClusterCAs(ctx context.Context, params json.RawMessage) (interface{}, error) {
	if s.tenantService == nil {
		return nil, caerrors.InternalServerError("tenant service not available")
	}
	var p struct {
		TenantID    string `json:"tenantId"`
		ClusterName string `json:"cluster_name"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, fmt.Errorf("%w: %s", errMCPInvalidParams, err.Error())
	}
	cas, err := s.tenantService.SweepKubernetesClusterCAs(ctx, p.TenantID, p.ClusterName)
	if err != nil {
		return nil, mcpKubernetesError(err)
	}
	return cas, nil
}

// mcpDeleteKubernetesClusterCAs revokes the CAs of one of the tenant's clusters
// and destroys their keys.
func (s *MultiProtocolServer) mcpDeleteKubernetesClusterCAs(ctx context.Context, params json.RawMessage) (interface{}, error) {
	if s.tenantService == nil {
		return nil, caerrors.InternalServerError("tenant service not available")
	}
	var p struct {
		TenantID    string `json:"tenantId"`
		ClusterName string `json:"cluster_name"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, fmt.Errorf("%w: %s", errMCPInvalidParams, err.Error())
	}
	if err := s.tenantService.DeleteKubernetesClusterCAs(ctx, p.TenantID, p.ClusterName); err != nil {
		return nil, mcpKubernetesError(err)
	}
	return struct{}{}, nil
}

// mcpKubernetesError returns the refusal err carries with its JSON-RPC code,
// or err itself, which handleMCP logs and withholds from the caller.
func mcpKubernetesError(err error) error {
	refusal := admin.KubernetesClusterRefusal(err)
	switch {
	case refusal == nil:
		return err
	case admin.IsKubernetesClusterUnserved(refusal):
		return &mcpRefusal{refusal, mcpCodeNotServed, "Not implemented"}
	case errors.Is(refusal, admin.ErrKubernetesClusterExists),
		errors.Is(refusal, admin.ErrKubernetesClusterInterrupted):
		return &mcpRefusal{refusal, -32004, "Conflict"}
	case errors.Is(refusal, admin.ErrKubernetesKeyAlgorithmNotAllowed),
		caerrors.IsType(refusal, caerrors.Malformed):
		return &mcpRefusal{refusal, -32602, "Invalid params"}
	}
	return &mcpRefusal{refusal, -32001, "Not found"}
}
