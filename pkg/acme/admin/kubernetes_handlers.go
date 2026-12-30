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
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/gorilla/mux"
)

// tenantNotFoundDetail is the problem detail of a tenant the caller cannot
// reach.
const tenantNotFoundDetail = "Tenant not found"

// CreateTenantKubernetesClusterCAs handles POST /api/v1/tenants/{id}/kubernetes/clusters
func (h *TenantHandlers) CreateTenantKubernetesClusterCAs(w http.ResponseWriter, r *http.Request) {
	const op = "create Kubernetes cluster CAs"
	tenantID := mux.Vars(r)["id"]
	if !h.checkTenantAccess(w, r, op, tenantID) {
		return
	}
	var req KubernetesClusterCAsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeProblem(w, http.StatusBadRequest, "urn:trusted-ca:error:bad-request", "Invalid request body")
		return
	}
	cas, err := h.service.CreateKubernetesClusterCAs(r.Context(), tenantID, req)
	if err != nil {
		h.writeKubernetesError(w, op, tenantID, req.ClusterName, err)
		return
	}
	writeJSON(w, http.StatusCreated, cas)
}

// GetTenantKubernetesClusterCAs handles GET /api/v1/tenants/{id}/kubernetes/clusters/{cluster}
func (h *TenantHandlers) GetTenantKubernetesClusterCAs(w http.ResponseWriter, r *http.Request) {
	const op = "get Kubernetes cluster CAs"
	vars := mux.Vars(r)
	tenantID, cluster := vars["id"], vars["cluster"]
	if !h.checkTenantAccess(w, r, op, tenantID) {
		return
	}
	cas, err := h.service.GetKubernetesClusterCAs(r.Context(), tenantID, cluster)
	if err != nil {
		h.writeKubernetesError(w, op, tenantID, cluster, err)
		return
	}
	writeJSON(w, http.StatusOK, cas)
}

// RotateTenantKubernetesClusterCAs handles POST
// /api/v1/tenants/{id}/kubernetes/clusters/{cluster}/rotate. The path names
// the cluster; the body, which may be empty, carries only the validity.
func (h *TenantHandlers) RotateTenantKubernetesClusterCAs(w http.ResponseWriter, r *http.Request) {
	const op = "rotate Kubernetes cluster CAs"
	vars := mux.Vars(r)
	tenantID, cluster := vars["id"], vars["cluster"]
	if !h.checkTenantAccess(w, r, op, tenantID) {
		return
	}
	var req KubernetesClusterCAsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeProblem(w, http.StatusBadRequest, "urn:trusted-ca:error:bad-request", "Invalid request body")
		return
	}
	if req.ClusterName != "" && req.ClusterName != cluster {
		writeProblem(w, http.StatusBadRequest, "urn:trusted-ca:error:bad-request", "The body names another cluster than the path")
		return
	}
	req.ClusterName = cluster
	cas, err := h.service.RotateKubernetesClusterCAs(r.Context(), tenantID, req)
	if err != nil {
		h.writeKubernetesError(w, op, tenantID, cluster, err)
		return
	}
	writeJSON(w, http.StatusOK, cas)
}

// SweepTenantKubernetesClusterCAs handles POST
// /api/v1/tenants/{id}/kubernetes/clusters/{cluster}/sweep. It reads no body.
func (h *TenantHandlers) SweepTenantKubernetesClusterCAs(w http.ResponseWriter, r *http.Request) {
	const op = "sweep Kubernetes cluster CAs"
	vars := mux.Vars(r)
	tenantID, cluster := vars["id"], vars["cluster"]
	if !h.checkTenantAccess(w, r, op, tenantID) {
		return
	}
	cas, err := h.service.SweepKubernetesClusterCAs(r.Context(), tenantID, cluster)
	if err != nil {
		h.writeKubernetesError(w, op, tenantID, cluster, err)
		return
	}
	writeJSON(w, http.StatusOK, cas)
}

// DeleteTenantKubernetesClusterCAs handles DELETE /api/v1/tenants/{id}/kubernetes/clusters/{cluster}
func (h *TenantHandlers) DeleteTenantKubernetesClusterCAs(w http.ResponseWriter, r *http.Request) {
	const op = "delete Kubernetes cluster CAs"
	vars := mux.Vars(r)
	tenantID, cluster := vars["id"], vars["cluster"]
	if !h.checkTenantAccess(w, r, op, tenantID) {
		return
	}
	if err := h.service.DeleteKubernetesClusterCAs(r.Context(), tenantID, cluster); err != nil {
		h.writeKubernetesError(w, op, tenantID, cluster, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "Kubernetes cluster CAs deleted successfully"})
}

// writeKubernetesError answers a failed Kubernetes cluster CA operation. A
// refusal is answered with its own text, which the client adapters read back
// into the typed error. Any other fault is logged and answered with a fixed
// text, so no storage or key backend detail reaches the caller.
func (h *TenantHandlers) writeKubernetesError(w http.ResponseWriter, op, tenantID, cluster string, err error) {
	refusal := KubernetesClusterRefusal(err)
	switch {
	case refusal == nil:
		h.logger.Error("Kubernetes cluster CA operation failed",
			slog.String("op", op), slog.String("tenant", tenantID),
			slog.String("cluster", cluster), slog.Any("error", err))
		writeProblem(w, http.StatusInternalServerError, "urn:trusted-ca:error:internal", "The Kubernetes cluster CA operation failed")
	case errors.Is(refusal, ErrTenantNotFound):
		writeTenantNotFound(w)
	case IsKubernetesClusterUnserved(refusal):
		writeProblem(w, http.StatusNotImplemented, "urn:trusted-ca:error:not-implemented", refusal.Error())
	case IsNotFoundError(refusal):
		writeProblem(w, http.StatusNotFound, "urn:trusted-ca:error:not-found", refusal.Error())
	case IsAlreadyExistsError(refusal), errors.Is(refusal, ErrKubernetesClusterInterrupted):
		writeProblem(w, http.StatusConflict, "urn:trusted-ca:error:conflict", refusal.Error())
	default:
		writeProblem(w, http.StatusBadRequest, "urn:trusted-ca:error:bad-request", refusal.Error())
	}
}
