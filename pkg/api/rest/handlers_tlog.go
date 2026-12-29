// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package rest

import (
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/internal/tlogerr"
)

// TransparencyLogHandlers serves a tenant's transparency logs (go-xkms#1601).
// Every route gates on transparency_log:get; the service requires an append's
// own permission, which the kind in the body selects, and binds every call to
// the caller's tenant.
type TransparencyLogHandlers struct {
	servicer transport.TransparencyLogServicer
}

// NewTransparencyLogHandlers returns the transparency log handlers over
// servicer.
func NewTransparencyLogHandlers(servicer transport.TransparencyLogServicer) *TransparencyLogHandlers {
	return &TransparencyLogHandlers{servicer: servicer}
}

// respondTransparencyLog writes resp, the leader a follower's refusal names,
// or the response of err classified through
// apierrors.TransparencyLogClientError.
func respondTransparencyLog[R any](h *TransparencyLogHandlers, w http.ResponseWriter, r *http.Request, resp R, err error, status int) {
	if err == nil {
		writeJSON(w, resp, status)
		return
	}
	if redirectToLeader(w, r, h.servicer, err) {
		return
	}
	class, shown, withheld := apierrors.TransparencyLogClientError(err)
	status = classifiedStatus(shown, class)
	if withheld {
		logWithheldError(w, err, status)
		shown = ErrInternalError
	}
	refusal := transparencyLogRefusal{ErrorResponse: ErrorResponse{
		Error: clientErrorText(w, shown, status),
		Code:  status,
	}}
	if !withheld {
		refusal.Reason, refusal.Details = tlogerr.Encode(err)
	}
	writeJSON(w, refusal, status)
}

// transparencyLogRefusal is an ErrorResponse with the fields of the typed
// error its Reason names, from which a client restores the error.
type transparencyLogRefusal struct {
	ErrorResponse
	Details map[string]string `json:"details,omitempty"`
}

// uintQuery reads the query parameters names as decimal numbers, answering
// 400 when one is missing or malformed.
func uintQuery(w http.ResponseWriter, r *http.Request, names ...string) ([]uint64, bool) {
	query := r.URL.Query()
	values := make([]uint64, len(names))
	for i, name := range names {
		v, err := strconv.ParseUint(query.Get(name), 10, 64)
		if err != nil {
			writeError(w, ErrInvalidRequest, http.StatusBadRequest)
			return nil, false
		}
		values[i] = v
	}
	return values, true
}

// AppendHandler handles POST /api/v1/transparency-log/{log}/entries. The log
// wire.TransparencyLogOfKind leaves the choice to the entry's kind.
func (h *TransparencyLogHandlers) AppendHandler(w http.ResponseWriter, r *http.Request) {
	var req transport.TransparencyLogAppendRequest
	if !decodeAppraisal(w, r, &req) {
		return
	}
	if log := chi.URLParam(r, "log"); log != wire.TransparencyLogOfKind {
		if req.Log != "" && req.Log != log {
			writeError(w, ErrInvalidRequest, http.StatusBadRequest)
			return
		}
		req.Log = log
	}
	resp, err := h.servicer.TransparencyLogAppend(r.Context(), &req)
	respondTransparencyLog(h, w, r, resp, err, http.StatusCreated)
}

// HeadHandler handles GET /api/v1/transparency-log/{log}/head.
func (h *TransparencyLogHandlers) HeadHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := h.servicer.TransparencyLogHead(r.Context(), &transport.TransparencyLogHeadRequest{
		TenantID: r.URL.Query().Get(wire.TransparencyLogTenantParam), Log: chi.URLParam(r, "log"),
	})
	respondTransparencyLog(h, w, r, resp, err, http.StatusOK)
}

// InclusionProofHandler handles
// GET /api/v1/transparency-log/{log}/inclusion-proof.
func (h *TransparencyLogHandlers) InclusionProofHandler(w http.ResponseWriter, r *http.Request) {
	n, ok := uintQuery(w, r, wire.TransparencyLogIndexParam, wire.TransparencyLogSizeParam)
	if !ok {
		return
	}
	resp, err := h.servicer.TransparencyLogInclusionProof(r.Context(), &transport.TransparencyLogInclusionProofRequest{
		TenantID: r.URL.Query().Get(wire.TransparencyLogTenantParam), Log: chi.URLParam(r, "log"), Index: n[0], Size: n[1],
	})
	respondTransparencyLog(h, w, r, resp, err, http.StatusOK)
}

// ConsistencyProofHandler handles
// GET /api/v1/transparency-log/{log}/consistency-proof.
func (h *TransparencyLogHandlers) ConsistencyProofHandler(w http.ResponseWriter, r *http.Request) {
	n, ok := uintQuery(w, r, wire.TransparencyLogSize1Param, wire.TransparencyLogSize2Param)
	if !ok {
		return
	}
	resp, err := h.servicer.TransparencyLogConsistencyProof(r.Context(), &transport.TransparencyLogConsistencyProofRequest{
		TenantID: r.URL.Query().Get(wire.TransparencyLogTenantParam), Log: chi.URLParam(r, "log"), Size1: n[0], Size2: n[1],
	})
	respondTransparencyLog(h, w, r, resp, err, http.StatusOK)
}
