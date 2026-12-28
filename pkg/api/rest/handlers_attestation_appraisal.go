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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// AttestationAppraisalHandlers serves the attestation Verifier API
// (go-xkms#1660): a tenant's endorsements and reference values, and quote
// appraisal. The routes gate each verb on its permission; the service binds
// every call to the caller's tenant.
type AttestationAppraisalHandlers struct {
	servicer transport.AttestationAppraisalServicer
}

// NewAttestationAppraisalHandlers returns the appraisal handlers over
// servicer.
func NewAttestationAppraisalHandlers(servicer transport.AttestationAppraisalServicer) *AttestationAppraisalHandlers {
	return &AttestationAppraisalHandlers{servicer: servicer}
}

// leaderEndpointResolver resolves the leader's advertised API endpoint for a
// protocol; *xkms.XKMSService implements it.
type leaderEndpointResolver interface {
	ClusterLeaderEndpoint(ctx context.Context, protocol string) (string, error)
}

// redirectToLeader answers a write that reached a Raft follower with 421 and
// the leader's API endpoint for the protocol r arrived on (QUIC is HTTP/3 on
// these handlers, REST otherwise), so the client can retry on the leader. An
// unresolved endpoint is omitted. It reports whether err was a not-leader
// error.
func (h *AttestationAppraisalHandlers) redirectToLeader(w http.ResponseWriter, r *http.Request, err error) bool {
	return redirectToLeader(w, r, h.servicer, err)
}

// redirectToLeader is the redirect of every handler whose servicer may be a
// leaderEndpointResolver.
func redirectToLeader(w http.ResponseWriter, r *http.Request, servicer any, err error) bool {
	nl, ok := xkms.AsNotLeader(err)
	if !ok {
		return false
	}
	if resolver, ok := servicer.(leaderEndpointResolver); ok && nl.LeaderAPIAddress == "" {
		protocol := transport.APIProtocolREST
		if r.ProtoMajor == 3 {
			protocol = transport.APIProtocolQUIC
		}
		if addr, resolveErr := resolver.ClusterLeaderEndpoint(r.Context(), protocol); resolveErr == nil {
			nl.LeaderAPIAddress = addr
		}
	}
	writeNotLeader(w, nl)
	return true
}

// respondAppraisal writes resp with status, or the response of err
// classified through apierrors.AttestationAppraisalClassOf. The caller has
// already answered a not-leader error through redirectToLeader.
func respondAppraisal[R any](w http.ResponseWriter, resp R, err error, status int) {
	if errors.Is(err, appraisal.ErrEvidenceRefused) {
		writeEvidenceRefused(w, err)
		return
	}
	respondClassified(w, resp, appraisalClientError(w, err), status, apierrors.AttestationAppraisalClassOf)
}

// appraisalClientError returns the error the client is shown for err,
// logging the cause server-side when its text is withheld.
func appraisalClientError(w http.ResponseWriter, err error) error {
	shown, withheld := apierrors.AttestationAppraisalClientError(err)
	if withheld {
		status := http.StatusServiceUnavailable
		switch {
		case errors.Is(shown, xkms.ErrKeyNotFound):
			status = http.StatusConflict
		case !errors.Is(shown, appraisal.ErrStoreUnavailable):
			status = http.StatusBadRequest
		}
		logWithheldError(w, err, status)
	}
	return shown
}

// writeEvidenceRefused writes 400 for a refused device evidence, with
// appraisal.EvidenceRefusedCode as the reason a remote client restores.
func writeEvidenceRefused(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	resp := ErrorResponse{
		Error:  clientErrorText(w, err, http.StatusBadRequest),
		Code:   http.StatusBadRequest,
		Reason: appraisal.EvidenceRefusedCode,
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// respondAppraisalDeleted writes 204, or the response of err. As for
// respondAppraisal, a not-leader error does not reach it.
func respondAppraisalDeleted(w http.ResponseWriter, err error) {
	if err != nil {
		writeClassifiedError(w, appraisalClientError(w, err), apierrors.AttestationAppraisalClassOf)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// decodeAppraisal decodes the request body into req, answering 400 when it
// cannot.
func decodeAppraisal(w http.ResponseWriter, r *http.Request, req any) bool {
	dec := json.NewDecoder(r.Body)
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil || !isJSONObject(raw) || dec.Decode(&struct{}{}) != io.EOF {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return false
	}
	if err := json.Unmarshal(raw, req); err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return false
	}
	return true
}

// isJSONObject reports whether raw, one decoded JSON value, is an object.
func isJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func nameQuery(r *http.Request) string {
	return r.URL.Query().Get(wire.AttestationNameParam)
}

// PutEndorsementHandler handles PUT /api/v1/attestation/endorsements.
func (h *AttestationAppraisalHandlers) PutEndorsementHandler(w http.ResponseWriter, r *http.Request) {
	var req transport.PutAttestationEndorsementRequest
	if !decodeAppraisal(w, r, &req) {
		return
	}
	resp, err := h.servicer.PutAttestationEndorsement(r.Context(), &req)
	if h.redirectToLeader(w, r, err) {
		return
	}
	respondAppraisal(w, resp, err, http.StatusOK)
}

// ListEndorsementsHandler handles GET /api/v1/attestation/endorsements.
func (h *AttestationAppraisalHandlers) ListEndorsementsHandler(w http.ResponseWriter, r *http.Request) {
	req := transport.ListAttestationEndorsementsRequest{
		Kind: appraisal.EndorsementKind(r.URL.Query().Get(wire.AttestationKindParam)),
	}
	resp, err := h.servicer.ListAttestationEndorsements(r.Context(), &req)
	if h.redirectToLeader(w, r, err) {
		return
	}
	respondAppraisal(w, resp, err, http.StatusOK)
}

// DeleteEndorsementHandler handles DELETE /api/v1/attestation/endorsements.
func (h *AttestationAppraisalHandlers) DeleteEndorsementHandler(w http.ResponseWriter, r *http.Request) {
	err := h.servicer.DeleteAttestationEndorsement(r.Context(), &transport.DeleteAttestationEndorsementRequest{Name: nameQuery(r)})
	if h.redirectToLeader(w, r, err) {
		return
	}
	respondAppraisalDeleted(w, err)
}

// PutReferenceValuesHandler handles PUT /api/v1/attestation/reference-values.
func (h *AttestationAppraisalHandlers) PutReferenceValuesHandler(w http.ResponseWriter, r *http.Request) {
	var req transport.PutAttestationReferenceValuesRequest
	if !decodeAppraisal(w, r, &req) {
		return
	}
	resp, err := h.servicer.PutAttestationReferenceValues(r.Context(), &req)
	if h.redirectToLeader(w, r, err) {
		return
	}
	respondAppraisal(w, resp, err, http.StatusOK)
}

// ListReferenceValuesHandler handles GET /api/v1/attestation/reference-values.
func (h *AttestationAppraisalHandlers) ListReferenceValuesHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := h.servicer.ListAttestationReferenceValues(r.Context())
	if h.redirectToLeader(w, r, err) {
		return
	}
	respondAppraisal(w, resp, err, http.StatusOK)
}

// GetReferenceValuesHandler handles
// GET /api/v1/attestation/reference-values/entry.
func (h *AttestationAppraisalHandlers) GetReferenceValuesHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := h.servicer.GetAttestationReferenceValues(r.Context(), &transport.GetAttestationReferenceValuesRequest{Name: nameQuery(r)})
	if h.redirectToLeader(w, r, err) {
		return
	}
	respondAppraisal(w, resp, err, http.StatusOK)
}

// DeleteReferenceValuesHandler handles
// DELETE /api/v1/attestation/reference-values/entry.
func (h *AttestationAppraisalHandlers) DeleteReferenceValuesHandler(w http.ResponseWriter, r *http.Request) {
	err := h.servicer.DeleteAttestationReferenceValues(r.Context(), &transport.DeleteAttestationReferenceValuesRequest{Name: nameQuery(r)})
	if h.redirectToLeader(w, r, err) {
		return
	}
	respondAppraisalDeleted(w, err)
}

// AppraiseHandler handles POST /api/v1/attestation/appraise.
func (h *AttestationAppraisalHandlers) AppraiseHandler(w http.ResponseWriter, r *http.Request) {
	var req transport.AppraiseAttestationQuoteRequest
	if !decodeAppraisal(w, r, &req) {
		return
	}
	resp, err := h.servicer.AppraiseAttestationQuote(r.Context(), &req)
	if h.redirectToLeader(w, r, err) {
		return
	}
	respondAppraisal(w, resp, err, http.StatusOK)
}
