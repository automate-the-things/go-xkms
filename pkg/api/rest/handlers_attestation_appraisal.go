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
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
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

// respondAppraisal writes resp with status, or the response of err
// classified through apierrors.AttestationAppraisalClassOf.
func respondAppraisal[R any](w http.ResponseWriter, resp R, err error, status int) {
	if errors.Is(err, appraisal.ErrEvidenceRefused) {
		writeEvidenceRefused(w, err)
		return
	}
	respondClassified(w, resp, err, status, apierrors.AttestationAppraisalClassOf)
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

// respondAppraisalDeleted writes 204, or the response of err.
func respondAppraisalDeleted(w http.ResponseWriter, err error) {
	if err != nil {
		writeClassifiedError(w, err, apierrors.AttestationAppraisalClassOf)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// decodeAppraisal decodes the request body into req, answering 400 when it
// cannot.
func decodeAppraisal(w http.ResponseWriter, r *http.Request, req any) bool {
	if err := json.NewDecoder(r.Body).Decode(req); err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return false
	}
	return true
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
	respondAppraisal(w, resp, err, http.StatusOK)
}

// ListEndorsementsHandler handles GET /api/v1/attestation/endorsements.
func (h *AttestationAppraisalHandlers) ListEndorsementsHandler(w http.ResponseWriter, r *http.Request) {
	req := transport.ListAttestationEndorsementsRequest{
		Kind: appraisal.EndorsementKind(r.URL.Query().Get(wire.AttestationKindParam)),
	}
	resp, err := h.servicer.ListAttestationEndorsements(r.Context(), &req)
	respondAppraisal(w, resp, err, http.StatusOK)
}

// DeleteEndorsementHandler handles DELETE /api/v1/attestation/endorsements.
func (h *AttestationAppraisalHandlers) DeleteEndorsementHandler(w http.ResponseWriter, r *http.Request) {
	err := h.servicer.DeleteAttestationEndorsement(r.Context(), &transport.DeleteAttestationEndorsementRequest{Name: nameQuery(r)})
	respondAppraisalDeleted(w, err)
}

// PutReferenceValuesHandler handles PUT /api/v1/attestation/reference-values.
func (h *AttestationAppraisalHandlers) PutReferenceValuesHandler(w http.ResponseWriter, r *http.Request) {
	var req transport.PutAttestationReferenceValuesRequest
	if !decodeAppraisal(w, r, &req) {
		return
	}
	resp, err := h.servicer.PutAttestationReferenceValues(r.Context(), &req)
	respondAppraisal(w, resp, err, http.StatusOK)
}

// ListReferenceValuesHandler handles GET /api/v1/attestation/reference-values.
func (h *AttestationAppraisalHandlers) ListReferenceValuesHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := h.servicer.ListAttestationReferenceValues(r.Context())
	respondAppraisal(w, resp, err, http.StatusOK)
}

// GetReferenceValuesHandler handles
// GET /api/v1/attestation/reference-values/entry.
func (h *AttestationAppraisalHandlers) GetReferenceValuesHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := h.servicer.GetAttestationReferenceValues(r.Context(), &transport.GetAttestationReferenceValuesRequest{Name: nameQuery(r)})
	respondAppraisal(w, resp, err, http.StatusOK)
}

// DeleteReferenceValuesHandler handles
// DELETE /api/v1/attestation/reference-values/entry.
func (h *AttestationAppraisalHandlers) DeleteReferenceValuesHandler(w http.ResponseWriter, r *http.Request) {
	err := h.servicer.DeleteAttestationReferenceValues(r.Context(), &transport.DeleteAttestationReferenceValuesRequest{Name: nameQuery(r)})
	respondAppraisalDeleted(w, err)
}

// AppraiseHandler handles POST /api/v1/attestation/appraise.
func (h *AttestationAppraisalHandlers) AppraiseHandler(w http.ResponseWriter, r *http.Request) {
	var req transport.AppraiseAttestationQuoteRequest
	if !decodeAppraisal(w, r, &req) {
		return
	}
	resp, err := h.servicer.AppraiseAttestationQuote(r.Context(), &req)
	respondAppraisal(w, resp, err, http.StatusOK)
}

// AppraiseAndroidKeyHandler handles POST /api/v1/attestation/appraise/android-key.
func (h *AttestationAppraisalHandlers) AppraiseAndroidKeyHandler(w http.ResponseWriter, r *http.Request) {
	var req transport.AppraiseAndroidKeyAttestationRequest
	if !decodeAppraisal(w, r, &req) {
		return
	}
	resp, err := h.servicer.AppraiseAndroidKeyAttestation(r.Context(), &req)
	respondAppraisal(w, resp, err, http.StatusOK)
}

// AppraiseEKCertificateHandler handles POST /api/v1/attestation/appraise/ek-certificate.
func (h *AttestationAppraisalHandlers) AppraiseEKCertificateHandler(w http.ResponseWriter, r *http.Request) {
	var req transport.AppraiseEKCertificateRequest
	if !decodeAppraisal(w, r, &req) {
		return
	}
	resp, err := h.servicer.AppraiseEKCertificate(r.Context(), &req)
	respondAppraisal(w, resp, err, http.StatusOK)
}
