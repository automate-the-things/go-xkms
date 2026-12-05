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
	"net/http"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// AttestationVerdictHandlers serves the continuous attestation verdict
// verbs. Every verb is bound to the caller's tenant by the servicer
type AttestationVerdictHandlers struct {
	servicer transport.AttestationVerdictServicer
}

// NewAttestationVerdictHandlers returns the verdict handlers over servicer.
func NewAttestationVerdictHandlers(servicer transport.AttestationVerdictServicer) *AttestationVerdictHandlers {
	return &AttestationVerdictHandlers{servicer: servicer}
}

func respondVerdict[R any](w http.ResponseWriter, resp R, err error, status int) {
	respondClassified(w, resp, err, status, apierrors.VerdictClassOf)
}

// ReattestHandler serves POST /attestation/verdicts with a body
// {"device_id": ...}.
func (h *AttestationVerdictHandlers) ReattestHandler(w http.ResponseWriter, r *http.Request) {
	var req transport.AttestationVerdictRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return
	}
	resp, err := h.servicer.ReattestDevice(r.Context(), &req)
	respondVerdict(w, resp, err, http.StatusOK)
}
