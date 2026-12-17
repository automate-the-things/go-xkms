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

	"github.com/go-chi/chi/v5"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// PairDeviceRequest pairs a device into the caller's tenant registry.
type PairDeviceRequest struct {
	// ID is the device's name in the tenant: one path-safe name.
	ID string `json:"id"`
	// Name is the human-readable device name.
	Name string `json:"name"`
	// IdentityKey is the device identity public key, SPKI DER (base64 in
	// JSON).
	IdentityKey []byte `json:"identity_key"`
	// AttestationProtocolVersion is the attestation model the device pairs
	// under.
	AttestationProtocolVersion int `json:"attestation_protocol_version,omitempty"`
}

// PairDeviceResponse names the device a pair recorded.
type PairDeviceResponse struct {
	ID string `json:"id"`
}

// writeDeviceError writes a device verb's error: a follower's not-leader
// redirect, else the status of its apierrors.DeviceClassOf class (500 when
// unclassified).
func writeDeviceError(w http.ResponseWriter, err error) {
	if nl, ok := xkms.AsNotLeader(err); ok {
		writeNotLeader(w, nl)
		return
	}
	writeClassifiedError(w, err, apierrors.DeviceClassOf)
}

// PairDeviceHandler handles POST /api/v1/devices: it pairs the body's device
// into the caller's tenant, gated on device:pair. The service stamps when and
// by whom; a body's own paired_at, paired_by or revoked_at are not read.
func (h *HandlerContext) PairDeviceHandler(w http.ResponseWriter, r *http.Request) {
	if h.xkmsService == nil {
		writeError(w, xkms.ErrNotInitialized, http.StatusServiceUnavailable)
		return
	}
	var req PairDeviceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return
	}
	err := h.xkmsService.DevicePair(r.Context(), &devicereg.Device{
		ID:                         req.ID,
		Name:                       req.Name,
		IdentityKey:                req.IdentityKey,
		AttestationProtocolVersion: req.AttestationProtocolVersion,
	})
	if err != nil {
		writeDeviceError(w, err)
		return
	}
	writeJSON(w, PairDeviceResponse{ID: req.ID}, http.StatusCreated)
}

// RevokeDeviceHandler handles POST /api/v1/devices/{id}/revoke: it revokes
// the caller's tenant's device {id}, gated on device:revoke. A device already
// revoked keeps its first revocation time and the call succeeds.
func (h *HandlerContext) RevokeDeviceHandler(w http.ResponseWriter, r *http.Request) {
	if h.xkmsService == nil {
		writeError(w, xkms.ErrNotInitialized, http.StatusServiceUnavailable)
		return
	}
	if err := h.xkmsService.DeviceRevoke(r.Context(), chi.URLParam(r, "id")); err != nil {
		writeDeviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
