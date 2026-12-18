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

// ShareDeviceRequest names the subject a share grants, or an unshare
// withdraws, use of the device in the path.
type ShareDeviceRequest struct {
	// Subject is the identity granted use of the device: 1 to 256 bytes of
	// UTF-8 with no control character.
	Subject string `json:"subject"`
}

// SyncDevicesResponse carries the caller's tenant's device records, active
// and revoked, with their shares, ordered by ID.
type SyncDevicesResponse struct {
	Devices []*devicereg.Device `json:"devices"`
}

// writeDeviceError writes a device verb's error: a follower's not-leader
// redirect, else the status of its apierrors.DeviceClassOf class (500 when
// unclassified).
func writeDeviceError(w http.ResponseWriter, err error) {
	if writeUnauthenticated(w, err) {
		return
	}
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

// decodeShareRequest reads a share or unshare body, writing 400 and
// returning false when it is not one.
func decodeShareRequest(w http.ResponseWriter, r *http.Request) (ShareDeviceRequest, bool) {
	var req ShareDeviceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return req, false
	}
	return req, true
}

// ShareDeviceHandler handles POST /api/v1/devices/{id}/share: it grants the
// body's subject use of the caller's tenant's device {id}, gated on
// device:share. The service stamps when and by whom; a revoked device cannot
// be shared, and a subject already shared keeps its first share.
func (h *HandlerContext) ShareDeviceHandler(w http.ResponseWriter, r *http.Request) {
	if h.xkmsService == nil {
		writeError(w, xkms.ErrNotInitialized, http.StatusServiceUnavailable)
		return
	}
	req, ok := decodeShareRequest(w, r)
	if !ok {
		return
	}
	if err := h.xkmsService.DeviceShare(r.Context(), chi.URLParam(r, "id"), req.Subject); err != nil {
		writeDeviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// UnshareDeviceHandler handles POST /api/v1/devices/{id}/unshare: it
// withdraws the body's subject's use of the caller's tenant's device {id},
// gated on device:share. A subject the device is not shared with is a
// success.
func (h *HandlerContext) UnshareDeviceHandler(w http.ResponseWriter, r *http.Request) {
	if h.xkmsService == nil {
		writeError(w, xkms.ErrNotInitialized, http.StatusServiceUnavailable)
		return
	}
	req, ok := decodeShareRequest(w, r)
	if !ok {
		return
	}
	if err := h.xkmsService.DeviceUnshare(r.Context(), chi.URLParam(r, "id"), req.Subject); err != nil {
		writeDeviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SyncDevicesHandler handles GET /api/v1/devices: the caller's tenant's
// device records with their shares, gated on device:sync.
func (h *HandlerContext) SyncDevicesHandler(w http.ResponseWriter, r *http.Request) {
	if h.xkmsService == nil {
		writeError(w, xkms.ErrNotInitialized, http.StatusServiceUnavailable)
		return
	}
	devices, err := h.xkmsService.DeviceSync(r.Context())
	if err != nil {
		writeDeviceError(w, err)
		return
	}
	if devices == nil {
		devices = []*devicereg.Device{}
	}
	writeJSON(w, SyncDevicesResponse{Devices: devices}, http.StatusOK)
}
