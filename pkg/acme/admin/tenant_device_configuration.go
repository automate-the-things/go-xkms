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

package admin

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
)

// maxDeviceConfigurationBody bounds the body of a definition: the template
// (base64 in JSON) and the device's EK. It is the device's download limit
// (4 MiB, pkg/acme/client) with room for the base64 encoding, so the server
// stores no template a device would refuse to download.
const maxDeviceConfigurationBody = 6 << 20

// maxDeviceConfigurationTemplate is the largest template a definition
// stores: the device's download limit (pkg/acme/client
// maxDeviceConfigurationSize).
const maxDeviceConfigurationTemplate = 4 << 20

const problemDeviceConfigurationNotFound = "urn:trusted-ca:error:not-found"

// DeviceConfigurationStore keeps the device configurations a tenant defines
// for enroll-01 (deviceconfig.Store). Delete removes a configuration only
// when it belongs to the tenant named.
type DeviceConfigurationStore interface {
	Put(ctx context.Context, cfg *deviceconfig.DeviceConfiguration) error
	Delete(ctx context.Context, tenantID string, id uint64) error
	// Lookup returns the configuration tenantID holds for the EK and MAC, or
	// deviceconfig.ErrNoConfiguration.
	Lookup(ctx context.Context, tenantID string, ekPub crypto.PublicKey, mac net.HardwareAddr) (*deviceconfig.DeviceConfiguration, error)
}

var _ DeviceConfigurationStore = (*deviceconfig.Store)(nil)

// DefineDeviceConfigurationRequest is the body of
// POST /tenants/{id}/device-configurations: the device's MAC, its EK as the
// PKIX DER of the public key (base64) or the SHA-256 of that DER (hex), never
// both, and the template the device downloads once enroll-01 matched it.
type DefineDeviceConfigurationRequest struct {
	MAC         string `json:"mac"`
	EKPublicKey []byte `json:"ek_public_key,omitempty"`
	EKSHA256    string `json:"ek_sha256,omitempty"`
	Template    []byte `json:"template"`
}

// DeviceConfigurationResponse describes a stored device configuration. ID
// (decimal) names it in DELETE /tenants/{id}/device-configurations/{configId}.
type DeviceConfigurationResponse struct {
	ID       string `json:"id"`
	Tenant   string `json:"tenant"`
	MAC      string `json:"mac"`
	EKSHA256 string `json:"ek_sha256"`
}

// WithDeviceConfigurations sets the store the device-configuration routes
// define and delete configurations in. Without one the routes answer 501.
func (h *TenantHandlers) WithDeviceConfigurations(store DeviceConfigurationStore) *TenantHandlers {
	h.deviceConfigurations = store
	return h
}

// DefineTenantDeviceConfiguration handles
// POST /api/v1/tenants/{id}/device-configurations: it defines the
// configuration a device of the tenant downloads over enroll-01. The route
// gates on the configure-devices permission,
// acme_device_configurations:configure.
func (h *TenantHandlers) DefineTenantDeviceConfiguration(w http.ResponseWriter, r *http.Request) {
	tenantID := mux.Vars(r)["id"]

	if !h.checkTenantAccess(w, r, "define device configuration", tenantID) {
		return
	}
	if h.deviceConfigurations == nil {
		writeProblem(w, http.StatusNotImplemented, problemNotImplemented, "Device configurations are not configured")
		return
	}

	var body DefineDeviceConfigurationRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDeviceConfigurationBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeProblem(w, http.StatusRequestEntityTooLarge, problemBadRequest, "Request body is too large")
			return
		}
		writeProblem(w, http.StatusBadRequest, problemBadRequest, "Invalid request body")
		return
	}
	if len(body.Template) == 0 {
		writeProblem(w, http.StatusBadRequest, problemBadRequest, "template is required: the configuration the device downloads")
		return
	}
	if len(body.Template) > maxDeviceConfigurationTemplate {
		writeProblem(w, http.StatusRequestEntityTooLarge, problemBadRequest, "template is larger than a device downloads (4 MiB)")
		return
	}
	cfg := &deviceconfig.DeviceConfiguration{
		TenantID:    tenantID,
		MAC:         body.MAC,
		EKPublicKey: body.EKPublicKey,
		Template:    body.Template,
	}
	if body.EKSHA256 != "" {
		digest, err := hex.DecodeString(body.EKSHA256)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, problemBadRequest, "ek_sha256 must be the hex SHA-256 of the EK public key")
			return
		}
		cfg.EKDigest = digest
	}
	if err := cfg.Validate(); err != nil {
		writeProblem(w, http.StatusBadRequest, problemBadRequest, deviceConfigurationInvalid(err))
		return
	}

	if err := h.deviceConfigurations.Put(r.Context(), cfg); err != nil {
		if errors.Is(err, deviceconfig.ErrDuplicateConfiguration) {
			writeProblem(w, http.StatusConflict, problemConflict, "The tenant already defined a configuration for this MAC and EK")
			return
		}
		h.logger.Error("failed to store device configuration",
			slog.String("tenant", tenantID), slog.String("mac", cfg.MAC), slog.String("error", err.Error()))
		writeProblem(w, http.StatusInternalServerError, problemInternal, "Failed to store the device configuration")
		return
	}

	digest := cfg.EKDigest
	if len(digest) == 0 {
		sum := sha256.Sum256(cfg.EKPublicKey)
		digest = sum[:]
	}
	resp := DeviceConfigurationResponse{
		ID:       strconv.FormatUint(cfg.EntityID(), 10),
		Tenant:   cfg.TenantID,
		MAC:      cfg.MAC,
		EKSHA256: hex.EncodeToString(digest),
	}
	h.logger.Info("device configuration defined",
		slog.String("tenant", tenantID),
		slog.String("principal", GetUserFromContext(r.Context()).UserID),
		slog.String("id", resp.ID),
		slog.String("mac", resp.MAC),
		slog.String("ek_sha256", resp.EKSHA256))
	writeJSON(w, http.StatusCreated, resp)
}

// DeleteTenantDeviceConfiguration handles
// DELETE /api/v1/tenants/{id}/device-configurations/{configId}. A
// configuration of another tenant is not found. The route gates on the
// configure-devices permission, acme_device_configurations:configure.
func (h *TenantHandlers) DeleteTenantDeviceConfiguration(w http.ResponseWriter, r *http.Request) {
	tenantID := mux.Vars(r)["id"]

	if !h.checkTenantAccess(w, r, "delete device configuration", tenantID) {
		return
	}
	if h.deviceConfigurations == nil {
		writeProblem(w, http.StatusNotImplemented, problemNotImplemented, "Device configurations are not configured")
		return
	}
	id, err := strconv.ParseUint(mux.Vars(r)["configId"], 10, 64)
	if err != nil || id == 0 {
		writeProblem(w, http.StatusBadRequest, problemBadRequest, "configId must be the configuration's decimal ID")
		return
	}

	if err := h.deviceConfigurations.Delete(r.Context(), tenantID, id); err != nil {
		if errors.Is(err, deviceconfig.ErrNoConfiguration) {
			writeProblem(w, http.StatusNotFound, problemDeviceConfigurationNotFound, "Device configuration not found")
			return
		}
		h.logger.Error("failed to delete device configuration",
			slog.String("tenant", tenantID), slog.Uint64("id", id), slog.String("error", err.Error()))
		writeProblem(w, http.StatusInternalServerError, problemInternal, "Failed to delete the device configuration")
		return
	}

	h.logger.Info("device configuration deleted",
		slog.String("tenant", tenantID),
		slog.String("principal", GetUserFromContext(r.Context()).UserID),
		slog.Uint64("id", id))
	w.WriteHeader(http.StatusNoContent)
}

// deviceConfigurationInvalid names what a definition got wrong, from the
// record's validation error; it never echoes the request.
func deviceConfigurationInvalid(err error) string {
	switch {
	case errors.Is(err, deviceconfig.ErrInvalidMAC):
		return "mac must be an EUI-48 MAC address"
	case errors.Is(err, deviceconfig.ErrEKRequired):
		return "ek_public_key or ek_sha256 is required"
	case errors.Is(err, deviceconfig.ErrEKAmbiguous):
		return "set ek_public_key or ek_sha256, not both"
	case errors.Is(err, deviceconfig.ErrInvalidEKDigest):
		return "ek_sha256 must be 32 bytes (SHA-256)"
	case errors.Is(err, deviceconfig.ErrInvalidEKPublicKey):
		return "ek_public_key is not a PKIX public key"
	default:
		return "Invalid device configuration"
	}
}
