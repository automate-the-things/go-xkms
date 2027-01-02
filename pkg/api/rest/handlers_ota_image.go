// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// OTAImageKeyRequest creates or rotates a board's OTA image-signing key. The
// board id is the {board} path parameter.
type OTAImageKeyRequest struct {
	Backend string `json:"backend,omitempty"`
	// Algorithm must be "ES256"; empty selects it.
	Algorithm string `json:"algorithm,omitempty"`
	// The fields of a key pair, nil when the caller left them out. The service
	// refuses a request that sets one (transport.OTAImageKeyRequest).
	PostQuantumBackend *string `json:"post_quantum_backend,omitzero"`
	HSSLevels          *uint32 `json:"hss_levels,omitzero"`
	LMSType            *string `json:"lms_type,omitzero"`
	LMOTSType          *string `json:"lmots_type,omitzero"`
}

// OTAImageSignRequest signs an OTA image, or its SHA-256 digest, with the
// current version of a board's OTA image-signing key.
type OTAImageSignRequest struct {
	Backend string `json:"backend,omitempty"`
	Data    []byte `json:"data"`
	// DataIsDigest states that Data is already the image's SHA-256 digest.
	DataIsDigest bool `json:"data_is_digest,omitempty"`
	// PostQuantumData is what the HSS/LMS key of a pair signs, nil when
	// the caller left it out. The service refuses a request that sets it.
	PostQuantumData []byte `json:"post_quantum_data,omitzero"`
}

// otaRequest is an OTA image-key request body.
type otaRequest interface {
	bodyBackend() string
}

func (req *OTAImageKeyRequest) bodyBackend() string  { return req.Backend }
func (req *OTAImageSignRequest) bodyBackend() string { return req.Backend }

// serviceRequest returns the service's form of req for board's key in backend.
func (req *OTAImageKeyRequest) serviceRequest(backend, board string) *transport.OTAImageKeyRequest {
	return &transport.OTAImageKeyRequest{
		Backend:            backend,
		BoardID:            board,
		Algorithm:          req.Algorithm,
		PostQuantumBackend: req.PostQuantumBackend,
		HSSLevels:          req.HSSLevels,
		LMSType:            req.LMSType,
		LMOTSType:          req.LMOTSType,
	}
}

// serviceRequest returns the service's form of req for board's key in backend.
func (req *OTAImageSignRequest) serviceRequest(backend, board string) *transport.OTAImageSignRequest {
	return &transport.OTAImageSignRequest{
		Backend:         backend,
		BoardID:         board,
		Data:            req.Data,
		DataIsDigest:    req.DataIsDigest,
		PostQuantumData: req.PostQuantumData,
	}
}

// otaImageKeyQuery reads the fields of a key request from the query of a GET,
// which has no body. They have the names of the body's fields.
func otaImageKeyQuery(query url.Values) (*OTAImageKeyRequest, error) {
	req := &OTAImageKeyRequest{
		Backend:   query.Get("backend"),
		Algorithm: query.Get("algorithm"),
	}
	for name, field := range map[string]**string{
		"post_quantum_backend": &req.PostQuantumBackend,
		"lms_type":             &req.LMSType,
		"lmots_type":           &req.LMOTSType,
	} {
		if query.Has(name) {
			value := query.Get(name)
			*field = &value
		}
	}
	if query.Has("hss_levels") {
		n, err := strconv.ParseUint(query.Get("hss_levels"), 10, 32)
		if err != nil {
			return nil, err
		}
		levels := uint32(n)
		req.HSSLevels = &levels
	}
	return req, nil
}

// decodeOTARequest decodes r's JSON body into req and returns the backend
// named by the query or the body. It writes the error response and returns
// false when the service is not initialized or the body or backend is
// missing or malformed.
func (h *HandlerContext) decodeOTARequest(w http.ResponseWriter, r *http.Request, req otaRequest) (string, bool) {
	if !h.serviceReady(w) {
		return "", false
	}
	if err := json.NewDecoder(r.Body).Decode(req); err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return "", false
	}
	backendID := backendFromRequest(r, req.bodyBackend())
	if backendID == "" {
		writeError(w, ErrMissingBackend, http.StatusBadRequest)
		return "", false
	}
	return backendID, true
}

// CreateOTAImageKeyHandler handles POST /api/v1/ota-image-keys/{board}. It
// creates the board's ES256 OTA image-signing key.
func (h *HandlerContext) CreateOTAImageKeyHandler(w http.ResponseWriter, r *http.Request) {
	var req OTAImageKeyRequest
	backendID, ok := h.decodeOTARequest(w, r, &req)
	if !ok {
		return
	}

	resp, err := h.xkmsService.CreateOTAImageKey(r.Context(), req.serviceRequest(backendID, chi.URLParam(r, "board")))
	if err != nil {
		mapKeyOpError(w, err)
		return
	}

	writeJSON(w, GenerateKeyResponse{
		KeyID:        resp.KeyID,
		KeyType:      resp.KeyType,
		PublicKeyPEM: resp.PublicKeyPEM,
		Message:      fmt.Sprintf("Key %s generated successfully", resp.KeyID),
	}, http.StatusCreated)
}

// RotateOTAImageKeyHandler handles POST /api/v1/ota-image-keys/{board}/rotate.
// The new version becomes current; earlier versions keep verifying.
func (h *HandlerContext) RotateOTAImageKeyHandler(w http.ResponseWriter, r *http.Request) {
	var req OTAImageKeyRequest
	backendID, ok := h.decodeOTARequest(w, r, &req)
	if !ok {
		return
	}

	resp, err := h.xkmsService.RotateOTAImageKey(r.Context(), req.serviceRequest(backendID, chi.URLParam(r, "board")))
	if err != nil {
		mapKeyOpError(w, err)
		return
	}

	writeJSON(w, RotateKeyResponse{
		Success:                    true,
		KeyID:                      resp.KeyID,
		KeyType:                    resp.KeyType,
		PublicKeyPEM:               resp.PublicKeyPEM,
		KeyVersion:                 resp.KeyVersion,
		Message:                    fmt.Sprintf("Key %s rotated successfully", resp.KeyID),
		CertificateReissueRequired: resp.CertificateReissueRequired,
	}, http.StatusOK)
}

// ExportOTAImagePublicKeyHandler handles
// GET /api/v1/ota-image-keys/{board}/public-key: the board's OTA image
// public key as the raw 64-byte X||Y and as a COSE_Key.
func (h *HandlerContext) ExportOTAImagePublicKeyHandler(w http.ResponseWriter, r *http.Request) {
	if !h.serviceReady(w) {
		return
	}
	// r.URL.Query() drops a parameter it cannot decode, and a request without
	// its algorithm or a pair field would select ES256.
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return
	}
	req, err := otaImageKeyQuery(query)
	if err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return
	}
	backendID := backendFromRequest(r, req.Backend)
	if backendID == "" {
		writeError(w, ErrMissingBackend, http.StatusBadRequest)
		return
	}

	resp, err := h.xkmsService.ExportOTAImagePublicKey(r.Context(), req.serviceRequest(backendID, chi.URLParam(r, "board")))
	if err != nil {
		mapKeyOpError(w, err)
		return
	}

	writeJSON(w, resp, http.StatusOK)
}

// SignOTAImageHandler handles POST /api/v1/ota-image-keys/{board}/sign. The
// response's key_version names the board key version that signed.
func (h *HandlerContext) SignOTAImageHandler(w http.ResponseWriter, r *http.Request) {
	var req OTAImageSignRequest
	backendID, ok := h.decodeOTARequest(w, r, &req)
	if !ok {
		return
	}

	resp, err := h.xkmsService.SignOTAImage(r.Context(), req.serviceRequest(backendID, chi.URLParam(r, "board")))
	if err != nil {
		mapKeyOpError(w, err)
		return
	}

	writeJSON(w, resp, http.StatusOK)
}
