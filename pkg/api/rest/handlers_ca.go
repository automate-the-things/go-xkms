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
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	transport "github.com/jeremyhahn/go-xkms/pkg/api/transport"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/workloadidentity"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// caServicer defines the CA operations required by the CA handlers.
// This interface decouples the REST layer from the concrete CA implementation,
// allowing any type that satisfies these methods (including XKMSService) to
// be used.
type caServicer interface {
	// GetCABundle returns the CA certificate bundle.
	GetCABundle(ctx context.Context, req *transport.GetCABundleRequest) (*transport.GetCABundleResponse, error)

	// GetCACertificate returns the CA certificate.
	GetCACertificate(ctx context.Context, req *transport.GetCACertificateRequest) (*transport.GetCACertificateResponse, error)

	// SignCSR signs a certificate signing request.
	SignCSR(ctx context.Context, req *transport.SignCSRRequest) (*transport.SignCSRResponse, error)

	// IssueCertificate issues a new certificate with the given parameters.
	IssueCertificate(ctx context.Context, req *transport.IssueCertificateRequest) (*transport.IssueCertificateResponse, error)

	// RevokeCertificate revokes a certificate by serial number.
	RevokeCertificate(ctx context.Context, req *transport.RevokeCertificateRequest) (*transport.RevokeCertificateResponse, error)

	// GenerateCRL forces regeneration of the certificate revocation list,
	// even when a still-valid one is already published.
	GenerateCRL(ctx context.Context, req *transport.GenerateCRLRequest) (*transport.GenerateCRLResponse, error)

	// CRL returns the current CRL DER, regenerating and persisting it first
	// only when none has been published yet or the published artifact's
	// NextUpdate has passed.
	CRL(ctx context.Context) ([]byte, error)

	// IsRevoked checks whether a certificate is revoked.
	IsRevoked(ctx context.Context, req *transport.IsRevokedRequest) (*transport.IsRevokedResponse, error)
}

// Typed errors for CA handlers.
var (
	ErrMissingSerialNumber = errors.New("missing serial number")
	ErrMissingCSRData      = errors.New("missing CSR data")
	ErrMissingCommonName   = errors.New("missing common name")
	ErrMissingProfile      = errors.New("missing certificate profile")
)

// caErrorStatusMap maps CA errors to HTTP status codes for O(1) lookup.
var caErrorStatusMap = map[error]int{
	xkms.ErrNotConfigured:        http.StatusServiceUnavailable,
	xkms.ErrNilRequest:           http.StatusBadRequest,
	xkms.ErrNilData:              http.StatusBadRequest,
	xkms.ErrInvalidKeyAttributes: http.StatusBadRequest,
	xkms.ErrCertNotFound:         http.StatusNotFound,
	xkms.ErrInvalidEncodingPEM:   http.StatusBadRequest,
	ca.ErrCRLNotFound:            http.StatusNotFound,
	ca.ErrNotInitialized:         http.StatusServiceUnavailable,
	// IssueCertificate refuses a common name that already has a certificate.
	ca.ErrCertificateAlreadyExists: http.StatusConflict,
	// SignCSR's SPIFFE tenant is caller-supplied; the service's tenant
	// binding refuses a foreign one as not-found (xkms.TenantBindingError).
	qrdbsdk.ErrTenantMissing: http.StatusNotFound,
	// SignCSR's SPIFFE kind refusals (go-xkms#1659): a malformed request is
	// the caller's error, a svc kind without certs:issue_service is
	// forbidden.
	xkms.ErrSPIFFEKindUnknown:            http.StatusBadRequest,
	xkms.ErrSPIFFEKindWithoutTenant:      http.StatusBadRequest,
	xkms.ErrSPIFFEKindWithoutTrustDomain: http.StatusBadRequest,
	xkms.ErrSPIFFENameInvalid:            http.StatusBadRequest,
	xkms.ErrCSRMalformed:                 http.StatusBadRequest,
	xkms.ErrSPIFFEKindForbidden:          http.StatusForbidden,
	// A tenant's own CA signs its service identities.
	workloadidentity.ErrSVIDTenantCARequired: http.StatusForbidden,
	xkms.ErrServiceTenantInactive:            http.StatusForbidden,
	// A CSR may not request the issuer's fleet agent claim (go-xkms#1686).
	ca.ErrFleetAgentClaimRequested: http.StatusBadRequest,
	// TCG device enrollment issues certificates only after the activated
	// secret matches; the direct TCG CSR route is refused.
	ca.ErrTCGActivationSecretMismatch: http.StatusForbidden,
	ca.ErrTCGEnrollmentNotFound:       http.StatusNotFound,
	ca.ErrTCGEnrollmentExpired:        http.StatusNotFound,
	ca.ErrTCGActivationSecretRequired: http.StatusBadRequest,
	ca.ErrTCGEnrollmentLimit:          http.StatusServiceUnavailable,
	ca.ErrTCGActivationRequired:       http.StatusForbidden,
	// An AK certificate needs TPM residency proof (go-xkms#2859).
	ca.ErrTCGAKResidencyRequired: http.StatusForbidden,
	// A CA under an offline root (SPEC row ca-continuity): a certificate it
	// does not wait for is the caller's error; a CA whose root key is on
	// the node has nothing to import.
	ca.ErrIssuedCARefused: http.StatusBadRequest,
	ca.ErrNotOfflineRoot:  http.StatusConflict,
	xkms.ErrNotSupported:  http.StatusNotImplemented,
	// Generic issuance refuses the AK profiles: AK certificates are issued
	// only through device enrollment (owner ruling 2026, #3013, #3140).
	ca.ErrAKProfileRefused: http.StatusForbidden,
	// Generic issuance refuses the EK profile (go-xkms#2876).
	ca.ErrEKProfileRefused: http.StatusForbidden,
	// Generic issuance refuses the publisher profile (publisher-identity).
	ca.ErrPublisherProfileRefused: http.StatusForbidden,
}

// CAHandlers provides HTTP handlers for the CA operations API.
type CAHandlers struct {
	ca     caServicer
	logger *slog.Logger
}

// NewCAHandlers creates a new CAHandlers instance. The ca parameter accepts
// any type satisfying the caServicer interface, including *xkms.XKMSService.
func NewCAHandlers(ca caServicer, logger *slog.Logger) *CAHandlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &CAHandlers{
		ca:     ca,
		logger: logger,
	}
}

// HandleGetCABundle returns the CA certificate bundle.
// GET /api/v1/ca/bundle
func (h *CAHandlers) HandleGetCABundle(w http.ResponseWriter, r *http.Request) {
	req := &transport.GetCABundleRequest{
		StoreType: r.URL.Query().Get("store_type"),
		Algorithm: r.URL.Query().Get("algorithm"),
	}

	resp, err := h.ca.GetCABundle(r.Context(), req)
	if err != nil {
		h.logger.Warn("ca: get bundle failed",
			slog.String("error", err.Error()))
		writeError(w, err, mapCAError(err))
		return
	}

	writeJSON(w, resp, http.StatusOK)
}

// HandleGetCACertificate returns the CA certificate.
// GET /api/v1/ca/certificate
func (h *CAHandlers) HandleGetCACertificate(w http.ResponseWriter, r *http.Request) {
	req := &transport.GetCACertificateRequest{
		Identity: r.URL.Query().Get("identity"),
	}

	resp, err := h.ca.GetCACertificate(r.Context(), req)
	if err != nil {
		h.logger.Warn("ca: get certificate failed",
			slog.String("error", err.Error()))
		writeError(w, err, mapCAError(err))
		return
	}

	writeJSON(w, resp, http.StatusOK)
}

// HandleSignCSR signs a certificate signing request.
// POST /api/v1/ca/sign-csr
func (h *CAHandlers) HandleSignCSR(w http.ResponseWriter, r *http.Request) {
	var req transport.SignCSRRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return
	}

	if len(req.CSRPEM) == 0 {
		writeError(w, ErrMissingCSRData, http.StatusBadRequest)
		return
	}

	resp, err := h.ca.SignCSR(r.Context(), &req)
	if err != nil {
		h.logger.Warn("ca: sign CSR failed",
			slog.String("error", err.Error()))
		writeError(w, err, mapCAError(err))
		return
	}

	h.logger.Info("ca: CSR signed",
		slog.String("serial", resp.SerialNumber))

	writeJSON(w, resp, http.StatusOK)
}

// HandleIssueCertificate issues a new certificate.
// POST /api/v1/ca/issue
func (h *CAHandlers) HandleIssueCertificate(w http.ResponseWriter, r *http.Request) {
	var req transport.IssueCertificateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return
	}

	if req.CommonName == "" {
		writeError(w, ErrMissingCommonName, http.StatusBadRequest)
		return
	}

	if req.Profile == "" {
		writeError(w, ErrMissingProfile, http.StatusBadRequest)
		return
	}

	resp, err := h.ca.IssueCertificate(r.Context(), &req)
	if err != nil {
		h.logger.Warn("ca: issue certificate failed",
			slog.String("common_name", req.CommonName),
			slog.String("error", err.Error()))
		writeError(w, err, mapCAError(err))
		return
	}

	h.logger.Info("ca: certificate issued",
		slog.String("common_name", req.CommonName),
		slog.String("serial", resp.SerialNumber))

	writeJSON(w, resp, http.StatusCreated)
}

// HandleRevokeCertificate revokes a certificate by serial number.
// POST /api/v1/ca/revoke
func (h *CAHandlers) HandleRevokeCertificate(w http.ResponseWriter, r *http.Request) {
	var req transport.RevokeCertificateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return
	}

	if req.SerialNumber == "" {
		writeError(w, ErrMissingSerialNumber, http.StatusBadRequest)
		return
	}
	// RFC 5280 §5.3.1 leaves 7 and anything outside 0-10 unassigned: the
	// CA refuses such a reason, and it is the caller's error, not a 500.
	if !ca.IsValidRevocationReason(req.Reason) {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return
	}

	resp, err := h.ca.RevokeCertificate(r.Context(), &req)
	if err != nil {
		h.logger.Warn("ca: revoke certificate failed",
			slog.String("serial", req.SerialNumber),
			slog.String("error", err.Error()))
		writeError(w, err, mapCAError(err))
		return
	}

	h.logger.Info("ca: certificate revoked",
		slog.String("serial", req.SerialNumber))

	writeJSON(w, resp, http.StatusOK)
}

// HandleGenerateCRL forces regeneration of the certificate revocation list
// and persists it, even when a still-valid CRL is already published, and
// returns it PEM-encoded. This is the explicit force-refresh verb; use
// HandleGetCRL to read the current artifact without forcing a signing
// operation.
// POST /api/v1/ca/crl
func (h *CAHandlers) HandleGenerateCRL(w http.ResponseWriter, r *http.Request) {
	var req transport.GenerateCRLRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		// Allow empty body for CRL generation (no required fields)
		req = transport.GenerateCRLRequest{}
	}

	resp, err := h.ca.GenerateCRL(r.Context(), &req)
	if err != nil {
		h.logger.Warn("ca: generate CRL failed",
			slog.String("error", err.Error()))
		writeError(w, err, mapCAError(err))
		return
	}

	h.logger.Info("ca: CRL generated")

	writeJSON(w, resp, http.StatusOK)
}

// caOfflineRootServicer is the part of the CA servicer that serves a CA
// under an offline root (SPEC row ca-continuity). XKMSService has it; a
// servicer without it answers 501.
type caOfflineRootServicer interface {
	OfflineSigningRequests(ctx context.Context, req *transport.OfflineSigningRequestsRequest) (*transport.OfflineSigningRequestsResponse, error)
	ImportIssuedCA(ctx context.Context, req *transport.ImportIssuedCARequest) (*transport.ImportIssuedCAResponse, error)
}

// HandleOfflineSigningRequests returns the signing requests of the children
// of an offline root still waiting for their certificate.
// GET /api/v1/ca/offline/requests
func (h *CAHandlers) HandleOfflineSigningRequests(w http.ResponseWriter, r *http.Request) {
	offline, ok := h.ca.(caOfflineRootServicer)
	if !ok {
		writeError(w, xkms.ErrNotSupported, http.StatusNotImplemented)
		return
	}
	resp, err := offline.OfflineSigningRequests(r.Context(), &transport.OfflineSigningRequestsRequest{})
	if err != nil {
		h.logger.Warn("ca: offline signing requests failed",
			slog.String("error", err.Error()))
		writeError(w, err, mapCAError(err))
		return
	}
	writeJSON(w, resp, http.StatusOK)
}

// HandleImportIssuedCA imports one CA certificate the offline root signed.
// POST /api/v1/ca/offline/import
func (h *CAHandlers) HandleImportIssuedCA(w http.ResponseWriter, r *http.Request) {
	offline, ok := h.ca.(caOfflineRootServicer)
	if !ok {
		writeError(w, xkms.ErrNotSupported, http.StatusNotImplemented)
		return
	}
	var req transport.ImportIssuedCARequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return
	}
	resp, err := offline.ImportIssuedCA(r.Context(), &req)
	if err != nil {
		h.logger.Warn("ca: import issued CA failed",
			slog.String("error", err.Error()))
		writeError(w, err, mapCAError(err))
		return
	}
	h.logger.Info("ca: issued CA certificate imported",
		slog.String("common_name", resp.CommonName),
		slog.Int("awaiting", len(resp.Awaiting)))
	writeJSON(w, resp, http.StatusOK)
}

// HandleGetCRL returns the current Certificate Revocation List DER,
// regenerating and persisting one first only when none has been published
// yet or the published artifact's NextUpdate has passed. Any instance can
// serve this call: the CRL is a replicated artifact, not a live query.
// GET /api/v1/ca/crl
func (h *CAHandlers) HandleGetCRL(w http.ResponseWriter, r *http.Request) {
	der, err := h.ca.CRL(r.Context())
	if err != nil {
		h.logger.Warn("ca: get CRL failed",
			slog.String("error", err.Error()))
		writeError(w, err, mapCAError(err))
		return
	}

	w.Header().Set("Content-Type", "application/pkix-crl")
	w.WriteHeader(http.StatusOK)
	if _, writeErr := w.Write(der); writeErr != nil {
		h.logger.Warn("ca: failed to write CRL response",
			slog.String("error", writeErr.Error()))
	}
}

// HandleIsRevoked checks whether a certificate is revoked by serial number.
// GET /api/v1/ca/revoked/{serial}
func (h *CAHandlers) HandleIsRevoked(w http.ResponseWriter, r *http.Request) {
	serial := chi.URLParam(r, "serial")
	if serial == "" {
		writeError(w, ErrMissingSerialNumber, http.StatusBadRequest)
		return
	}

	req := &transport.IsRevokedRequest{
		SerialNumber: serial,
	}

	resp, err := h.ca.IsRevoked(r.Context(), req)
	if err != nil {
		h.logger.Warn("ca: is-revoked check failed",
			slog.String("serial", serial),
			slog.String("error", err.Error()))
		writeError(w, err, mapCAError(err))
		return
	}

	writeJSON(w, resp, http.StatusOK)
}

// mapCAError maps a CA error to the appropriate HTTP status code.
func mapCAError(err error) int {
	// A profile's refusal of the request is the caller's error (api.md).
	if ca.IsProfileRefusal(err) {
		return http.StatusBadRequest
	}
	for sentinelErr, status := range caErrorStatusMap {
		if errors.Is(err, sentinelErr) {
			return status
		}
	}
	// So is a request the service refuses, a crypto policy's refusal among
	// them, unless its sentinel has a status of its own above.
	var validation *xkms.ErrValidation
	if errors.As(err, &validation) {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}
