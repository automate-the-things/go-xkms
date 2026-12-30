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

package http

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/jeremyhahn/go-xkms/internal/passkeyreg"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// errorCodeRegistrationIncomplete is the code of a registration that a cluster
// follower could not finish; the message names the step that is left.
const errorCodeRegistrationIncomplete = "registration_incomplete"

// Handler provides HTTP handlers for WebAuthn operations.
// These handlers can be mounted on any HTTP router.
type Handler struct {
	service *webauthn.Service
	tenants *webauthn.TenantRouter
	logger  *slog.Logger
}

// WithTenants makes login tenant-aware (go-xkms#2319): begin and finish
// select the relying party of the tenant named by the request body's
// tenant_id or the X-Tenant-Id header, or of the host mapped in
// tenant_hosts.
func (h *Handler) WithTenants(router *webauthn.TenantRouter) *Handler {
	h.tenants = router
	return h
}

// Tenants returns the tenant router WithTenants installed, nil when login
// is not tenant-aware.
func (h *Handler) Tenants() *webauthn.TenantRouter { return h.tenants }

// loginService returns the relying party a login request reaches.
func (h *Handler) loginService(r *http.Request, tenantID string) (*webauthn.Service, error) {
	if tenantID == "" {
		tenantID = r.Header.Get(HeaderTenantID)
	}
	if h.tenants == nil {
		// No router: a named tenant is honoured only when it is the one
		// the installed relying party serves, never answered by it.
		if tenantID != "" && h.service != nil && tenantID != h.service.TenantID() {
			return nil, webauthn.ErrTenantNotRouted
		}
		return h.service, nil
	}
	return h.tenants.ForRequest(r.Context(), r.Host, tenantID)
}

// enrolService returns the relying party that enrols a credential on r: the
// identity's tenant when tenants are routed and r carries an identity; with
// no identity, the tenant the X-Tenant-Id header names (the add-passkey
// finish on the public route); otherwise the system RP. The host rule is not
// applied, so a public first-passkey registration finishes where it began.
// A tenant user adding a passkey reaches its own tenant's RP.
func (h *Handler) enrolService(r *http.Request) (*webauthn.Service, error) {
	if h.tenants == nil {
		return h.service, nil
	}
	if identity := auth.GetIdentity(r.Context()); identity != nil {
		return h.tenants.For(r.Context(), identity.TenantID)
	}
	if tenantID := r.Header.Get(HeaderTenantID); tenantID != "" {
		return h.tenants.For(r.Context(), tenantID)
	}
	return h.service, nil
}

// registrationService returns the relying party for public (unauthenticated)
// registration. Public registration creates the account in the RP that
// answers it, and only the installed (system) RP serves it: a request whose
// host a tenant's hosts map, or that names another tenant in X-Tenant-Id, is
// refused with ErrTenantNotRouted rather than creating the account in the
// system tenant. A tenant's users join by invitation.
func (h *Handler) registrationService(r *http.Request) (*webauthn.Service, error) {
	if h.service == nil {
		return nil, webauthn.ErrNotConfigured
	}
	system := h.service.TenantID()
	if tenantID, ok := h.service.Config().TenantForHost(r.Host); ok && tenantID != system {
		return nil, webauthn.ErrTenantNotRouted
	}
	if tenantID := r.Header.Get(HeaderTenantID); tenantID != "" && tenantID != system {
		return nil, webauthn.ErrTenantNotRouted
	}
	return h.service, nil
}

// NewHandler creates a new WebAuthn HTTP handler.
func NewHandler(service *webauthn.Service) *Handler {
	return &Handler{
		service: service,
		logger:  slog.Default(),
	}
}

// WithLogger sets a custom logger for the handler.
func (h *Handler) WithLogger(logger *slog.Logger) *Handler {
	if logger != nil {
		h.logger = logger
	}
	return h
}

// BeginRegistration handles POST /registration/begin
//
// Request body:
//
//	{
//	    "email": "user@example.com",
//	    "display_name": "User Name" // optional
//	}
//
// Response: WebAuthn PublicKeyCredentialCreationOptions
// Header: X-Session-Id (session identifier for FinishRegistration)
//
// This is the unauthenticated ceremony: it enrolls the FIRST passkey of an
// account. An account that already has a passkey, and (with public
// registration off) an email that names no account, are both refused with
// 403 registration_refused. Adding a passkey to an existing account is
// BeginAddCredential.
func (h *Handler) BeginRegistration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, ErrorCodeInvalidRequest, "method not allowed")
		return
	}

	var req BeginRegistrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidRequest, "invalid request body")
		return
	}

	if req.Email == "" {
		h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidRequest, "email is required")
		return
	}

	displayName := req.DisplayName
	if displayName == "" {
		displayName = req.Email
	}

	svc, err := h.registrationService(r)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	options, sessionID, err := svc.BeginRegistration(r.Context(), req.Email, displayName)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set(HeaderSessionID, sessionID)
	h.writeJSON(w, http.StatusOK, options)
}

// BeginAddCredential handles POST /credentials/begin: it starts a
// registration ceremony that adds a passkey to the account the caller's
// authenticated session belongs to. The account comes from the session
// identity (auth.GetIdentity), never from the request, so a session can only
// add a passkey to its own account. The ceremony is completed through
// FinishRegistration with the returned X-Session-Id.
//
// This handler MUST be mounted behind authentication middleware; the public
// mount helpers (MountChi, MountMux, MountStdlib, Routes, HandlerFunc) do not
// include it. Without an authenticated identity it answers 401, and with an
// identity that does not name a WebAuthn account 403
// session_account_mismatch.
//
// Response: WebAuthn PublicKeyCredentialCreationOptions
// Header: X-Session-Id (session identifier for FinishRegistration)
// Header: X-Tenant-Id (the identity's tenant, when tenants are routed)
func (h *Handler) BeginAddCredential(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, ErrorCodeInvalidRequest, "method not allowed")
		return
	}

	identity := auth.GetIdentity(r.Context())
	if identity == nil {
		h.writeError(w, http.StatusUnauthorized, ErrorCodeUnauthenticated, "authentication required")
		return
	}

	acct, err := webauthn.SessionAccountFromIdentity(identity)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	svc, err := h.enrolService(r)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	options, sessionID, err := svc.BeginAddCredential(r.Context(), acct)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set(HeaderSessionID, sessionID)
	if h.tenants != nil && identity.TenantID != "" {
		w.Header().Set(HeaderTenantID, identity.TenantID)
	}
	h.writeJSON(w, http.StatusOK, options)
}

// FinishRegistration handles POST /registration/finish
//
// Header: X-Session-Id (from BeginRegistration)
// Header: X-Tenant-Id (from BeginAddCredential, optional)
// Request body: Attestation response from authenticator
// Response: AuthResponse with token and user ID
func (h *Handler) FinishRegistration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, ErrorCodeInvalidRequest, "method not allowed")
		return
	}

	sessionID := r.Header.Get(HeaderSessionID)
	if sessionID == "" {
		h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidSession, "session ID header is required")
		return
	}

	// Parse the credential creation response
	response, err := protocol.ParseCredentialCreationResponseBody(r.Body)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidRequest, "invalid attestation response")
		return
	}

	svc, err := h.enrolService(r)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	pair, user, err := svc.FinishRegistrationPair(r.Context(), sessionID, response)
	if err != nil {
		// The session is used up: this names no leader and no repeat.
		if answer := passkeyreg.FollowerAnswer(err); answer != "" {
			h.logger.Error("webauthn registration not finished", "error", err)
			h.writeError(w, http.StatusConflict, errorCodeRegistrationIncomplete, answer)
			return
		}
		h.handleServiceError(w, err)
		return
	}

	h.writeJSON(w, http.StatusOK, AuthResponse{
		Token:        pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		UserID:       base64.RawURLEncoding.EncodeToString(user.WebAuthnID()),
	})
}

// BeginLogin handles POST /login/begin
//
// Request body:
//
//	{
//	    "user_id": "base64-user-id", // optional
//	    "email": "user@example.com"  // optional, alternative to user_id
//	}
//
// If neither user_id nor email is provided, uses discoverable credentials flow.
// Response: WebAuthn PublicKeyCredentialRequestOptions
// Header: X-Session-Id (session identifier for FinishLogin)
//
// The response never reveals whether the account exists: an unknown email or
// user ID, or an account without credentials, is answered with well-formed
// decoy options (webauthn.Service.BeginLoginForEmail). The user ID is
// returned only by a successful FinishLogin.
func (h *Handler) BeginLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, ErrorCodeInvalidRequest, "method not allowed")
		return
	}

	var req BeginLoginRequest
	// Only an empty body means a discoverable login; a malformed one is
	// refused so a garbled tenant or user never falls through to another.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if !errors.Is(err, io.EOF) {
			h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidRequest, "invalid request body")
			return
		}
		req = BeginLoginRequest{}
	}
	svc, err := h.loginService(r, req.TenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	var (
		options   *protocol.CredentialAssertion
		sessionID string
	)
	switch {
	case req.UserID != "":
		userID, decodeErr := base64.RawURLEncoding.DecodeString(req.UserID)
		if decodeErr != nil {
			h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidRequest, "invalid user ID encoding")
			return
		}
		options, sessionID, err = svc.BeginLoginForHandle(r.Context(), userID)
	case req.Email != "":
		options, sessionID, err = svc.BeginLoginForEmail(r.Context(), req.Email)
	default:
		options, sessionID, err = svc.BeginLogin(r.Context(), nil)
	}
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set(HeaderSessionID, sessionID)
	h.writeJSON(w, http.StatusOK, options)
}

// FinishLogin handles POST /login/finish
//
// Header: X-Session-Id (from BeginLogin)
// Request body: Assertion response from authenticator
// Response: AuthResponse with token and user ID
func (h *Handler) FinishLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, ErrorCodeInvalidRequest, "method not allowed")
		return
	}

	sessionID := r.Header.Get(HeaderSessionID)
	if sessionID == "" {
		h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidSession, "session ID header is required")
		return
	}

	// Parse the assertion response
	response, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidRequest, "invalid assertion response")
		return
	}

	// The session records whether the ceremony is discoverable or
	// user-identified, and which account it is for; no caller-supplied user
	// ID is consulted.
	svc, err := h.loginService(r, "")
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	pair, user, err := svc.FinishLoginPair(r.Context(), sessionID, nil, response)
	if err != nil {
		h.handleLoginFinishError(w, err)
		return
	}

	h.writeJSON(w, http.StatusOK, AuthResponse{
		Token:        pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		UserID:       base64.RawURLEncoding.EncodeToString(user.WebAuthnID()),
	})
}

// handleLoginFinishError maps a WebAuthn login-finish failure to the fixed
// response go-xkms#1310 requires: every failure except a missing or expired
// session gets the identical 401 verification_failed, so a decoy ceremony's
// failure cannot be told apart from a wrong assertion against a real
// account. gRPC (pkg/api/grpc) and SDK REST (pkg/api/rest) classify the same
// error through webauthn.ClassifyLoginFinish, so all three transports agree.
// The real cause is logged server-side at Warn -- never returned to the
// caller -- since it is often a legitimate probe, not a server fault.
func (h *Handler) handleLoginFinishError(w http.ResponseWriter, err error) {
	h.logger.Warn("webauthn: login finish failed", "error", err)

	switch webauthn.ClassifyLoginFinish(err) {
	case webauthn.LoginFinishSessionNotFound:
		h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidSession, "session not found")
	case webauthn.LoginFinishSessionExpired:
		h.writeError(w, http.StatusBadRequest, ErrorCodeSessionExpired, "session expired")
	case webauthn.LoginFinishFailed:
		h.writeError(w, http.StatusUnauthorized, ErrorCodeVerificationFailed, "verification failed")
	default:
		h.logger.Error("webauthn ceremony failed", "error", err)
		h.writeError(w, http.StatusInternalServerError, ErrorCodeInternalError, "internal server error")
	}
}

// handleServiceError maps service errors to HTTP responses.
//
// Client-facing messages stay deliberately generic so a forged credential
// learns nothing, but the underlying cause is logged: without it, an
// authenticator interop failure surfaces only as "verification failed" with no
// way to tell a bad signature from a user-handle or origin mismatch.
func (h *Handler) handleServiceError(w http.ResponseWriter, err error) {
	h.logger.Debug("webauthn service error", "error", err)

	switch {
	case errors.Is(err, webauthn.ErrSessionNotFound):
		h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidSession, "session not found")
	case errors.Is(err, webauthn.ErrSessionExpired):
		h.writeError(w, http.StatusBadRequest, ErrorCodeSessionExpired, "session expired")
	// A verification failure is checked before ErrUserNotFound: it may wrap
	// the account lookup that failed it (a decoy ceremony's handle names no
	// account), and the client must see the generic 401 a wrong assertion
	// gets, never 404 user_not_found (go-xkms#1296, go-xkms#1298).
	case errors.Is(err, webauthn.ErrVerificationFailed):
		h.writeError(w, http.StatusUnauthorized, ErrorCodeVerificationFailed, "verification failed")
	case errors.Is(err, webauthn.ErrUserNotFound):
		h.writeError(w, http.StatusNotFound, ErrorCodeUserNotFound, "user not found")
	case errors.Is(err, webauthn.ErrNoCredentials):
		h.writeError(w, http.StatusBadRequest, ErrorCodeNoCredentials, "user has no registered credentials")
	case errors.Is(err, webauthn.ErrTenantNotRouted):
		h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidRequest, webauthn.ErrTenantNotRouted.Error())
	case errors.Is(err, webauthn.ErrInvalidRequest):
		h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidRequest, err.Error())
	case errors.Is(err, webauthn.ErrInvalidResponse):
		h.writeError(w, http.StatusBadRequest, ErrorCodeInvalidRequest, "invalid authenticator response")
	case errors.Is(err, webauthn.ErrRegistrationRefused):
		h.writeError(w, http.StatusForbidden, ErrorCodeRegistrationRefused, webauthn.ErrRegistrationRefused.Error())
	case errors.Is(err, webauthn.ErrSessionAccountMismatch):
		h.writeError(w, http.StatusForbidden, ErrorCodeSessionAccountMismatch, "the session does not identify a webauthn account")
	case errors.Is(err, webauthn.ErrCredentialAlreadyExists):
		h.writeError(w, http.StatusConflict, ErrorCodeCredentialExists, "credential is already registered")
	case webauthn.IsSessionLimit(err):
		h.writeError(w, http.StatusServiceUnavailable, ErrorCodeSessionLimit, "too many unfinished ceremonies; retry later")
	default:
		h.logger.Error("webauthn ceremony failed", "error", err)
		h.writeError(w, http.StatusInternalServerError, ErrorCodeInternalError, "internal server error")
	}
}

// writeJSON writes a JSON response.
func (h *Handler) writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		// Response headers already written, can only log the error
		h.logger.Error("failed to encode JSON response",
			"error", err,
			"status", status)
	}
}

// writeError writes an error response.
func (h *Handler) writeError(w http.ResponseWriter, status int, code, message string) {
	h.writeJSON(w, status, ErrorResponse{
		Error:   code,
		Message: message,
	})
}
