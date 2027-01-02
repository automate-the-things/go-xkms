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
	"errors"
	"log/slog"
	"net/http"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
	webauthnhttp "github.com/jeremyhahn/go-xkms/pkg/webauthn/http"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// FIDO2/WebAuthn registration ceremony handlers for the SDK transport.
//
// These endpoints mirror the browser ceremony served by pkg/webauthn/http, but
// transport the full WebAuthn options and attestation as JSON so the SDK can
// drive the ceremony losslessly. They delegate to the injected XKMSService,
// which shares the same WebAuthn relying-party service as the browser handlers,
// so sessions and credentials live in one place.

// handleSDKBeginRegistration handles POST /api/v1/webauthn/sdk/registration/begin.
func (s *Server) handleSDKBeginRegistration(w http.ResponseWriter, r *http.Request) {
	if s.xkmsService == nil {
		writeError(w, xkms.ErrNotInitialized, http.StatusServiceUnavailable)
		return
	}
	svc := s.xkmsService

	var req transport.BeginRegistrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, err, http.StatusBadRequest)
		return
	}

	resp, err := svc.BeginRegistration(r.Context(), &req)
	if err != nil {
		if errors.Is(err, webauthn.ErrRegistrationRefused) {
			// Same machine-readable contract as the browser ceremony route
			// (pkg/webauthn/http ErrorCodeRegistrationRefused), so SDK
			// clients branch on the documented code, not on message text.
			// One code and one message for every refusal, so the response
			// does not reveal whether the account exists (go-xkms#1296).
			writeJSON(w, ErrorResponse{
				Error:   webauthnhttp.ErrorCodeRegistrationRefused,
				Message: webauthn.ErrRegistrationRefused.Error(),
				Code:    http.StatusForbidden,
			}, http.StatusForbidden)
			return
		}
		if webauthn.IsSessionLimit(err) {
			writeSessionLimit(w)
			return
		}
		writeError(w, err, http.StatusInternalServerError)
		return
	}

	writeJSON(w, resp, http.StatusOK)
}

// writeSessionLimit answers a ceremony refused because the session store is
// full, with the same machine-readable code as the browser ceremony route.
func writeSessionLimit(w http.ResponseWriter) {
	writeJSON(w, ErrorResponse{
		Error:   webauthnhttp.ErrorCodeSessionLimit,
		Message: "too many unfinished ceremonies; retry later",
		Code:    http.StatusServiceUnavailable,
	}, http.StatusServiceUnavailable)
}

// handleSDKFinishRegistration handles POST /api/v1/webauthn/sdk/registration/finish.
func (s *Server) handleSDKFinishRegistration(w http.ResponseWriter, r *http.Request) {
	if s.xkmsService == nil {
		writeError(w, xkms.ErrNotInitialized, http.StatusServiceUnavailable)
		return
	}
	svc := s.xkmsService

	var req transport.FinishRegistrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, err, http.StatusBadRequest)
		return
	}

	resp, err := svc.FinishRegistration(r.Context(), &req)
	if err != nil {
		if refuseSpentRegistration(w, err) {
			return
		}
		writeError(w, err, http.StatusBadRequest)
		return
	}

	writeJSON(w, resp, http.StatusOK)
}

// handleSDKBeginAuthentication handles POST /api/v1/webauthn/sdk/authentication/begin.
func (s *Server) handleSDKBeginAuthentication(w http.ResponseWriter, r *http.Request) {
	if s.xkmsService == nil {
		writeError(w, xkms.ErrNotInitialized, http.StatusServiceUnavailable)
		return
	}
	svc := s.xkmsService

	var req transport.BeginAuthenticationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, err, http.StatusBadRequest)
		return
	}

	if req.TenantID == "" {
		req.TenantID = r.Header.Get(webauthnhttp.HeaderTenantID)
	}
	resp, err := svc.BeginAuthentication(webauthn.ContextWithRequestHost(r.Context(), r.Host), &req)
	if err != nil {
		if webauthn.IsSessionLimit(err) {
			writeSessionLimit(w)
			return
		}
		writeError(w, err, http.StatusInternalServerError)
		return
	}

	writeJSON(w, resp, http.StatusOK)
}

// handleSDKFinishAuthentication handles POST /api/v1/webauthn/sdk/authentication/finish.
func (s *Server) handleSDKFinishAuthentication(w http.ResponseWriter, r *http.Request) {
	if s.xkmsService == nil {
		writeError(w, xkms.ErrNotInitialized, http.StatusServiceUnavailable)
		return
	}
	svc := s.xkmsService

	var req transport.FinishAuthenticationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, err, http.StatusBadRequest)
		return
	}

	if req.TenantID == "" {
		req.TenantID = r.Header.Get(webauthnhttp.HeaderTenantID)
	}
	resp, err := svc.FinishAuthentication(webauthn.ContextWithRequestHost(r.Context(), r.Host), &req)
	if err != nil {
		if errors.Is(err, xkms.ErrNotConfigured) {
			writeError(w, err, http.StatusBadRequest)
			return
		}
		s.writeLoginFinishError(w, r, err)
		return
	}

	writeJSON(w, resp, http.StatusOK)
}

// writeLoginFinishError answers a WebAuthn login-finish failure with the
// fixed response go-xkms#1310 requires: every failure except a missing or
// expired session gets 401 verification_failed, the same code and text the
// browser route's verification failure carries (pkg/webauthn/http Handler.
// handleLoginFinishError), so a decoy ceremony cannot be told apart from a
// wrong assertion against a real account over the SDK REST transport. gRPC
// (pkg/api/grpc) classifies the same error the same way. The real cause is
// logged server-side at Warn, never returned to the caller.
func (s *Server) writeLoginFinishError(w http.ResponseWriter, r *http.Request, err error) {
	logger := s.logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.WarnContext(r.Context(), "webauthn: login finish failed", "error", err)

	switch webauthn.ClassifyLoginFinish(err) {
	case webauthn.LoginFinishSessionNotFound:
		writeJSON(w, ErrorResponse{
			Error:   webauthnhttp.ErrorCodeInvalidSession,
			Message: "session not found",
			Code:    http.StatusBadRequest,
		}, http.StatusBadRequest)
	case webauthn.LoginFinishSessionExpired:
		writeJSON(w, ErrorResponse{
			Error:   webauthnhttp.ErrorCodeSessionExpired,
			Message: "session expired",
			Code:    http.StatusBadRequest,
		}, http.StatusBadRequest)
	case webauthn.LoginFinishFailed:
		writeJSON(w, ErrorResponse{
			Error:   webauthnhttp.ErrorCodeVerificationFailed,
			Message: "verification failed",
			Code:    http.StatusUnauthorized,
		}, http.StatusUnauthorized)
	default:
		writeError(w, ErrInternalError, http.StatusInternalServerError)
	}
}
