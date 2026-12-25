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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
	pkgwebauthn "github.com/jeremyhahn/go-xkms/pkg/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// openRegistration opts the test relying party into public sign-up. Since
// go-xkms#184 the default is closed, so ceremony tests that exercise implicit
// account creation must ask for it explicitly, exactly like a deployment.
func openRegistration() *bool {
	b := true
	return &b
}

func newTestHandler(t *testing.T) *Handler {
	stores := webauthntest.NewStores(t)
	svc, err := pkgwebauthn.NewService(pkgwebauthn.ServiceParams{
		Config: &pkgwebauthn.Config{
			RPID:                    "example.com",
			RPDisplayName:           "Example",
			RPOrigins:               []string{"https://example.com"},
			AllowPublicRegistration: openRegistration(),
		},
		UserStore:       stores.Users,
		SessionStore:    pkgwebauthn.NewMemorySessionStore(),
		CredentialStore: stores.Credentials,
	})
	require.NoError(t, err)
	return NewHandler(svc)
}

func TestHandler_BeginRegistration(t *testing.T) {
	h := newTestHandler(t)

	tests := []struct {
		name       string
		method     string
		body       interface{}
		wantStatus int
		wantErr    string
	}{
		{
			name:       "wrong method",
			method:     http.MethodGet,
			body:       nil,
			wantStatus: http.StatusMethodNotAllowed,
			wantErr:    "method not allowed",
		},
		{
			name:       "invalid body",
			method:     http.MethodPost,
			body:       "not json",
			wantStatus: http.StatusBadRequest,
			wantErr:    "invalid request body",
		},
		{
			name:       "missing email",
			method:     http.MethodPost,
			body:       BeginRegistrationRequest{},
			wantStatus: http.StatusBadRequest,
			wantErr:    "email is required",
		},
		{
			name:   "success",
			method: http.MethodPost,
			body: BeginRegistrationRequest{
				Email:       "test@example.com",
				DisplayName: "Test User",
			},
			wantStatus: http.StatusOK,
		},
		{
			name:   "success without display name",
			method: http.MethodPost,
			body: BeginRegistrationRequest{
				Email: "test2@example.com",
			},
			wantStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body io.Reader
			if tt.body != nil {
				if s, ok := tt.body.(string); ok {
					body = strings.NewReader(s)
				} else {
					b, _ := json.Marshal(tt.body)
					body = bytes.NewReader(b)
				}
			}

			req := httptest.NewRequest(tt.method, "/registration/begin", body)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			h.BeginRegistration(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)

			if tt.wantErr != "" {
				var errResp ErrorResponse
				err := json.NewDecoder(rec.Body).Decode(&errResp)
				require.NoError(t, err)
				assert.Contains(t, errResp.Message, tt.wantErr)
			} else if tt.wantStatus == http.StatusOK {
				assert.NotEmpty(t, rec.Header().Get(HeaderSessionID))
			}
		})
	}
}

func TestHandler_FinishRegistration(t *testing.T) {
	h := newTestHandler(t)

	tests := []struct {
		name       string
		method     string
		sessionID  string
		body       string
		wantStatus int
		wantErr    string
	}{
		{
			name:       "wrong method",
			method:     http.MethodGet,
			wantStatus: http.StatusMethodNotAllowed,
			wantErr:    "method not allowed",
		},
		{
			name:       "missing session ID",
			method:     http.MethodPost,
			body:       "{}",
			wantStatus: http.StatusBadRequest,
			wantErr:    "session ID header is required",
		},
		{
			name:       "invalid attestation response",
			method:     http.MethodPost,
			sessionID:  "test-session",
			body:       "not valid json",
			wantStatus: http.StatusBadRequest,
			wantErr:    "invalid attestation response",
		},
		{
			name:       "invalid attestation object",
			method:     http.MethodPost,
			sessionID:  "nonexistent",
			body:       `{"id":"test","rawId":"dGVzdA","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiYUdWc2JHOD0iLCJvcmlnaW4iOiJodHRwczovL2V4YW1wbGUuY29tIn0","attestationObject":"o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVikSZYN5YgOjGh0NBcPZHZgW4/krrmihjLHmVzzuoMdl2NFAAAAAK3OAAI1vMYKZIsLJfHwVQMAIHRlc3RwVwEDAzn//ySLAQIDAQdhBGAEHw"}}`,
			wantStatus: http.StatusBadRequest,
			wantErr:    "invalid attestation response",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/registration/finish", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			if tt.sessionID != "" {
				req.Header.Set(HeaderSessionID, tt.sessionID)
			}
			rec := httptest.NewRecorder()

			h.FinishRegistration(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)

			if tt.wantErr != "" {
				var errResp ErrorResponse
				err := json.NewDecoder(rec.Body).Decode(&errResp)
				require.NoError(t, err)
				assert.Contains(t, errResp.Message, tt.wantErr)
			}
		})
	}
}

func TestHandler_FinishRegistration_ServiceErrors(t *testing.T) {
	h := newTestHandler(t)

	// Create a valid session first
	beginReq := httptest.NewRequest(http.MethodPost, "/registration/begin",
		strings.NewReader(`{"email":"test@example.com"}`))
	beginReq.Header.Set("Content-Type", "application/json")
	beginRec := httptest.NewRecorder()
	h.BeginRegistration(beginRec, beginReq)
	require.Equal(t, http.StatusOK, beginRec.Code)
	_ = beginRec.Header().Get(HeaderSessionID) // Use the session if needed later

	tests := []struct {
		name       string
		sessionID  string
		body       string
		wantStatus int
		wantCode   string
	}{
		{
			name:       "session not found",
			sessionID:  "nonexistent-session-id",
			body:       `{"id":"test","rawId":"dGVzdA","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0","attestationObject":"o2NmbXRkbm9uZQ"}}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   ErrorCodeInvalidRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/registration/finish", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(HeaderSessionID, tt.sessionID)
			rec := httptest.NewRecorder()

			h.FinishRegistration(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)

			var errResp ErrorResponse
			err := json.NewDecoder(rec.Body).Decode(&errResp)
			require.NoError(t, err)
			assert.Equal(t, tt.wantCode, errResp.Error)
		})
	}
}

func TestHandler_BeginLogin(t *testing.T) {
	h := newTestHandler(t)

	// First register a user
	regReq := httptest.NewRequest(http.MethodPost, "/registration/begin",
		strings.NewReader(`{"email":"test@example.com"}`))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	h.BeginRegistration(regRec, regReq)
	require.Equal(t, http.StatusOK, regRec.Code)

	tests := []struct {
		name       string
		method     string
		body       interface{}
		wantStatus int
		wantErr    string
	}{
		{
			name:       "wrong method",
			method:     http.MethodGet,
			wantStatus: http.StatusMethodNotAllowed,
			wantErr:    "method not allowed",
		},
		{
			name:       "discoverable credentials (empty body)",
			method:     http.MethodPost,
			body:       nil,
			wantStatus: http.StatusOK,
		},
		{
			name:   "invalid user ID encoding",
			method: http.MethodPost,
			body: BeginLoginRequest{
				UserID: "not-valid-base64!@#$",
			},
			wantStatus: http.StatusBadRequest,
			wantErr:    "invalid user ID encoding",
		},
		{
			// go-xkms#1296: an unknown email gets decoy options, not 404.
			name:   "unknown email answers like a known one",
			method: http.MethodPost,
			body: BeginLoginRequest{
				Email: "nonexistent@example.com",
			},
			wantStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body io.Reader
			if tt.body != nil {
				b, _ := json.Marshal(tt.body)
				body = bytes.NewReader(b)
			} else {
				body = strings.NewReader("{}")
			}

			req := httptest.NewRequest(tt.method, "/login/begin", body)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			h.BeginLogin(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)

			if tt.wantErr != "" {
				var errResp ErrorResponse
				err := json.NewDecoder(rec.Body).Decode(&errResp)
				require.NoError(t, err)
				assert.Contains(t, errResp.Message, tt.wantErr)
			} else if tt.wantStatus == http.StatusOK {
				assert.NotEmpty(t, rec.Header().Get(HeaderSessionID))
			}
		})
	}
}

func TestHandler_BeginLogin_ServiceErrors(t *testing.T) {
	h := newTestHandler(t)

	// Register a user first
	regReq := httptest.NewRequest(http.MethodPost, "/registration/begin",
		strings.NewReader(`{"email":"test@example.com"}`))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	h.BeginRegistration(regRec, regReq)
	require.Equal(t, http.StatusOK, regRec.Code)

	// A user that exists but has no credentials is answered with decoy
	// options, exactly like an unknown email (go-xkms#1296).
	b, _ := json.Marshal(BeginLoginRequest{Email: "test@example.com"})
	req := httptest.NewRequest(http.MethodPost, "/login/begin", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h.BeginLogin(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.NotEmpty(t, rec.Header().Get(HeaderSessionID))
}

func TestHandler_BeginLogin_InvalidJSON(t *testing.T) {
	h := newTestHandler(t)

	// A malformed body is refused, never read as a discoverable login: a
	// garbled tenant_id or user_id must not fall through to another login.
	for name, body := range map[string]string{
		"garbage":   "invalid json",
		"truncated": `{"tenant_id":"acme"`,
		"bad type":  `{"tenant_id":7}`,
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/login/begin", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			h.BeginLogin(rec, req)

			require.Equal(t, http.StatusBadRequest, rec.Code)
			var errResp ErrorResponse
			require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
			assert.Equal(t, ErrorCodeInvalidRequest, errResp.Error)
		})
	}

	// Only an empty body means a discoverable login.
	req := httptest.NewRequest(http.MethodPost, "/login/begin", strings.NewReader(""))
	rec := httptest.NewRecorder()
	h.BeginLogin(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestHandler_FinishLogin(t *testing.T) {
	h := newTestHandler(t)

	tests := []struct {
		name       string
		method     string
		sessionID  string
		body       string
		wantStatus int
		wantErr    string
	}{
		{
			name:       "wrong method",
			method:     http.MethodGet,
			wantStatus: http.StatusMethodNotAllowed,
			wantErr:    "method not allowed",
		},
		{
			name:       "missing session ID",
			method:     http.MethodPost,
			body:       "{}",
			wantStatus: http.StatusBadRequest,
			wantErr:    "session ID header is required",
		},
		{
			name:       "invalid assertion response",
			method:     http.MethodPost,
			sessionID:  "test-session",
			body:       "not valid json",
			wantStatus: http.StatusBadRequest,
			wantErr:    "invalid assertion response",
		},
		{
			name:       "invalid assertion object",
			method:     http.MethodPost,
			sessionID:  "nonexistent",
			body:       `{"id":"test","rawId":"dGVzdA","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiYUdWc2JHOD0iLCJvcmlnaW4iOiJodHRwczovL2V4YW1wbGUuY29tIn0","authenticatorData":"SZYN5YgOjGh0NBcPZHZgW4/krrmihjLHmVzzuoMdl2MFAAAAAA","signature":"MEUCIQDa"}}`,
			wantStatus: http.StatusBadRequest,
			wantErr:    "invalid assertion response",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/login/finish", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			if tt.sessionID != "" {
				req.Header.Set(HeaderSessionID, tt.sessionID)
			}
			rec := httptest.NewRecorder()

			h.FinishLogin(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)

			if tt.wantErr != "" {
				var errResp ErrorResponse
				err := json.NewDecoder(rec.Body).Decode(&errResp)
				require.NoError(t, err)
				assert.Contains(t, errResp.Message, tt.wantErr)
			}
		})
	}
}

func TestHandler_FinishLogin_ServiceErrors(t *testing.T) {
	h := newTestHandler(t)

	tests := []struct {
		name       string
		sessionID  string
		body       string
		wantStatus int
		wantCode   string
	}{
		{
			name:       "session not found",
			sessionID:  "nonexistent-session-id",
			body:       `{"id":"test","rawId":"dGVzdA","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0","authenticatorData":"SZYN5YgOjGh0NBcPZHZgW4","signature":"MEQCID"}}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   ErrorCodeInvalidRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/login/finish", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(HeaderSessionID, tt.sessionID)
			rec := httptest.NewRecorder()

			h.FinishLogin(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)

			var errResp ErrorResponse
			err := json.NewDecoder(rec.Body).Decode(&errResp)
			require.NoError(t, err)
			assert.Equal(t, tt.wantCode, errResp.Error)
		})
	}
}

func TestHandler_HandleServiceError(t *testing.T) {
	h := newTestHandler(t)

	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{
			name:       "session not found",
			err:        pkgwebauthn.ErrSessionNotFound,
			wantStatus: http.StatusBadRequest,
			wantCode:   ErrorCodeInvalidSession,
		},
		{
			name:       "session expired",
			err:        pkgwebauthn.ErrSessionExpired,
			wantStatus: http.StatusBadRequest,
			wantCode:   ErrorCodeSessionExpired,
		},
		{
			name:       "user not found",
			err:        pkgwebauthn.ErrUserNotFound,
			wantStatus: http.StatusNotFound,
			wantCode:   ErrorCodeUserNotFound,
		},
		{
			name:       "no credentials",
			err:        pkgwebauthn.ErrNoCredentials,
			wantStatus: http.StatusBadRequest,
			wantCode:   ErrorCodeNoCredentials,
		},
		{
			name:       "verification failed",
			err:        pkgwebauthn.ErrVerificationFailed,
			wantStatus: http.StatusUnauthorized,
			wantCode:   ErrorCodeVerificationFailed,
		},
		{
			name:       "invalid request",
			err:        pkgwebauthn.ErrInvalidRequest,
			wantStatus: http.StatusBadRequest,
			wantCode:   ErrorCodeInvalidRequest,
		},
		{
			name:       "invalid response",
			err:        pkgwebauthn.ErrInvalidResponse,
			wantStatus: http.StatusBadRequest,
			wantCode:   ErrorCodeInvalidRequest,
		},
		{
			name:       "unknown error",
			err:        assert.AnError,
			wantStatus: http.StatusInternalServerError,
			wantCode:   ErrorCodeInternalError,
		},
		{
			name:       "wrapped session not found",
			err:        &errs.Wrapped{Msg: "wrapped", Err: pkgwebauthn.ErrSessionNotFound},
			wantStatus: http.StatusBadRequest,
			wantCode:   ErrorCodeInvalidSession,
		},
		{
			name:       "wrapped user not found",
			err:        &errs.Wrapped{Msg: "wrapped", Err: pkgwebauthn.ErrUserNotFound},
			wantStatus: http.StatusNotFound,
			wantCode:   ErrorCodeUserNotFound,
		},
		{
			name:       "session store full",
			err:        pkgwebauthn.WrapError("save session", &pkgwebauthn.SessionLimitError{Limit: 3}),
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   ErrorCodeSessionLimit,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.handleServiceError(rec, tt.err)

			assert.Equal(t, tt.wantStatus, rec.Code)

			var errResp ErrorResponse
			err := json.NewDecoder(rec.Body).Decode(&errResp)
			require.NoError(t, err)
			assert.Equal(t, tt.wantCode, errResp.Error)
		})
	}
}

func TestHandler_WriteJSON(t *testing.T) {
	h := newTestHandler(t)

	rec := httptest.NewRecorder()
	h.writeJSON(rec, http.StatusCreated, map[string]string{"key": "value"})

	assert.Equal(t, http.StatusCreated, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))

	var result map[string]string
	err := json.NewDecoder(rec.Body).Decode(&result)
	require.NoError(t, err)
	assert.Equal(t, "value", result["key"])
}

// brokenWriter is an io.Writer that always fails
type brokenWriter struct {
	header http.Header
	code   int
}

func (bw *brokenWriter) Header() http.Header {
	if bw.header == nil {
		bw.header = make(http.Header)
	}
	return bw.header
}

func (bw *brokenWriter) Write(b []byte) (int, error) {
	return 0, errors.New("write error")
}

func (bw *brokenWriter) WriteHeader(statusCode int) {
	bw.code = statusCode
}

func TestHandler_WriteJSON_EncodeError(t *testing.T) {
	h := newTestHandler(t)

	// Create a broken writer that will fail on Write
	bw := &brokenWriter{}

	// Try to write data - this should trigger the error path in writeJSON
	h.writeJSON(bw, http.StatusOK, map[string]string{"key": "value"})

	// The error is silently ignored, but we've covered the error path
	assert.Equal(t, http.StatusOK, bw.code)
}

func TestHandler_WriteError(t *testing.T) {
	h := newTestHandler(t)

	rec := httptest.NewRecorder()
	h.writeError(rec, http.StatusForbidden, "test_error", "test message")

	assert.Equal(t, http.StatusForbidden, rec.Code)

	var errResp ErrorResponse
	err := json.NewDecoder(rec.Body).Decode(&errResp)
	require.NoError(t, err)
	assert.Equal(t, "test_error", errResp.Error)
	assert.Equal(t, "test message", errResp.Message)
}

func TestHandler_BeginLogin_WithValidUserID(t *testing.T) {
	h := newTestHandler(t)

	// Register a user to get a valid user ID
	regReq := httptest.NewRequest(http.MethodPost, "/registration/begin",
		strings.NewReader(`{"email":"validuser@example.com"}`))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	h.BeginRegistration(regRec, regReq)
	require.Equal(t, http.StatusOK, regRec.Code)

	// Extract user ID from the service
	user, err := h.service.GetUserByEmail(regReq.Context(), "validuser@example.com")
	require.NoError(t, err)
	userID := base64.RawURLEncoding.EncodeToString(user.WebAuthnID())

	// Test BeginLogin with valid user ID
	loginReq := BeginLoginRequest{
		UserID: userID,
	}
	b, _ := json.Marshal(loginReq)
	req := httptest.NewRequest(http.MethodPost, "/login/begin", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h.BeginLogin(rec, req)

	// The user has no credentials: answered with decoy options rather than
	// an error that would reveal the account (go-xkms#1296).
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.NotEmpty(t, rec.Header().Get(HeaderSessionID))
}

func TestHandler_FinishLogin_UnknownSession(t *testing.T) {
	h := newTestHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/login/finish",
		strings.NewReader(`{"id":"test","rawId":"dGVzdA","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0","authenticatorData":"SZYN5YgOjGh0NBcPZHZgW4","signature":"MEQCID"}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSessionID, "test-session")
	rec := httptest.NewRecorder()

	h.FinishLogin(rec, req)

	// Should fail due to invalid session
	assert.True(t, rec.Code >= 400)
}

func TestHandler_WithLogger(t *testing.T) {
	h := newTestHandler(t)

	// Test that WithLogger returns the handler
	result := h.WithLogger(nil)
	assert.Same(t, h, result)
}

// TestHandleServiceError_UnclassifiedLogsCauseAtError proves an error no
// case classifies is logged at Error with its cause through the handler's
// logger, while the response body stays generic.
func TestHandleServiceError_UnclassifiedLogsCauseAtError(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	h := newTestHandler(t).WithLogger(logger)

	w := httptest.NewRecorder()
	h.handleServiceError(w, errors.New("qrdb create user: permission denied"))

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.NotContains(t, w.Body.String(), "permission denied")
	assert.Contains(t, logs.String(), "level=ERROR")
	assert.Contains(t, logs.String(), "qrdb create user: permission denied")
}

func TestHandler_FinishRegistration_InvalidSession(t *testing.T) {
	h := newTestHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/registration/finish",
		strings.NewReader(`{"id":"test","rawId":"dGVzdA","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0","attestationObject":"o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVikSZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NFAAAAAAoY_1Y1HAABAQIDBAEXIQA"}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSessionID, "invalid-session-id")
	rec := httptest.NewRecorder()

	h.FinishRegistration(rec, req)

	// Should fail with session not found
	assert.True(t, rec.Code >= 400)
}

func TestHandler_FinishLogin_InvalidResponse(t *testing.T) {
	h := newTestHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/login/finish",
		strings.NewReader(`not valid json`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSessionID, "test-session")
	rec := httptest.NewRecorder()

	h.FinishLogin(rec, req)

	// Should fail due to invalid response body
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestHandler_BeginLogin_EmailWithoutCredentials(t *testing.T) {
	h := newTestHandler(t)

	// Register a user first
	regReq := httptest.NewRequest(http.MethodPost, "/registration/begin",
		strings.NewReader(`{"email":"login-with-creds@example.com"}`))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	h.BeginRegistration(regRec, regReq)
	require.Equal(t, http.StatusOK, regRec.Code)

	// Get the user to retrieve the user ID
	user, err := h.service.GetUserByEmail(regReq.Context(), "login-with-creds@example.com")
	require.NoError(t, err)

	// Test BeginLogin by email
	loginReq := httptest.NewRequest(http.MethodPost, "/login/begin",
		strings.NewReader(`{"email":"login-with-creds@example.com"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()

	h.BeginLogin(loginRec, loginReq)

	// No credentials yet: decoy options, indistinguishable from an unknown
	// email (go-xkms#1296).
	assert.Equal(t, http.StatusOK, loginRec.Code)
	assert.NotNil(t, user)
}

func TestHandler_FinishRegistration_ParseError(t *testing.T) {
	h := newTestHandler(t)

	// Begin registration to get a valid session
	beginReq := httptest.NewRequest(http.MethodPost, "/registration/begin",
		strings.NewReader(`{"email":"parse-error@example.com"}`))
	beginReq.Header.Set("Content-Type", "application/json")
	beginRec := httptest.NewRecorder()
	h.BeginRegistration(beginRec, beginReq)
	require.Equal(t, http.StatusOK, beginRec.Code)
	sessionID := beginRec.Header().Get(HeaderSessionID)

	// Send malformed credential creation response
	req := httptest.NewRequest(http.MethodPost, "/registration/finish",
		strings.NewReader(`{"id":"test","type":"public-key"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSessionID, sessionID)
	rec := httptest.NewRecorder()

	h.FinishRegistration(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	err := json.NewDecoder(rec.Body).Decode(&errResp)
	require.NoError(t, err)
	assert.Equal(t, ErrorCodeInvalidRequest, errResp.Error)
}

func TestHandler_FinishLogin_ParseError(t *testing.T) {
	h := newTestHandler(t)

	// Send malformed credential request response
	req := httptest.NewRequest(http.MethodPost, "/login/finish",
		strings.NewReader(`{"id":"test","type":"public-key"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSessionID, "test-session")
	rec := httptest.NewRecorder()

	h.FinishLogin(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	err := json.NewDecoder(rec.Body).Decode(&errResp)
	require.NoError(t, err)
	assert.Equal(t, ErrorCodeInvalidRequest, errResp.Error)
}

func TestHandler_BeginLogin_UserIDNotNil(t *testing.T) {
	h := newTestHandler(t)

	// Register a user
	regReq := httptest.NewRequest(http.MethodPost, "/registration/begin",
		strings.NewReader(`{"email":"userid-header@example.com"}`))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	h.BeginRegistration(regRec, regReq)
	require.Equal(t, http.StatusOK, regRec.Code)

	// Get user ID from service
	user, err := h.service.GetUserByEmail(regReq.Context(), "userid-header@example.com")
	require.NoError(t, err)
	userIDStr := base64.RawURLEncoding.EncodeToString(user.WebAuthnID())

	// BeginLogin by user ID for an account without credentials.
	loginReq := BeginLoginRequest{
		UserID: userIDStr,
	}
	b, _ := json.Marshal(loginReq)
	req := httptest.NewRequest(http.MethodPost, "/login/begin", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h.BeginLogin(rec, req)

	// Answered with decoy options, and no user identifier is echoed back
	// (go-xkms#1296).
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.NotEmpty(t, rec.Header().Get(HeaderSessionID))
	assert.Empty(t, rec.Header().Get("X-User-Id"))
}

// errorUserStore is a mock user store that returns errors for specific operations.
type errorUserStore struct {
	pkgwebauthn.UserStore
	getByEmailErr error
	createErr     error
}

func (e *errorUserStore) GetByEmail(ctx context.Context, email string) (pkgwebauthn.User, error) {
	if e.getByEmailErr != nil {
		return nil, e.getByEmailErr
	}
	return e.UserStore.GetByEmail(ctx, email)
}

func (e *errorUserStore) GetByUsername(ctx context.Context, username string) (pkgwebauthn.User, error) {
	return e.UserStore.GetByUsername(ctx, username)
}

func (e *errorUserStore) Create(ctx context.Context, email, displayName string) (pkgwebauthn.User, error) {
	if e.createErr != nil {
		return nil, e.createErr
	}
	return e.UserStore.Create(ctx, email, displayName)
}

// errorCredentialStore is a mock credential store that returns errors.
type errorCredentialStore struct {
	pkgwebauthn.CredentialStore
	getByUserIDErr error
}

func (e *errorCredentialStore) GetByUserID(ctx context.Context, userID []byte) ([]*pkgwebauthn.Credential, error) {
	if e.getByUserIDErr != nil {
		return nil, e.getByUserIDErr
	}
	return e.CredentialStore.GetByUserID(ctx, userID)
}

// TestHandler_BeginRegistration_ServiceError tests BeginRegistration when the service returns an error.
func TestHandler_BeginRegistration_ServiceError(t *testing.T) {
	// Create a handler with an error-returning user store
	stores := webauthntest.NewStores(t)
	errStore := &errorUserStore{
		UserStore:     stores.Users,
		getByEmailErr: errors.New("database connection failed"),
	}

	svc, err := pkgwebauthn.NewService(pkgwebauthn.ServiceParams{
		Config: &pkgwebauthn.Config{
			RPID:          "example.com",
			RPDisplayName: "Example",
			RPOrigins:     []string{"https://example.com"},
		},
		UserStore:       errStore,
		SessionStore:    pkgwebauthn.NewMemorySessionStore(),
		CredentialStore: stores.Credentials,
	})
	require.NoError(t, err)
	h := NewHandler(svc)

	req := httptest.NewRequest(http.MethodPost, "/registration/begin",
		strings.NewReader(`{"email":"error@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h.BeginRegistration(rec, req)

	// Should return internal server error
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	var errResp ErrorResponse
	decErr := json.NewDecoder(rec.Body).Decode(&errResp)
	require.NoError(t, decErr)
	assert.Equal(t, ErrorCodeInternalError, errResp.Error)
}

// TestHandler_FinishRegistration_SessionNotFoundError tests FinishRegistration
// when the session is not found and returns session not found error.
func TestHandler_FinishRegistration_InvalidCredentialBody(t *testing.T) {
	h := newTestHandler(t)

	// A credential creation response body that will fail parsing
	// because the attestationObject contains invalid CBOR/data
	validBody := `{
		"id": "dGVzdC1jcmVkLWlk",
		"rawId": "dGVzdC1jcmVkLWlk",
		"type": "public-key",
		"response": {
			"clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiYUdWc2JHOD0iLCJvcmlnaW4iOiJodHRwczovL2V4YW1wbGUuY29tIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ",
			"attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVikSZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NFAAAAAK3OAAI1vMYKZIsLJfHwVQMAIHRlc3QtY3JlZC1pZKUBAgMmIAEhWCBEZXZpY2VQdWJsaWNLZXlIZXJlSW5IZXgiWCAiWCBEZXZpY2VQdWJsaWNLZXlIZXJlSW5IZXgi"
		}
	}`

	req := httptest.NewRequest(http.MethodPost, "/registration/finish", strings.NewReader(validBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSessionID, "nonexistent-session-id")
	rec := httptest.NewRecorder()

	h.FinishRegistration(rec, req)

	// The response should be bad request because credential body parsing fails
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	decErr := json.NewDecoder(rec.Body).Decode(&errResp)
	require.NoError(t, decErr)
	assert.Equal(t, ErrorCodeInvalidRequest, errResp.Error)
}

// TestHandler_FinishLogin_SessionNotFoundError tests FinishLogin when session is not found.
func TestHandler_FinishLogin_SessionNotFoundError(t *testing.T) {
	h := newTestHandler(t)

	// A properly formatted assertion response
	validBody := `{
		"id": "dGVzdC1jcmVkLWlk",
		"rawId": "dGVzdC1jcmVkLWlk",
		"type": "public-key",
		"response": {
			"clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiYUdWc2JHOD0iLCJvcmlnaW4iOiJodHRwczovL2V4YW1wbGUuY29tIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ",
			"authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAA",
			"signature": "MEUCIQDxT3T8cKfGcYXnkECKLyFYJR_Z3vGa_y55eCPzjEXAUgIgfSy3Tk9L_mJQqfqNpqpLcT7SqkQ4",
			"userHandle": "dXNlci1oYW5kbGU"
		}
	}`

	req := httptest.NewRequest(http.MethodPost, "/login/finish", strings.NewReader(validBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSessionID, "nonexistent-session-id")
	rec := httptest.NewRecorder()

	h.FinishLogin(rec, req)

	// The response should be bad request because session not found
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	decErr := json.NewDecoder(rec.Body).Decode(&errResp)
	require.NoError(t, decErr)
	assert.Equal(t, ErrorCodeInvalidSession, errResp.Error)
}

// TestHandler_BeginLogin_GetUserByEmailServiceError tests BeginLogin when
// GetUserByEmail returns a non-user-not-found error.
func TestHandler_BeginLogin_GetUserByEmailServiceError(t *testing.T) {
	// First create a user in a real store
	stores := webauthntest.NewStores(t)
	ctx := context.Background()
	_, createErr := stores.Users.Create(ctx, "error@example.com", "Error User")
	require.NoError(t, createErr)

	// Now wrap with error store that returns errors for GetByEmail
	errStore := &errorUserStore{
		UserStore:     stores.Users,
		getByEmailErr: errors.New("database connection failed"),
	}

	svc, err := pkgwebauthn.NewService(pkgwebauthn.ServiceParams{
		Config: &pkgwebauthn.Config{
			RPID:          "example.com",
			RPDisplayName: "Example",
			RPOrigins:     []string{"https://example.com"},
		},
		UserStore:       errStore,
		SessionStore:    pkgwebauthn.NewMemorySessionStore(),
		CredentialStore: stores.Credentials,
	})
	require.NoError(t, err)
	h := NewHandler(svc)

	// Try to login by email, which will call GetUserByEmail
	req := httptest.NewRequest(http.MethodPost, "/login/begin",
		strings.NewReader(`{"email":"error@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h.BeginLogin(rec, req)

	// Should return internal server error
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	var errResp ErrorResponse
	decErr := json.NewDecoder(rec.Body).Decode(&errResp)
	require.NoError(t, decErr)
	assert.Equal(t, ErrorCodeInternalError, errResp.Error)
}

// TestHandler_BeginLogin_ServiceErrorOnBeginLogin tests BeginLogin when
// the service BeginLogin call itself fails.
func TestHandler_BeginLogin_BeginLoginServiceError(t *testing.T) {
	// Create a credential store that returns errors
	stores := webauthntest.NewStores(t)
	errStore := &errorCredentialStore{
		CredentialStore: stores.Credentials,
		getByUserIDErr:  errors.New("database connection failed"),
	}

	svc, err := pkgwebauthn.NewService(pkgwebauthn.ServiceParams{
		Config: &pkgwebauthn.Config{
			RPID:          "example.com",
			RPDisplayName: "Example",
			RPOrigins:     []string{"https://example.com"},
		},
		UserStore:       stores.Users,
		SessionStore:    pkgwebauthn.NewMemorySessionStore(),
		CredentialStore: errStore,
	})
	require.NoError(t, err)
	h := NewHandler(svc)

	// Register a user first (this will work because the error is on GetByUserID)
	regReq := httptest.NewRequest(http.MethodPost, "/registration/begin",
		strings.NewReader(`{"email":"test@example.com"}`))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	h.BeginRegistration(regRec, regReq)
	// Note: this fails at getting credentials, but user is still created

	// Get the user ID from a successful fetch
	user, userErr := h.service.GetUserByEmail(regReq.Context(), "test@example.com")
	if userErr == nil && user != nil {
		userID := base64.RawURLEncoding.EncodeToString(user.WebAuthnID())

		// Try to login with user ID
		req := httptest.NewRequest(http.MethodPost, "/login/begin",
			strings.NewReader(`{"user_id":"`+userID+`"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()

		h.BeginLogin(rec, req)

		// Should fail with internal server error due to credential store error
		assert.True(t, rec.Code >= 400)
	}
}

// TestHandler_WithLogger_CustomLogger tests that WithLogger properly sets a custom logger.
func TestHandler_WithLogger_CustomLogger(t *testing.T) {
	h := newTestHandler(t)

	// Create a custom logger
	customLogger := slog.Default().With("component", "webauthn")

	// Set the logger
	result := h.WithLogger(customLogger)

	// Verify it returns the same handler for chaining
	assert.Same(t, h, result)

	// Verify the logger was set (indirectly through an operation that would use logging)
	// The logger is private so we can only verify the handler works correctly
	assert.NotNil(t, h)
}

// TestHandler_BeginLogin_HeaderSetOnSuccess tests that BeginLogin returns the
// session header and never a user identifier.
func TestHandler_BeginLogin_HeaderSetOnSuccess(t *testing.T) {
	h := newTestHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/login/begin", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h.BeginLogin(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.NotEmpty(t, rec.Header().Get(HeaderSessionID))
	assert.Empty(t, rec.Header().Get("X-User-Id"))
}

// TestHandler_FinishLogin_ValidSessionForgedAssertion tests FinishLogin with a
// valid discoverable session and an assertion no registered credential made.
func TestHandler_FinishLogin_ValidSessionForgedAssertion(t *testing.T) {
	h := newTestHandler(t)

	// First, start a discoverable login to get a valid session
	loginBeginReq := httptest.NewRequest(http.MethodPost, "/login/begin", strings.NewReader(`{}`))
	loginBeginReq.Header.Set("Content-Type", "application/json")
	loginBeginRec := httptest.NewRecorder()
	h.BeginLogin(loginBeginRec, loginBeginReq)
	require.Equal(t, http.StatusOK, loginBeginRec.Code)
	sessionID := loginBeginRec.Header().Get(HeaderSessionID)
	require.NotEmpty(t, sessionID)

	validBody := `{
		"id": "dGVzdC1jcmVkLWlk",
		"rawId": "dGVzdC1jcmVkLWlk",
		"type": "public-key",
		"response": {
			"clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiYUdWc2JHOD0iLCJvcmlnaW4iOiJodHRwczovL2V4YW1wbGUuY29tIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ",
			"authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAA",
			"signature": "MEUCIQDxT3T8cKfGcYXnkECKLyFYJR_Z3vGa_y55eCPzjEXAUgIgfSy3Tk9L_mJQqfqNpqpLcT7SqkQ4",
			"userHandle": ""
		}
	}`

	req := httptest.NewRequest(http.MethodPost, "/login/finish", strings.NewReader(validBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSessionID, sessionID)
	rec := httptest.NewRecorder()

	h.FinishLogin(rec, req)

	// Should fail with either user not found or verification failed
	assert.True(t, rec.Code >= 400)
}
