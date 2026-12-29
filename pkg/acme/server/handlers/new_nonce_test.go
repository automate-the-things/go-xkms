//go:build codec_json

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

package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewNonceHandler_HEAD(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodHead, "/acme/new-nonce", nil)
	w := httptest.NewRecorder()

	service.NewNonceHandler(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.NotEmpty(t, w.Header().Get("Replay-Nonce"))
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	assert.Contains(t, w.Header().Get("Link"), "/acme/directory")
}

func TestNewNonceHandler_GET(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodGet, "/acme/new-nonce", nil)
	w := httptest.NewRecorder()

	service.NewNonceHandler(w, req)

	assert.Equal(t, http.StatusNoContent, w.Code)
	assert.NotEmpty(t, w.Header().Get("Replay-Nonce"))
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	assert.Contains(t, w.Header().Get("Link"), "/acme/directory")
}

func TestNewNonceHandler_InvalidMethod(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodPost, "/acme/new-nonce", nil)
	w := httptest.NewRecorder()

	service.NewNonceHandler(w, req)

	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
}

func TestNewNonceHandler_UniquenessVerification(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	nonces := make(map[string]bool)

	// Generate 100 nonces and verify uniqueness
	for i := 0; i < 100; i++ {
		req := httptest.NewRequest(http.MethodHead, "/acme/new-nonce", nil)
		w := httptest.NewRecorder()

		service.NewNonceHandler(w, req)

		nonce := w.Header().Get("Replay-Nonce")
		assert.NotEmpty(t, nonce, "Nonce should not be empty")
		assert.False(t, nonces[nonce], "Nonce should be unique")
		nonces[nonce] = true
	}

	assert.Equal(t, 100, len(nonces), "Should have 100 unique nonces")
}

// TestNewNonceHandlerHEAD tests the new-nonce handler with HEAD method
func TestNewNonceHandlerHEAD(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Test HEAD request
	req := httptest.NewRequest(http.MethodHead, "https://acme.test.example.com/acme/new-nonce", nil)
	rr := httptest.NewRecorder()

	service.NewNonceHandler(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.NotEmpty(t, rr.Header().Get("Replay-Nonce"))
}

// TestNewNonceHandlerInvalidMethod tests the new-nonce handler with an invalid method
func TestNewNonceHandlerInvalidMethod(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Test POST request (not allowed for new-nonce)
	req := httptest.NewRequest(http.MethodPost, "https://acme.test.example.com/acme/new-nonce", nil)
	rr := httptest.NewRecorder()

	service.NewNonceHandler(rr, req)

	// new-nonce only accepts GET and HEAD
	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
}

// TestNewNonceHandlerDELETEMethod tests the new-nonce handler with unsupported DELETE method
func TestNewNonceHandlerDELETEMethod(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodDelete, "https://acme.test.example.com/acme/new-nonce", nil)
	rr := httptest.NewRecorder()

	service.NewNonceHandler(rr, req)

	// DELETE should return Method Not Allowed
	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
}

// TestNewNonceHandlerPUTMethod tests the new-nonce handler with unsupported PUT method
func TestNewNonceHandlerPUTMethod(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodPut, "https://acme.test.example.com/acme/new-nonce", nil)
	rr := httptest.NewRecorder()

	service.NewNonceHandler(rr, req)

	// PUT should return Method Not Allowed
	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
}

func TestNewNonceHandlerGet(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodGet, "https://acme.test.example.com/acme/new-nonce", nil)
	rr := httptest.NewRecorder()

	service.NewNonceHandler(rr, req)

	assert.Equal(t, http.StatusNoContent, rr.Code)
	assert.NotEmpty(t, rr.Header().Get("Replay-Nonce"))
}

// TestNewNonceHandler_MethodNotAllowedPATCH tests NewNonceHandler with PATCH method
func TestNewNonceHandler_MethodNotAllowedPATCH(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodPatch, "/acme/new-nonce", nil)
	resp := httptest.NewRecorder()
	service.NewNonceHandler(resp, req)

	assert.Equal(t, http.StatusMethodNotAllowed, resp.Code)
}

// TestNewNonceHandler_MethodNotAllowedOPTIONS tests NewNonceHandler with OPTIONS method
func TestNewNonceHandler_MethodNotAllowedOPTIONS(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodOptions, "/acme/new-nonce", nil)
	resp := httptest.NewRecorder()
	service.NewNonceHandler(resp, req)

	assert.Equal(t, http.StatusMethodNotAllowed, resp.Code)
}

// TestCov92_NewNonceHandler_PUTMethod tests NewNonceHandler with PUT method.
func TestCov92_NewNonceHandler_PUTMethod(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodPut, "/acme/new-nonce", nil)
	w := httptest.NewRecorder()

	service.NewNonceHandler(w, req)

	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
}

// TestCov92_NewNonceHandler_DELETEMethod tests NewNonceHandler with DELETE method.
func TestCov92_NewNonceHandler_DELETEMethod(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodDelete, "/acme/new-nonce", nil)
	w := httptest.NewRecorder()

	service.NewNonceHandler(w, req)

	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
}

func TestNewNonceHandler_PatchMethod(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodPatch, "/acme/new-nonce", nil)
	rr := httptest.NewRecorder()

	service.NewNonceHandler(rr, req)
	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
}

func TestNewNonceHandler_PutMethod(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodPut, "/acme/new-nonce", nil)
	rr := httptest.NewRecorder()

	service.NewNonceHandler(rr, req)
	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
}
