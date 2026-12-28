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
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/stretchr/testify/assert"
)

func TestEncodeJSONWithLoggerNilLogger(t *testing.T) {
	// Test with nil logger - should use slog.Default()
	rr := httptest.NewRecorder()
	data := map[string]string{"test": "value"}

	// Should not panic with nil logger
	encodeJSONWithLogger(rr, data, nil)

	// Verify JSON was written
	assert.Equal(t, http.StatusOK, rr.Code)
	var result map[string]string
	err := json.NewDecoder(rr.Body).Decode(&result)
	assert.NoError(t, err)
	assert.Equal(t, "value", result["test"])
}

// TestEncodeJSONWithLoggerEncodingError tests encodeJSONWithLogger with unencodable value
func TestEncodeJSONWithLoggerEncodingError(t *testing.T) {
	rr := httptest.NewRecorder()

	// Create a channel which cannot be JSON encoded
	unencodable := make(chan int)

	// Should log error but not panic
	encodeJSONWithLogger(rr, unencodable, nil)
}

func TestCoveragePush_EncodeJSONWithLogger_Success(t *testing.T) {
	w := httptest.NewRecorder()
	logger := slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil))

	data := map[string]string{"key": "value"}
	encodeJSONWithLogger(w, data, logger)

	var result map[string]string
	err := json.NewDecoder(w.Body).Decode(&result)
	assert.NoError(t, err)
	assert.Equal(t, "value", result["key"])
}

func TestCoveragePush_EncodeJSONWithLogger_NilLogger(t *testing.T) {
	w := httptest.NewRecorder()

	data := map[string]string{"key": "value"}
	encodeJSONWithLogger(w, data, nil)

	var result map[string]string
	err := json.NewDecoder(w.Body).Decode(&result)
	assert.NoError(t, err)
	assert.Equal(t, "value", result["key"])
}

// brokenWriterCovPush simulates a write error for testing
type brokenWriterCovPush struct {
	http.ResponseWriter
}

func (b *brokenWriterCovPush) Write(_ []byte) (int, error) {
	return 0, errors.New("broken writer")
}

func TestCoveragePush_EncodeJSONWithLogger_WriteError(t *testing.T) {
	logBuf := bytes.NewBuffer(nil)
	logger := slog.New(slog.NewTextHandler(logBuf, nil))

	w := &brokenWriterCovPush{ResponseWriter: httptest.NewRecorder()}

	data := map[string]string{"key": "value"}
	encodeJSONWithLogger(w, data, logger)

	// Verify error was logged
	assert.Contains(t, logBuf.String(), "failed to encode JSON response")
}

func TestCoveragePush_ValidateContactURLs(t *testing.T) {
	testCases := []struct {
		name     string
		contacts []string
		wantErr  bool
	}{
		{"valid mailto", []string{"mailto:test@example.com"}, false},
		{"multiple valid", []string{"mailto:a@example.com", "mailto:b@example.com"}, false},
		{"empty", []string{}, false},
		{"mailto with hfields", []string{"mailto:test@example.com?subject=test"}, true},
		{"mailto with multiple addr", []string{"mailto:a@example.com,b@example.com"}, true},
		{"invalid email", []string{"mailto:not-an-email"}, true},
		{"unsupported scheme", []string{"tel:+1234567890"}, true},
		{"no scheme", []string{"test@example.com"}, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateContactURLs(tc.contacts)
			if tc.wantErr {
				assert.NotNil(t, err)
			} else {
				assert.Nil(t, err)
			}
		})
	}
}

func TestCoveragePush_OrderResponse_NonceError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Set failing nonce generator
	service.SetNonceGenerator(func() (string, error) {
		return "", errors.New("nonce generation failed")
	})

	order := &entities.ACMEOrder{
		ID:     12345,
		Status: common.StatusPending,
		Identifiers: []entities.ACMEIdentifier{
			{Type: "dns", Value: "example.com"},
		},
	}

	w := httptest.NewRecorder()
	service.orderResponse(w, order, http.StatusOK)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestCoveragePush_RespondWithAccount_NonceError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Set failing nonce generator
	service.SetNonceGenerator(func() (string, error) {
		return "", errors.New("nonce generation failed")
	})

	account := &entities.ACMEAccount{
		ID:      12345,
		Status:  common.StatusValid,
		Contact: []string{"mailto:test@example.com"},
	}

	w := httptest.NewRecorder()
	service.respondWithAccount(w, account, http.StatusOK)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestCoveragePush_AccountURL(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	account := &entities.ACMEAccount{
		ID: 12345,
	}

	url := service.accountURL(account)
	assert.Equal(t, "https://acme.test.example.com/acme/account/12345", url)
}

func TestCoveragePush_GenerateNonce(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	nonce, err := service.generateNonce()
	assert.NoError(t, err)
	assert.NotEmpty(t, nonce)
}

func TestCoveragePush_GenerateNonce_Error(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.SetNonceGenerator(func() (string, error) {
		return "", errors.New("generation failed")
	})

	nonce, err := service.generateNonce()
	assert.Error(t, err)
	assert.Empty(t, nonce)
}

func TestCoveragePush_ChallengeResponse(t *testing.T) {
	challenge := &entities.ACMEChallenge{
		ID:     12345,
		Type:   "http-01",
		URL:    "https://acme.test.example.com/acme/challenge/12345",
		Status: common.StatusPending,
		Token:  "test-token",
	}

	w := httptest.NewRecorder()
	challengeResponse(w, challenge)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))

	var resp map[string]interface{}
	err := json.NewDecoder(w.Body).Decode(&resp)
	assert.NoError(t, err)
	assert.Equal(t, "http-01", resp["type"])
}
