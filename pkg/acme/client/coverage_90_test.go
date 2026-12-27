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

package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// =============================================================================
// encodePrivateKeyPEM Tests (types.go)
// =============================================================================

func TestEncodePrivateKeyPEM_Coverage90(t *testing.T) {
	t.Run("RSA key", func(t *testing.T) {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		pemBytes, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Contains(pemBytes, []byte("RSA PRIVATE KEY")) {
			t.Error("expected RSA PRIVATE KEY block")
		}
	})

	t.Run("ECDSA key", func(t *testing.T) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pemBytes, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Contains(pemBytes, []byte("EC PRIVATE KEY")) {
			t.Error("expected EC PRIVATE KEY block")
		}
	})

	t.Run("Ed25519 key", func(t *testing.T) {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		pemBytes, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Contains(pemBytes, []byte("PRIVATE KEY")) {
			t.Error("expected PRIVATE KEY block")
		}
	})

	t.Run("unsupported key type", func(t *testing.T) {
		_, err := encodePrivateKeyPEM("not a key")
		if !errors.Is(err, ErrUnsupportedKeyType) {
			t.Errorf("expected ErrUnsupportedKeyType, got %v", err)
		}
	})
}

// =============================================================================
// ACMEError Tests (errors.go)
// =============================================================================

func TestACMEError_ShortType_Coverage90(t *testing.T) {
	err := &ACMEError{
		Type: ErrTypeBadNonce,
	}
	short := err.ShortType()
	if short != "badNonce" {
		t.Errorf("expected 'badNonce', got %q", short)
	}
}

func TestACMEError_Is_Coverage90(t *testing.T) {
	err1 := &ACMEError{Type: ErrTypeBadNonce}
	err2 := &ACMEError{Type: ErrTypeBadNonce}
	err3 := &ACMEError{Type: ErrTypeBadCSR}

	if !err1.Is(err2) {
		t.Error("expected Is to return true for same type")
	}
	if err1.Is(err3) {
		t.Error("expected Is to return false for different type")
	}
	if err1.Is(errors.New("other")) {
		t.Error("expected Is to return false for non-ACMEError")
	}
}

func TestACMEError_IsRetryable_Coverage90(t *testing.T) {
	retryableTypes := []string{
		ErrTypeBadNonce,
		ErrTypeConnection,
		ErrTypeDNS,
		ErrTypeServerInternal,
		ErrTypeRateLimited,
	}
	for _, errType := range retryableTypes {
		err := &ACMEError{Type: errType}
		if !err.IsRetryable() {
			t.Errorf("expected %s to be retryable", errType)
		}
	}

	nonRetryable := &ACMEError{Type: ErrTypeBadCSR}
	if nonRetryable.IsRetryable() {
		t.Error("expected BadCSR to not be retryable")
	}
}

// =============================================================================
// Type String Methods
// =============================================================================

func TestTypeStringMethods_Coverage90(t *testing.T) {
	t.Run("AuthorizationType.String", func(t *testing.T) {
		at := AuthzTypeDNS
		if at.String() != "dns" {
			t.Errorf("expected 'dns', got %q", at.String())
		}
	})

	t.Run("ChallengeType.String", func(t *testing.T) {
		ct := ChallengeTypeHTTP01
		if ct.String() != "http-01" {
			t.Errorf("expected 'http-01', got %q", ct.String())
		}
	})

	t.Run("AccountStatus.String", func(t *testing.T) {
		as := AccountStatusValid
		if as.String() != "valid" {
			t.Errorf("expected 'valid', got %q", as.String())
		}
	})

	t.Run("OrderStatus.String", func(t *testing.T) {
		os := OrderStatusPending
		if os.String() != "pending" {
			t.Errorf("expected 'pending', got %q", os.String())
		}
	})
}

// =============================================================================
// CertificateRequest Validation
// =============================================================================

func TestCertificateRequestValidate_Coverage90(t *testing.T) {
	t.Run("missing AuthzType", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzValue:    "example.com",
			ChallengeType: "http-01",
			CSR:           []byte("csr"),
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingAuthzType) {
			t.Errorf("expected ErrMissingAuthzType, got %v", err)
		}
	})

	t.Run("missing AuthzValue", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:     "dns",
			ChallengeType: "http-01",
			CSR:           []byte("csr"),
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingAuthzValue) {
			t.Errorf("expected ErrMissingAuthzValue, got %v", err)
		}
	})

	t.Run("missing ChallengeType", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:  "dns",
			AuthzValue: "example.com",
			CSR:        []byte("csr"),
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingChallengeType) {
			t.Errorf("expected ErrMissingChallengeType, got %v", err)
		}
	})

	t.Run("missing CSR", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:     "dns",
			AuthzValue:    "example.com",
			ChallengeType: "http-01",
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingCSR) {
			t.Errorf("expected ErrMissingCSR, got %v", err)
		}
	})

	t.Run("valid request", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:     "dns",
			AuthzValue:    "example.com",
			ChallengeType: "http-01",
			CSR:           []byte("csr"),
		}
		err := req.Validate()
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

// =============================================================================
// Client Operations Tests (client.go) - ListOrders, GetOrder, etc.
// =============================================================================

func TestClient_ListOrders_Client90(t *testing.T) {
	// Create a mock server that simulates an ACME server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/orders" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(ordersListResponse{
				Orders: []string{
					"https://example.com/order/1",
					"https://example.com/order/2",
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	t.Run("fetches orders from URL", func(t *testing.T) {
		// Test fetchOrdersList directly
		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		orders, err := client.fetchOrdersList(context.Background(), server.URL+"/orders")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(orders) != 2 {
			t.Errorf("expected 2 orders, got %d", len(orders))
		}
	})
}

func TestClient_fetchOrdersList_Client90(t *testing.T) {
	t.Run("request creation error", func(t *testing.T) {
		client := &Client{
			httpClient: http.DefaultClient,
			logger:     slog.Default(),
		}

		// Use invalid URL to trigger request creation error
		_, err := client.fetchOrdersList(context.Background(), "://invalid-url")
		if err == nil {
			t.Error("expected error for invalid URL")
		}
	})

	t.Run("server error status", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("server error"))
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		_, err := client.fetchOrdersList(context.Background(), server.URL)
		if err == nil {
			t.Error("expected error for server error")
		}
		var caErr *caerrors.TrustedCAError
		if !errors.As(err, &caErr) || caErr.Type != caerrors.ConnectionFailure {
			t.Errorf("expected caerrors.ConnectionFailure, got %v", err)
		}
	})

	t.Run("invalid JSON response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("not valid json"))
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		_, err := client.fetchOrdersList(context.Background(), server.URL)
		if err == nil {
			t.Error("expected error for invalid JSON")
		}
	})

	t.Run("server error status with unreadable body", func(t *testing.T) {
		// Declaring a larger Content-Length than actually written causes
		// io.ReadAll(resp.Body) to fail with an unexpected EOF once the
		// server closes the connection, without any permission tricks.
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("short"))
		}))
		defer server.Close()

		var logBuf bytes.Buffer
		client := &Client{
			httpClient: server.Client(),
			logger:     slog.New(slog.NewTextHandler(&logBuf, nil)),
		}

		_, err := client.fetchOrdersList(context.Background(), server.URL)
		if err == nil {
			t.Fatal("expected error for server error")
		}
		var caErr *caerrors.TrustedCAError
		if !errors.As(err, &caErr) || caErr.Type != caerrors.ConnectionFailure {
			t.Errorf("expected caerrors.ConnectionFailure, got %v", err)
		}
		// The failure to read the diagnostic body is itself reported, not
		// silently dropped.
		if !strings.Contains(logBuf.String(), "bodyReadError") {
			t.Errorf("expected bodyReadError to be logged, got: %s", logBuf.String())
		}
	})
}

func TestClient_GetOrder_Client90(t *testing.T) {
	t.Run("empty order URL", func(t *testing.T) {
		client := &Client{
			logger: slog.Default(),
		}
		_, err := client.GetOrder(context.Background(), "")
		if !errors.Is(err, ErrInvalidOrderURL) {
			t.Errorf("expected ErrInvalidOrderURL, got %v", err)
		}
	})
}

func TestClient_DeactivateAuthorization_Client90(t *testing.T) {
	t.Run("empty authorization URL", func(t *testing.T) {
		client := &Client{
			logger: slog.Default(),
		}
		err := client.DeactivateAuthorization(context.Background(), "")
		if !errors.Is(err, ErrInvalidAuthorizationURL) {
			t.Errorf("expected ErrInvalidAuthorizationURL, got %v", err)
		}
	})
}

func TestClient_GetAuthorization_Client90(t *testing.T) {
	t.Run("empty authorization URL", func(t *testing.T) {
		client := &Client{
			logger: slog.Default(),
		}
		_, err := client.GetAuthorization(context.Background(), "")
		if !errors.Is(err, ErrInvalidAuthorizationURL) {
			t.Errorf("expected ErrInvalidAuthorizationURL, got %v", err)
		}
	})
}
