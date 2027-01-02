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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"
)

// =============================================================================
// CreateOrderWithReplaces Error Paths
// =============================================================================

func TestCreateOrderWithReplaces_InvalidCertIDCoverage90(t *testing.T) {
	client := createTestClientWithLoggerCoverage90("http://example.com/directory")

	ctx := context.Background()
	_, err := client.CreateOrderWithReplaces(ctx, []string{"example.com"}, "")
	if err == nil {
		t.Error("expected error for empty certID")
	}
}

func TestCreateOrderWithReplaces_InvalidDomainsCoverage90(t *testing.T) {
	client := createTestClientWithLoggerCoverage90("http://example.com/directory")

	ctx := context.Background()
	_, err := client.CreateOrderWithReplaces(ctx, nil, "test-cert-id")
	if err == nil {
		t.Error("expected error for nil domains")
	}

	_, err = client.CreateOrderWithReplaces(ctx, []string{}, "test-cert-id")
	if err == nil {
		t.Error("expected error for empty domains")
	}
}

// =============================================================================
// CreateOrderWithReplaces Tests
// =============================================================================

func TestCreateOrderWithReplaces_EmptyDomains91(t *testing.T) {
	client := &Client{
		config:     &Config{DirectoryURL: "https://example.com/directory"},
		httpClient: http.DefaultClient,
		logger:     slog.Default(),
	}

	ctx := context.Background()
	_, err := client.CreateOrderWithReplaces(ctx, nil, "test-cert-id")

	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidDomains)
}

func TestCreateOrderWithReplaces_EmptyCertID91(t *testing.T) {
	client := &Client{
		config:     &Config{DirectoryURL: "https://example.com/directory"},
		httpClient: http.DefaultClient,
		logger:     slog.Default(),
	}

	ctx := context.Background()
	_, err := client.CreateOrderWithReplaces(ctx, []string{"example.com"}, "")

	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidCertificateID)
}

func TestCreateOrderWithReplaces_NoRenewalInfoEndpoint91(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			// No renewalInfo endpoint
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client := &Client{
		config:     &Config{DirectoryURL: server.URL + "/directory"},
		httpClient: http.DefaultClient,
		logger:     slog.Default(),
	}

	ctx := context.Background()
	_, err := client.CreateOrderWithReplaces(ctx, []string{"example.com"}, "test-cert-id")

	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrARINotSupported)
}

// =============================================================================
// createOrderWithReplacesInternal Tests
// =============================================================================

func TestCreateOrderWithReplacesInternal_AuthorizeOrderError91(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/new-order":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"type":   "urn:ietf:params:acme:error:unauthorized",
				"detail": "Unauthorized",
				"status": 403,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	acmeClient := &acme.Client{
		DirectoryURL: server.URL + "/directory",
		Key:          key,
		HTTPClient:   server.Client(),
	}

	client := &Client{
		client:        acmeClient,
		config:        &Config{DirectoryURL: server.URL + "/directory", Timeout: 30 * time.Second},
		httpClient:    server.Client(),
		logger:        slog.Default(),
		accountSigner: key,
	}

	ctx := context.Background()
	order, err := client.createOrderWithReplacesInternal(ctx, []acme.AuthzID{{Type: "dns", Value: "example.com"}}, "test-replaces")

	assert.Error(t, err)
	assert.Nil(t, order)
}

func TestCreateOrderWithReplacesInternal_Success91(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/new-account":
			w.Header().Set("Location", server.URL+"/account/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":  "valid",
				"contact": []string{"mailto:test@example.com"},
				"orders":  server.URL + "/account/1/orders",
			})
		case "/new-order":
			w.Header().Set("Location", server.URL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":         "pending",
				"identifiers":    []map[string]string{{"type": "dns", "value": "example.com"}},
				"authorizations": []string{server.URL + "/authz/1"},
				"finalize":       server.URL + "/finalize/1",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	acmeClient := &acme.Client{
		DirectoryURL: server.URL + "/directory",
		Key:          key,
		HTTPClient:   server.Client(),
	}

	client := &Client{
		client:        acmeClient,
		config:        &Config{DirectoryURL: server.URL + "/directory", Timeout: 30 * time.Second},
		httpClient:    server.Client(),
		logger:        slog.Default(),
		accountSigner: key,
	}

	ctx := context.Background()
	order, err := client.createOrderWithReplacesInternal(ctx, []acme.AuthzID{{Type: "dns", Value: "example.com"}}, "test-replaces")

	require.NoError(t, err)
	assert.NotNil(t, order)
	assert.Equal(t, "pending", order.Status)
}

// TestCreateOrderWithReplaces_WithMockServer tests CreateOrderWithReplaces
func TestCreateOrderWithReplaces_WithMockServer(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/directory":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":    server.URL + "/new-nonce",
				"newAccount":  server.URL + "/new-account",
				"newOrder":    server.URL + "/new-order",
				"renewalInfo": server.URL + "/renewalInfo",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/new-account":
			w.Header().Set("Location", server.URL+"/account/1")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"status":  "valid",
				"contact": []string{"mailto:test@example.com"},
				"orders":  server.URL + "/account/1/orders",
			})
		case "/new-order":
			w.Header().Set("Location", server.URL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"status":         "pending",
				"expires":        time.Now().Add(24 * time.Hour).Format(time.RFC3339),
				"identifiers":    []map[string]string{{"type": "dns", "value": "example.com"}},
				"authorizations": []string{server.URL + "/authz/1"},
				"finalize":       server.URL + "/finalize/1",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	acmeClient := &acme.Client{
		DirectoryURL: server.URL + "/directory",
		Key:          key,
		HTTPClient:   server.Client(),
	}

	client := &Client{
		client:        acmeClient,
		config:        &Config{DirectoryURL: server.URL + "/directory", Timeout: 30 * time.Second},
		httpClient:    server.Client(),
		logger:        slog.Default(),
		accountSigner: key,
	}

	order, err := client.CreateOrderWithReplaces(context.Background(), []string{"example.com"}, "YWtp.c2VyaWFs")
	require.NoError(t, err)
	assert.NotNil(t, order)
	assert.Equal(t, "pending", order.Status)
}

// TestCreateOrderWithReplaces_ARINotSupported tests CreateOrderWithReplaces when ARI not supported
func TestCreateOrderWithReplaces_ARINotSupported(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/directory":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
				// No renewalInfo - ARI not supported
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	acmeClient := &acme.Client{
		DirectoryURL: server.URL + "/directory",
		Key:          key,
		HTTPClient:   server.Client(),
	}

	client := &Client{
		client:        acmeClient,
		config:        &Config{DirectoryURL: server.URL + "/directory", Timeout: 30 * time.Second},
		httpClient:    server.Client(),
		logger:        slog.Default(),
		accountSigner: key,
	}

	_, err := client.CreateOrderWithReplaces(context.Background(), []string{"example.com"}, "YWtp.c2VyaWFs")
	assert.ErrorIs(t, err, ErrARINotSupported)
}
