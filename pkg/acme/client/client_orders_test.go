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
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"
)

// =============================================================================
// ListOrders - Test fetchOrdersList directly (full ListOrders uses ACME retry logic)
// =============================================================================

func TestFetchOrdersList_ConnectionRefused(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client := &Client{
		logger:     slog.Default(),
		httpClient: http.DefaultClient,
		config:     &Config{DirectoryURL: "http://localhost:65535"},
		client: &acme.Client{
			DirectoryURL: "http://localhost:65535",
			Key:          privateKey,
		},
	}

	// Try to fetch from a port that won't be listening
	_, err = client.fetchOrdersList(context.Background(), "http://localhost:65535/orders")
	require.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}

func TestFetchOrdersList_ContextCancelled(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client := &Client{
		logger:     slog.Default(),
		httpClient: http.DefaultClient,
		config:     &Config{DirectoryURL: "http://localhost"},
		client: &acme.Client{
			DirectoryURL: "http://localhost",
			Key:          privateKey,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, err = client.fetchOrdersList(ctx, "http://localhost/orders")
	require.Error(t, err)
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

// =============================================================================
// ListOrders Full Flow Tests
// =============================================================================

func TestListOrders_FullFlow_AccountError(t *testing.T) {
	// Create server that returns an error on account fetch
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
			// Return error when trying to get account
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"type":   "urn:ietf:params:acme:error:unauthorized",
				"detail": "Account not found",
				"status": 401,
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
	orders, err := client.ListOrders(ctx)

	assert.Error(t, err)
	assert.Nil(t, orders)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.InternalServer, caErr.Type)
}

func TestListOrders_FullFlow_NoOrdersURL(t *testing.T) {
	// Create server that returns account without orders URL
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
			w.Header().Set("Location", server.URL+"/acme/acct/1")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":  "valid",
				"contact": []string{"mailto:test@example.com"},
				// No orders field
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
	orders, err := client.ListOrders(ctx)

	assert.Error(t, err)
	assert.Nil(t, orders)
	assert.ErrorIs(t, err, ErrNoOrdersURL)
}

func TestListOrders_FullFlow_FetchOrdersListError(t *testing.T) {
	// Create server that returns account with invalid orders URL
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
			w.Header().Set("Location", server.URL+"/acme/acct/1")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":  "valid",
				"contact": []string{"mailto:test@example.com"},
				"orders":  server.URL + "/acme/orders",
			})
		case "/acme/orders":
			// Return error on orders list
			w.WriteHeader(http.StatusInternalServerError)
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
	orders, err := client.ListOrders(ctx)

	assert.Error(t, err)
	assert.Nil(t, orders)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}

func TestListOrders_FullFlow_Success(t *testing.T) {
	orderURLs := []string{
		"https://acme.example.com/orders/1",
		"https://acme.example.com/orders/2",
		"https://acme.example.com/orders/3",
	}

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
			w.Header().Set("Location", server.URL+"/acme/acct/1")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":  "valid",
				"contact": []string{"mailto:test@example.com"},
				"orders":  server.URL + "/acme/orders",
			})
		case "/acme/orders":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"orders": orderURLs,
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
	orders, err := client.ListOrders(ctx)

	require.NoError(t, err)
	assert.Equal(t, orderURLs, orders)
}

func TestFetchOrdersList_InvalidJSON(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{invalid json`))
	}))
	defer server.Close()

	client := &Client{
		httpClient: server.Client(),
		logger:     slog.Default(),
	}

	ctx := context.Background()
	orders, err := client.fetchOrdersList(ctx, server.URL+"/orders")

	assert.Error(t, err)
	assert.Nil(t, orders)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.SerializationFailure, caErr.Type)
}

func TestFetchOrdersList_RequestCreationError(t *testing.T) {
	client := &Client{
		httpClient: http.DefaultClient,
		logger:     slog.Default(),
	}

	ctx := context.Background()
	// Invalid URL will cause request creation to fail
	orders, err := client.fetchOrdersList(ctx, "://invalid-url")

	assert.Error(t, err)
	assert.Nil(t, orders)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}

// TestListOrders_WithMockServer tests ListOrders with a full mock server
func TestListOrders_WithMockServer(t *testing.T) {
	orderURLs := []string{
		"https://acme.example.com/orders/1",
		"https://acme.example.com/orders/2",
	}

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
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/acme/acct/1":
			w.Header().Set("Location", server.URL+"/acme/acct/1")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"status":  "valid",
				"contact": []string{"mailto:test@example.com"},
				"orders":  server.URL + "/acme/orders",
			})
		case "/acme/orders":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"orders": orderURLs,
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
		storage:       newMockStorage(),
	}

	// Test fetchOrdersList directly
	urls, err := client.fetchOrdersList(context.Background(), server.URL+"/acme/orders")
	require.NoError(t, err)
	assert.Equal(t, orderURLs, urls)
}

// TestGetOrder_WithMockServer tests GetOrder with a full mock server
func TestGetOrder_WithMockServer(t *testing.T) {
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
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/acme/order/1":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"status":         "ready",
				"expires":        time.Now().Add(24 * time.Hour).Format(time.RFC3339),
				"identifiers":    []map[string]string{{"type": "dns", "value": "example.com"}},
				"authorizations": []string{server.URL + "/authz/1"},
				"finalize":       server.URL + "/finalize/1",
				"certificate":    server.URL + "/cert/1",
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

	order, err := client.GetOrder(context.Background(), server.URL+"/acme/order/1")
	require.NoError(t, err)
	assert.NotNil(t, order)
	assert.Equal(t, "ready", order.Status)
}

// TestGetOrder_NotFound tests GetOrder with a not found response
func TestGetOrder_NotFound(t *testing.T) {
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
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/acme/order/nonexistent":
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"type":   "urn:ietf:params:acme:error:malformed",
				"detail": "Order not found",
				"status": 404,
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

	_, err := client.GetOrder(context.Background(), server.URL+"/acme/order/nonexistent")
	assert.Error(t, err)
}

// =============================================================================
// ListOrders Tests
// =============================================================================

func TestCoveragePush_ListOrders_Success(t *testing.T) {
	// Create mock server that returns order list
	orders := []string{
		"https://acme.example.com/orders/1",
		"https://acme.example.com/orders/2",
		"https://acme.example.com/orders/3",
	}
	ordersResp := ordersListResponse{Orders: orders}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ordersResp)
	}))
	defer server.Close()

	// Create client with mock HTTP client
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client := &Client{
		logger:     slog.Default(),
		httpClient: server.Client(),
		config:     &Config{DirectoryURL: server.URL},
		client: &acme.Client{
			DirectoryURL: server.URL,
			Key:          privateKey,
			HTTPClient:   server.Client(),
		},
	}

	// Mock the client.GetReg by using the test server
	// Since we can't directly mock acme.Client.GetReg, we test fetchOrdersList directly
	orderURLs, err := client.fetchOrdersList(context.Background(), server.URL)
	require.NoError(t, err)
	assert.Equal(t, orders, orderURLs)
}

func TestCoveragePush_FetchOrdersList_HTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal error"))
	}))
	defer server.Close()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client := &Client{
		logger:     slog.Default(),
		httpClient: server.Client(),
		config:     &Config{DirectoryURL: server.URL},
		client: &acme.Client{
			DirectoryURL: server.URL,
			Key:          privateKey,
			HTTPClient:   server.Client(),
		},
	}

	_, err = client.fetchOrdersList(context.Background(), server.URL)
	require.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}

func TestCoveragePush_FetchOrdersList_InvalidJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not json"))
	}))
	defer server.Close()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client := &Client{
		logger:     slog.Default(),
		httpClient: server.Client(),
		config:     &Config{DirectoryURL: server.URL},
		client: &acme.Client{
			DirectoryURL: server.URL,
			Key:          privateKey,
			HTTPClient:   server.Client(),
		},
	}

	_, err = client.fetchOrdersList(context.Background(), server.URL)
	require.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.SerializationFailure, caErr.Type)
}

func TestCoveragePush_FetchOrdersList_InvalidURL(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client := &Client{
		logger:     slog.Default(),
		httpClient: http.DefaultClient,
		config:     &Config{DirectoryURL: "http://localhost"},
		client: &acme.Client{
			DirectoryURL: "http://localhost",
			Key:          privateKey,
		},
	}

	// Use invalid URL that will fail request creation
	_, err = client.fetchOrdersList(context.Background(), "://invalid")
	require.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}
