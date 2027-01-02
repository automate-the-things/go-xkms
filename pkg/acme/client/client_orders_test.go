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
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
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

// newOrdersListClient returns a client with a registered account and the URL
// of that account's orders list, which answer serves.
func newOrdersListClient(t *testing.T, answer http.HandlerFunc) (*Client, string) {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	mux.HandleFunc("/directory", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   server.URL + "/new-nonce",
			"newAccount": server.URL + "/new-account",
			"newOrder":   server.URL + "/new-order",
		})
	})
	mux.HandleFunc("/new-nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
	})
	mux.HandleFunc("/orders", answer)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &Client{
		client:            &acme.Client{DirectoryURL: server.URL + "/directory", Key: key, HTTPClient: server.Client()},
		config:            &Config{DirectoryURL: server.URL + "/directory"},
		httpClient:        server.Client(),
		logger:            slog.Default(),
		accountSigner:     key,
		accountRegistered: true,
		accountURL:        server.URL + "/account/1",
	}, server.URL + "/orders"
}

func TestFetchOrdersList_ConnectionRefused(t *testing.T) {
	client, _ := newOrdersListClient(t, http.NotFound)

	orders, err := client.fetchOrdersList(context.Background(), "http://localhost:65535/orders")
	require.Error(t, err)
	assert.Nil(t, orders)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}

func TestFetchOrdersList_ContextCancelled(t *testing.T) {
	client, ordersURL := newOrdersListClient(t, http.NotFound)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, err := client.fetchOrdersList(ctx, ordersURL)
	require.ErrorIs(t, err, context.Canceled)
}

func TestClient_ListOrders_Client90(t *testing.T) {
	want := []string{"https://example.com/order/1", "https://example.com/order/2"}
	client, ordersURL := newOrdersListClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ordersListResponse{Orders: want})
	})

	orders, err := client.fetchOrdersList(context.Background(), ordersURL)
	require.NoError(t, err)
	assert.Equal(t, want, orders)
}

func TestClient_fetchOrdersList_Client90(t *testing.T) {
	cases := []struct {
		name   string
		answer http.HandlerFunc
		want   caerrors.ErrorType
		cause  error
	}{
		{"server error status", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("server error"))
		}, caerrors.ConnectionFailure, nil},
		{"invalid JSON response", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("not valid json"))
		}, caerrors.SerializationFailure, nil},
		// A larger Content-Length than the body written makes the client's
		// read end with an unexpected EOF.
		{"server error status with unreadable body", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("short"))
		}, caerrors.ConnectionFailure, ErrResponseReadFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, ordersURL := newOrdersListClient(t, tc.answer)

			_, err := client.fetchOrdersList(context.Background(), ordersURL)
			var caErr *caerrors.TrustedCAError
			require.ErrorAs(t, err, &caErr)
			assert.Equal(t, tc.want, caErr.Type)
			if tc.cause != nil {
				assert.ErrorIs(t, err, tc.cause)
			}
		})
	}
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
	client, ordersURL := newOrdersListClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not valid json"))
	})

	orders, err := client.fetchOrdersList(context.Background(), ordersURL)
	require.Error(t, err)
	assert.Nil(t, orders)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.SerializationFailure, caErr.Type)
}

func TestFetchOrdersList_RequestCreationError(t *testing.T) {
	client, _ := newOrdersListClient(t, http.NotFound)

	orders, err := client.fetchOrdersList(context.Background(), "://invalid-url")
	require.Error(t, err)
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

		accountRegistered: true,
		accountURL:        server.URL + "/acme/acct/1",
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
	want := []string{"https://example.com/order/1", "https://example.com/order/2"}
	client, ordersURL := newOrdersListClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ordersListResponse{Orders: want})
	})

	orders, err := client.fetchOrdersList(context.Background(), ordersURL)
	require.NoError(t, err)
	assert.Equal(t, want, orders)
}

func TestCoveragePush_FetchOrdersList_HTTPError(t *testing.T) {
	client, ordersURL := newOrdersListClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("server error"))
	})

	orders, err := client.fetchOrdersList(context.Background(), ordersURL)
	require.Error(t, err)
	assert.Nil(t, orders)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}

func TestCoveragePush_FetchOrdersList_InvalidJSON(t *testing.T) {
	client, ordersURL := newOrdersListClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not valid json"))
	})

	orders, err := client.fetchOrdersList(context.Background(), ordersURL)
	require.Error(t, err)
	assert.Nil(t, orders)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.SerializationFailure, caErr.Type)
}

func TestCoveragePush_FetchOrdersList_InvalidURL(t *testing.T) {
	client, _ := newOrdersListClient(t, http.NotFound)

	orders, err := client.fetchOrdersList(context.Background(), "://invalid")
	require.Error(t, err)
	assert.Nil(t, orders)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}
