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
)

// =============================================================================
// GetRenewalInfo Error Paths
// =============================================================================

func TestGetRenewalInfo_RequestCreationErrorCoverage90(t *testing.T) {
	// Create a client with an invalid URL that will cause request creation to fail
	client := createTestClientWithLoggerCoverage90("://invalid-url")

	ctx := context.Background()
	_, err := client.GetRenewalInfo(ctx, "test-cert-id")
	if err == nil {
		t.Error("expected error for invalid URL")
	}
}

func TestGetRenewalInfo_HTTPClientErrorCoverage90(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			dir := map[string]interface{}{
				"newNonce":    server.URL + "/new-nonce",
				"newAccount":  server.URL + "/new-account",
				"renewalInfo": "http://192.0.2.1/renewal-info", // TEST-NET address, won't respond
			}
			_ = json.NewEncoder(w).Encode(dir)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client := createTestClientWithLoggerCoverage90(server.URL + "/directory")

	// Set a short timeout to make the test faster
	client.httpClient.Timeout = 100 * time.Millisecond

	ctx := context.Background()
	_, err := client.GetRenewalInfo(ctx, "test-cert-id")
	if err == nil {
		t.Error("expected error for unreachable server")
	}
}

func TestGetRenewalInfo_NonOKStatusCoverage90(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			dir := map[string]interface{}{
				"newNonce":    server.URL + "/new-nonce",
				"newAccount":  server.URL + "/new-account",
				"renewalInfo": server.URL + "/renewal-info",
			}
			_ = json.NewEncoder(w).Encode(dir)
		case "/renewal-info/test-cert-id":
			// Return non-200 status
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"detail": "service unavailable"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client := createTestClientWithLoggerCoverage90(server.URL + "/directory")

	ctx := context.Background()
	_, err := client.GetRenewalInfo(ctx, "test-cert-id")
	if err == nil {
		t.Error("expected error for 503 status")
	}
}

func TestGetRenewalInfo_DecodeErrorCoverage90(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			dir := map[string]interface{}{
				"newNonce":    server.URL + "/new-nonce",
				"newAccount":  server.URL + "/new-account",
				"renewalInfo": server.URL + "/renewal-info",
			}
			_ = json.NewEncoder(w).Encode(dir)
		case "/renewal-info/test-cert-id":
			// Return invalid JSON
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{invalid json`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client := createTestClientWithLoggerCoverage90(server.URL + "/directory")

	ctx := context.Background()
	_, err := client.GetRenewalInfo(ctx, "test-cert-id")
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestGetRenewalInfo_InvalidStartTimeCoverage90(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			dir := map[string]interface{}{
				"newNonce":    server.URL + "/new-nonce",
				"newAccount":  server.URL + "/new-account",
				"renewalInfo": server.URL + "/renewal-info",
			}
			_ = json.NewEncoder(w).Encode(dir)
		case "/renewal-info/test-cert-id":
			// Return valid JSON but invalid start time
			resp := map[string]interface{}{
				"suggestedWindow": map[string]string{
					"start": "invalid-time",
					"end":   "2024-12-31T23:59:59Z",
				},
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(resp)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client := createTestClientWithLoggerCoverage90(server.URL + "/directory")

	ctx := context.Background()
	_, err := client.GetRenewalInfo(ctx, "test-cert-id")
	if err == nil {
		t.Error("expected error for invalid start time")
	}
}

// =============================================================================
// ARI Tests (ari.go)
// =============================================================================

func TestRenewalInfo_ShouldRenewNow_Coverage90(t *testing.T) {
	t.Run("nil RenewalInfo", func(t *testing.T) {
		var ri *RenewalInfo
		if ri.ShouldRenewNow() {
			t.Error("expected false for nil RenewalInfo")
		}
	})

	t.Run("current time before window", func(t *testing.T) {
		ri := &RenewalInfo{}
		ri.SuggestedWindow.Start = time.Now().Add(1 * time.Hour)
		ri.SuggestedWindow.End = time.Now().Add(2 * time.Hour)
		if ri.ShouldRenewNow() {
			t.Error("expected false when before window")
		}
	})

	t.Run("current time in window", func(t *testing.T) {
		ri := &RenewalInfo{}
		ri.SuggestedWindow.Start = time.Now().Add(-1 * time.Hour)
		ri.SuggestedWindow.End = time.Now().Add(1 * time.Hour)
		if !ri.ShouldRenewNow() {
			t.Error("expected true when in window")
		}
	})
}

func TestRenewalInfo_ShouldRenewSoon_Coverage90(t *testing.T) {
	t.Run("nil RenewalInfo", func(t *testing.T) {
		var ri *RenewalInfo
		if ri.ShouldRenewSoon(1 * time.Hour) {
			t.Error("expected false for nil RenewalInfo")
		}
	})

	t.Run("within duration before window", func(t *testing.T) {
		ri := &RenewalInfo{}
		ri.SuggestedWindow.Start = time.Now().Add(30 * time.Minute)
		ri.SuggestedWindow.End = time.Now().Add(2 * time.Hour)
		if !ri.ShouldRenewSoon(1 * time.Hour) {
			t.Error("expected true when within duration before window")
		}
	})

	t.Run("outside duration before window", func(t *testing.T) {
		ri := &RenewalInfo{}
		ri.SuggestedWindow.Start = time.Now().Add(2 * time.Hour)
		ri.SuggestedWindow.End = time.Now().Add(3 * time.Hour)
		if ri.ShouldRenewSoon(1 * time.Hour) {
			t.Error("expected false when outside duration before window")
		}
	})
}

func TestRenewalInfo_RandomRenewalTime_Coverage90(t *testing.T) {
	t.Run("nil RenewalInfo", func(t *testing.T) {
		var ri *RenewalInfo
		renewAt := ri.RandomRenewalTime()
		if !renewAt.IsZero() {
			t.Error("expected zero time for nil RenewalInfo")
		}
	})

	t.Run("invalid window - end before start", func(t *testing.T) {
		ri := &RenewalInfo{}
		ri.SuggestedWindow.Start = time.Now().Add(2 * time.Hour)
		ri.SuggestedWindow.End = time.Now().Add(1 * time.Hour)
		renewAt := ri.RandomRenewalTime()
		if !renewAt.Equal(ri.SuggestedWindow.Start) {
			t.Error("expected start time for invalid window")
		}
	})

	t.Run("valid window", func(t *testing.T) {
		start := time.Now()
		end := start.Add(24 * time.Hour)
		ri := &RenewalInfo{}
		ri.SuggestedWindow.Start = start
		ri.SuggestedWindow.End = end

		renewAt := ri.RandomRenewalTime()
		if renewAt.Before(start) || renewAt.After(end) {
			t.Errorf("renewal time %v not within window [%v, %v]", renewAt, start, end)
		}
	})
}

func TestBuildRenewalInfoURL_Coverage90(t *testing.T) {
	t.Run("empty base URL", func(t *testing.T) {
		_, err := BuildRenewalInfoURL("", "certID")
		if !errors.Is(err, ErrARINotSupported) {
			t.Errorf("expected ErrARINotSupported, got %v", err)
		}
	})

	t.Run("empty cert ID", func(t *testing.T) {
		_, err := BuildRenewalInfoURL("https://example.com/ari", "")
		if !errors.Is(err, ErrInvalidCertificateID) {
			t.Errorf("expected ErrInvalidCertificateID, got %v", err)
		}
	})

	t.Run("valid inputs", func(t *testing.T) {
		url, err := BuildRenewalInfoURL("https://example.com/ari/", "AQIDBAUGBwg.MDk")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		expected := "https://example.com/ari/AQIDBAUGBwg.MDk"
		if url != expected {
			t.Errorf("expected %q, got %q", expected, url)
		}
	})

	t.Run("invalid base URL", func(t *testing.T) {
		_, err := BuildRenewalInfoURL("://invalid", "certID")
		if err == nil {
			t.Error("expected error for invalid URL")
		}
	})
}

// =============================================================================
// getRenewalInfoEndpoint Tests
// =============================================================================

func TestGetRenewalInfoEndpoint_DirectoryRequestError91(t *testing.T) {
	client := &Client{
		config:     &Config{DirectoryURL: "://invalid-url"},
		httpClient: http.DefaultClient,
		logger:     slog.Default(),
	}

	ctx := context.Background()
	endpoint, err := client.getRenewalInfoEndpoint(ctx)

	assert.Error(t, err)
	assert.Empty(t, endpoint)
}

func TestGetRenewalInfoEndpoint_DirectoryFetchError91(t *testing.T) {
	client := &Client{
		config:     &Config{DirectoryURL: "http://192.0.2.1/directory"},
		httpClient: &http.Client{Timeout: 100 * time.Millisecond},
		logger:     slog.Default(),
	}

	ctx := context.Background()
	endpoint, err := client.getRenewalInfoEndpoint(ctx)

	assert.Error(t, err)
	assert.Empty(t, endpoint)
}

// =============================================================================
// RenewalInfo Additional Tests
// =============================================================================

func TestRenewalInfo_HasExplanation_Coverage91(t *testing.T) {
	t.Run("nil RenewalInfo", func(t *testing.T) {
		var ri *RenewalInfo
		if ri.HasExplanation() {
			t.Error("expected false for nil RenewalInfo")
		}
	})

	t.Run("without explanation", func(t *testing.T) {
		ri := &RenewalInfo{}
		if ri.HasExplanation() {
			t.Error("expected false for RenewalInfo without explanation")
		}
	})

	t.Run("with explanation", func(t *testing.T) {
		ri := &RenewalInfo{}
		ri.ExplanationURL = "https://example.com/explanation"
		if !ri.HasExplanation() {
			t.Error("expected true for RenewalInfo with explanation")
		}
	})
}

// TestGetRenewalInfo_InvalidEndTime tests GetRenewalInfo with invalid end time
func TestGetRenewalInfo_InvalidEndTime(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.URL.Path == "/directory" {
			json.NewEncoder(w).Encode(map[string]interface{}{
				"renewalInfo": server.URL + "/renewalInfo",
			})
			return
		}
		if r.URL.Path == "/renewalInfo/test-cert-id" {
			json.NewEncoder(w).Encode(map[string]interface{}{
				"suggestedWindow": map[string]string{
					"start": time.Now().Format(time.RFC3339),
					"end":   "invalid-end-time",
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	client := &Client{
		config:        &Config{DirectoryURL: server.URL + "/directory", Timeout: 30 * time.Second},
		httpClient:    server.Client(),
		logger:        slog.Default(),
		accountSigner: key,
	}

	_, err := client.GetRenewalInfo(context.Background(), "test-cert-id")
	assert.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.Malformed, caErr.Type)
}

// TestGetRenewalInfo_ACME_Error tests GetRenewalInfo with ACME error response
func TestGetRenewalInfo_ACME_Error(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.URL.Path == "/directory" {
			json.NewEncoder(w).Encode(map[string]interface{}{
				"renewalInfo": server.URL + "/renewalInfo",
			})
			return
		}
		if r.URL.Path == "/renewalInfo/test-cert-id" {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"type":   "urn:ietf:params:acme:error:malformed",
				"detail": "Invalid certificate ID",
				"status": 400,
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	client := &Client{
		config:        &Config{DirectoryURL: server.URL + "/directory", Timeout: 30 * time.Second},
		httpClient:    server.Client(),
		logger:        slog.Default(),
		accountSigner: key,
	}

	_, err := client.GetRenewalInfo(context.Background(), "test-cert-id")
	assert.Error(t, err)
}

// =============================================================================
// ARI SupportsARI Error Path
// =============================================================================

func TestSupportsARI_ErrorPathCoverageFinal(t *testing.T) {
	// Create a server that returns an error for directory fetch
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Return invalid response to cause error
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"type": "urn:ietf:params:acme:error:serverInternal", "detail": "test error"}`))
	}))
	defer server.Close()

	client, err := createMinimalTestClientCoverageFinal(server.URL + "/directory")
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	ctx := context.Background()
	supported, err := client.SupportsARI(ctx)

	// Should return error (not ErrARINotSupported)
	if err == nil {
		t.Error("expected error from SupportsARI")
	}
	if supported {
		t.Error("expected supported=false on error")
	}
}

func createMinimalTestClientCoverageFinal(directoryURL string) (*Client, error) {
	// Generate a simple key for the client
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	config := &Config{
		DirectoryURL: directoryURL,
	}

	// Create HTTP client
	httpClient := &http.Client{
		Transport: &http.Transport{},
		Timeout:   10 * time.Second,
	}

	return &Client{
		config:        config,
		httpClient:    httpClient,
		accountSigner: key,
		logger:        slog.Default(),
	}, nil
}
