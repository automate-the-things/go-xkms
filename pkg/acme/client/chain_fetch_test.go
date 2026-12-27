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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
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
// Chain Fetch Tests (chain.go)
// =============================================================================

func TestClient_FetchChainFromURL_Client90(t *testing.T) {
	cert := createCov90TestCert(t, "Test")
	pemData := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	t.Run("successful fetch", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(pemData)
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		chain, err := client.fetchChainFromURL(context.Background(), server.URL)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(chain) != 1 {
			t.Errorf("expected 1 cert, got %d", len(chain))
		}
	})

	t.Run("server error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		_, err := client.fetchChainFromURL(context.Background(), server.URL)
		if err == nil {
			t.Error("expected error for server error")
		}
	})

	t.Run("invalid URL", func(t *testing.T) {
		client := &Client{
			httpClient: http.DefaultClient,
			logger:     slog.Default(),
		}

		_, err := client.fetchChainFromURL(context.Background(), "://invalid")
		if err == nil {
			t.Error("expected error for invalid URL")
		}
	})
}

func TestClient_FetchAlternateChains_Client90(t *testing.T) {
	cert := createCov90TestCert(t, "Alt Cert")
	pemData := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	t.Run("no alternate chains", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// No Link headers
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		_, err := client.fetchAlternateChains(context.Background(), server.URL)
		if !errors.Is(err, ErrNoAlternateChains) {
			t.Errorf("expected ErrNoAlternateChains, got %v", err)
		}
	})

	t.Run("with alternate chains", func(t *testing.T) {
		altServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(pemData)
		}))
		defer altServer.Close()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Link", `<`+altServer.URL+`>; rel="alternate"`)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		chains, err := client.fetchAlternateChains(context.Background(), server.URL)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(chains) != 1 {
			t.Errorf("expected 1 chain, got %d", len(chains))
		}
	})

	t.Run("alternate chain fetch fails", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Link", `<http://invalid-url-that-doesnt-exist.local/cert>; rel="alternate"`)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client := &Client{
			httpClient: &http.Client{Timeout: 100 * time.Millisecond},
			logger:     slog.Default(),
		}

		_, err := client.fetchAlternateChains(context.Background(), server.URL)
		if !errors.Is(err, ErrNoAlternateChains) {
			t.Errorf("expected ErrNoAlternateChains when all fetches fail, got %v", err)
		}
	})
}

// =============================================================================
// FetchCertificateWithChain Tests
// =============================================================================

func TestFetchCertificateWithChain_PreferredChainNotFound_NoFallback(t *testing.T) {
	// Create test certificate
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test Cert"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		Issuer:       pkix.Name{CommonName: "Different Root CA"},
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
		w.Header().Set("Content-Type", "application/pem-certificate-chain")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			if r.Method == http.MethodHead {
				// No alternate chains
				w.WriteHeader(http.StatusOK)
			} else {
				_, _ = w.Write(certPEM)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	acmeKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	acmeClient := &acme.Client{
		DirectoryURL: server.URL + "/directory",
		Key:          acmeKey,
		HTTPClient:   server.Client(),
	}

	client := &Client{
		client:        acmeClient,
		config:        &Config{DirectoryURL: server.URL + "/directory", Timeout: 30 * time.Second},
		httpClient:    server.Client(),
		logger:        slog.Default(),
		accountSigner: acmeKey,
	}

	ctx := context.Background()
	chain, err := client.FetchCertificateWithChain(ctx, server.URL+"/cert/1", &ChainOption{
		PreferredChain: "ISRG Root X1",
		AllowFallback:  false,
	})

	assert.Error(t, err)
	assert.Nil(t, chain)
	assert.ErrorIs(t, err, ErrNoAlternateChains)
}

func TestFetchCertificateWithChain_AlternateChainsFetchError_WithFallback(t *testing.T) {
	// Create test certificate
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test Cert"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		Issuer:       pkix.Name{CommonName: "Different Root CA"},
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			if r.Method == http.MethodHead {
				// HEAD request fails
				w.WriteHeader(http.StatusInternalServerError)
			} else {
				w.Header().Set("Content-Type", "application/pem-certificate-chain")
				_, _ = w.Write(certPEM)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	acmeKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	acmeClient := &acme.Client{
		DirectoryURL: server.URL + "/directory",
		Key:          acmeKey,
		HTTPClient:   server.Client(),
	}

	client := &Client{
		client:        acmeClient,
		config:        &Config{DirectoryURL: server.URL + "/directory", Timeout: 30 * time.Second},
		httpClient:    server.Client(),
		logger:        slog.Default(),
		accountSigner: acmeKey,
	}

	ctx := context.Background()
	chain, err := client.FetchCertificateWithChain(ctx, server.URL+"/cert/1", &ChainOption{
		PreferredChain: "ISRG Root X1",
		AllowFallback:  true,
	})

	// Should fallback to default chain
	require.NoError(t, err)
	assert.NotNil(t, chain)
}

func TestFetchCertificateWithChain_AlternateChainsFetchError_NoFallback(t *testing.T) {
	// Create test certificate
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test Cert"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		Issuer:       pkix.Name{CommonName: "Different Root CA"},
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			if r.Method == http.MethodHead {
				// HEAD request fails
				w.WriteHeader(http.StatusInternalServerError)
			} else {
				w.Header().Set("Content-Type", "application/pem-certificate-chain")
				_, _ = w.Write(certPEM)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	acmeKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	acmeClient := &acme.Client{
		DirectoryURL: server.URL + "/directory",
		Key:          acmeKey,
		HTTPClient:   server.Client(),
	}

	client := &Client{
		client:        acmeClient,
		config:        &Config{DirectoryURL: server.URL + "/directory", Timeout: 30 * time.Second},
		httpClient:    server.Client(),
		logger:        slog.Default(),
		accountSigner: acmeKey,
	}

	ctx := context.Background()
	chain, err := client.FetchCertificateWithChain(ctx, server.URL+"/cert/1", &ChainOption{
		PreferredChain: "ISRG Root X1",
		AllowFallback:  false,
	})

	assert.Error(t, err)
	assert.Nil(t, chain)
}

func TestFetchCertificateWithChain_AlternatesSearched_PreferredNotFound_WithFallback(t *testing.T) {
	// Create test certificates - default and alternate both with different roots
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	defaultCert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test Cert"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		Issuer:       pkix.Name{CommonName: "Default Root CA"},
	}
	defaultDER, _ := x509.CreateCertificate(rand.Reader, defaultCert, defaultCert, &key.PublicKey, key)
	defaultPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: defaultDER})

	altCert := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Test Cert Alt"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		Issuer:       pkix.Name{CommonName: "Alternate Root CA"},
	}
	altDER, _ := x509.CreateCertificate(rand.Reader, altCert, altCert, &key.PublicKey, key)
	altPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: altDER})

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			if r.Method == http.MethodHead {
				w.Header().Set("Link", `<`+server.URL+`/cert/alt>; rel="alternate"`)
				w.WriteHeader(http.StatusOK)
			} else {
				w.Header().Set("Content-Type", "application/pem-certificate-chain")
				_, _ = w.Write(defaultPEM)
			}
		case "/cert/alt":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(altPEM)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	acmeKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	acmeClient := &acme.Client{
		DirectoryURL: server.URL + "/directory",
		Key:          acmeKey,
		HTTPClient:   server.Client(),
	}

	client := &Client{
		client:        acmeClient,
		config:        &Config{DirectoryURL: server.URL + "/directory", Timeout: 30 * time.Second},
		httpClient:    server.Client(),
		logger:        slog.Default(),
		accountSigner: acmeKey,
	}

	ctx := context.Background()
	chain, err := client.FetchCertificateWithChain(ctx, server.URL+"/cert/1", &ChainOption{
		PreferredChain: "ISRG Root X1", // Neither chain has this
		AllowFallback:  true,
	})

	// Should fallback to default chain
	require.NoError(t, err)
	assert.NotNil(t, chain)
}

// =============================================================================
// fetchAlternateChains Tests
// =============================================================================

func TestFetchAlternateChains_RequestCreationError91(t *testing.T) {
	client := &Client{
		httpClient: http.DefaultClient,
		logger:     slog.Default(),
	}

	ctx := context.Background()
	chains, err := client.fetchAlternateChains(ctx, "://invalid-url")

	assert.Error(t, err)
	assert.Nil(t, chains)
}

func TestFetchAlternateChains_AllChainsFetchFail91(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cert":
			// Return Link headers with alternate URLs that will fail
			w.Header().Set("Link", `<`+server.URL+`/alt1>; rel="alternate", <`+server.URL+`/alt2>; rel="alternate"`)
			w.WriteHeader(http.StatusOK)
		case "/alt1", "/alt2":
			// All alternates fail
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := &Client{
		httpClient: http.DefaultClient,
		logger:     slog.Default(),
	}

	ctx := context.Background()
	chains, err := client.fetchAlternateChains(ctx, server.URL+"/cert")

	assert.Error(t, err)
	assert.Nil(t, chains)
	assert.ErrorIs(t, err, ErrNoAlternateChains)
}

// =============================================================================
// fetchChainFromURL Tests
// =============================================================================

func TestFetchChainFromURL_RequestCreationError91(t *testing.T) {
	client := &Client{
		httpClient: http.DefaultClient,
		logger:     slog.Default(),
	}

	ctx := context.Background()
	chain, err := client.fetchChainFromURL(ctx, "://invalid-url")

	assert.Error(t, err)
	assert.Nil(t, chain)
}

func TestFetchChainFromURL_HTTPError91(t *testing.T) {
	client := &Client{
		httpClient: &http.Client{Timeout: 100 * time.Millisecond},
		logger:     slog.Default(),
	}

	ctx := context.Background()
	// Use TEST-NET address that won't respond
	chain, err := client.fetchChainFromURL(ctx, "http://192.0.2.1/cert")

	assert.Error(t, err)
	assert.Nil(t, chain)
}

func TestFetchChainFromURL_NonOKStatus91(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	client := &Client{
		httpClient: http.DefaultClient,
		logger:     slog.Default(),
	}

	ctx := context.Background()
	chain, err := client.fetchChainFromURL(ctx, server.URL+"/cert")

	assert.Error(t, err)
	assert.Nil(t, chain)
}

// createTestCertPEM creates a test certificate in PEM format
func createTestCertPEM(t *testing.T, commonName string) ([]byte, *x509.Certificate) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		Issuer:       pkix.Name{CommonName: commonName},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		IsCA:         true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	return certPEM, cert
}

// TestFetchCertificateWithChain_Success tests FetchCertificateWithChain with successful response
func TestFetchCertificateWithChain_Success(t *testing.T) {
	certPEM, _ := createTestCertPEM(t, "Test Root CA")

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			if r.Method == http.MethodHead {
				// No Link headers - no alternate chains
				return
			}
			w.Write(certPEM)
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

	// Test with nil options (uses defaults)
	chain, err := client.FetchCertificateWithChain(context.Background(), server.URL+"/cert/1", nil)
	require.NoError(t, err)
	assert.Len(t, chain, 1)
	assert.Equal(t, "Test Root CA", chain[0].Subject.CommonName)

	// Test with empty preferred chain (returns default)
	opts := &ChainOption{PreferredChain: "", AllowFallback: true}
	chain, err = client.FetchCertificateWithChain(context.Background(), server.URL+"/cert/1", opts)
	require.NoError(t, err)
	assert.Len(t, chain, 1)
}

// TestFetchCertificateWithChain_PreferredChainMatch tests FetchCertificateWithChain when default matches preferred
func TestFetchCertificateWithChain_PreferredChainMatch(t *testing.T) {
	certPEM, _ := createTestCertPEM(t, "Test Root CA")

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(certPEM)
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

	// Test with preferred chain that matches
	opts := &ChainOption{PreferredChain: "Test Root CA", AllowFallback: true}
	chain, err := client.FetchCertificateWithChain(context.Background(), server.URL+"/cert/1", opts)
	require.NoError(t, err)
	assert.Len(t, chain, 1)
}

// TestFetchCertificateWithChain_PreferredNotFoundWithFallback tests fallback behavior
func TestFetchCertificateWithChain_PreferredNotFoundWithFallback(t *testing.T) {
	certPEM, _ := createTestCertPEM(t, "Default Root")

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			if r.Method == http.MethodHead {
				// No alternate chains
				return
			}
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(certPEM)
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

	// Test with preferred chain that doesn't exist (should fallback)
	opts := &ChainOption{PreferredChain: "Nonexistent Root", AllowFallback: true}
	chain, err := client.FetchCertificateWithChain(context.Background(), server.URL+"/cert/1", opts)
	require.NoError(t, err)
	assert.Len(t, chain, 1)
	assert.Equal(t, "Default Root", chain[0].Subject.CommonName)
}

// TestFetchCertificateWithChain_PreferredNotFoundNoFallback tests error when no fallback
func TestFetchCertificateWithChain_PreferredNotFoundNoFallback(t *testing.T) {
	certPEM, _ := createTestCertPEM(t, "Default Root")

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			if r.Method == http.MethodHead {
				// No alternate chains
				return
			}
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(certPEM)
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

	// Test with preferred chain that doesn't exist and no fallback
	opts := &ChainOption{PreferredChain: "Nonexistent Root", AllowFallback: false}
	_, err := client.FetchCertificateWithChain(context.Background(), server.URL+"/cert/1", opts)
	assert.ErrorIs(t, err, ErrNoAlternateChains)
}

// TestFetchCertificateWithChain_WithAlternateChains tests fetching alternate chains
func TestFetchCertificateWithChain_WithAlternateChains(t *testing.T) {
	defaultCertPEM, _ := createTestCertPEM(t, "Default Root")
	altCertPEM, _ := createTestCertPEM(t, "Preferred Root")

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			if r.Method == http.MethodHead {
				// Return Link header with alternate chain
				w.Header().Set("Link", `<`+server.URL+`/cert/alt1>; rel="alternate"`)
				return
			}
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(defaultCertPEM)
		case "/cert/alt1":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(altCertPEM)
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

	// Test with preferred chain that exists in alternates
	opts := &ChainOption{PreferredChain: "Preferred Root", AllowFallback: true}
	chain, err := client.FetchCertificateWithChain(context.Background(), server.URL+"/cert/1", opts)
	require.NoError(t, err)
	assert.Len(t, chain, 1)
	assert.Equal(t, "Preferred Root", chain[0].Subject.CommonName)
}

// TestFetchCertificateWithChain_PreferredNotInAnyAlternateNoFallback covers
// the terminal *caerrors.TrustedCAError branch of FetchCertificateWithChain:
// fetchAlternateChains succeeds (unlike
// TestFetchCertificateWithChain_PreferredNotFoundNoFallback, where it fails
// outright because there is no Link header at all), but none of the returned
// chains -- nor the default -- end with the preferred root, and
// AllowFallback is false.
func TestFetchCertificateWithChain_PreferredNotInAnyAlternateNoFallback(t *testing.T) {
	defaultCertPEM, _ := createTestCertPEM(t, "Default Root")
	altCertPEM, _ := createTestCertPEM(t, "Alternate Root")

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			if r.Method == http.MethodHead {
				w.Header().Set("Link", `<`+server.URL+`/cert/alt1>; rel="alternate"`)
				return
			}
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(defaultCertPEM)
		case "/cert/alt1":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(altCertPEM)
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

	opts := &ChainOption{PreferredChain: "Nowhere Root", AllowFallback: false}
	chain, err := client.FetchCertificateWithChain(context.Background(), server.URL+"/cert/1", opts)
	require.Error(t, err)
	assert.Nil(t, chain)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.NotFound, caErr.Type)
}

// TestGetAvailableChains_Success tests GetAvailableChains
func TestGetAvailableChains_Success(t *testing.T) {
	defaultCertPEM, _ := createTestCertPEM(t, "Default Root")
	altCertPEM, _ := createTestCertPEM(t, "Alternate Root")

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			if r.Method == http.MethodHead {
				w.Header().Set("Link", `<`+server.URL+`/cert/alt1>; rel="alternate"`)
				return
			}
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(defaultCertPEM)
		case "/cert/alt1":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(altCertPEM)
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

	chains, err := client.GetAvailableChains(context.Background(), server.URL+"/cert/1")
	require.NoError(t, err)
	assert.Len(t, chains, 2)
}

// TestGetAvailableChains_FetchError tests GetAvailableChains with fetch error
func TestGetAvailableChains_FetchError(t *testing.T) {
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

	_, err := client.GetAvailableChains(context.Background(), server.URL+"/cert/nonexistent")
	assert.Error(t, err)
}

// TestFetchCertificateWithChain_FetchError tests FetchCertificateWithChain with fetch error
func TestFetchCertificateWithChain_FetchError(t *testing.T) {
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

	_, err := client.FetchCertificateWithChain(context.Background(), server.URL+"/cert/nonexistent", nil)
	assert.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}

// TestFetchCertificateWithChain_AlternateChainFetchErrorWithFallback tests fallback when alternate fetch fails
func TestFetchCertificateWithChain_AlternateChainFetchErrorWithFallback(t *testing.T) {
	defaultCertPEM, _ := createTestCertPEM(t, "Default Root")

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/cert/1":
			if r.Method == http.MethodHead {
				// Return Link header with alternate chain that will fail
				w.Header().Set("Link", `<`+server.URL+`/cert/alt-fail>; rel="alternate"`)
				return
			}
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(defaultCertPEM)
		case "/cert/alt-fail":
			// Return error for alternate chain
			http.NotFound(w, r)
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

	// With AllowFallback=true, should return default chain even when alternate fetch fails
	opts := &ChainOption{PreferredChain: "Nonexistent Root", AllowFallback: true}
	chain, err := client.FetchCertificateWithChain(context.Background(), server.URL+"/cert/1", opts)
	require.NoError(t, err)
	assert.Len(t, chain, 1)
	assert.Equal(t, "Default Root", chain[0].Subject.CommonName)
}

// TestFetchChainFromURL_Error tests fetchChainFromURL with various errors
func TestFetchChainFromURL_Error(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	client := &Client{
		httpClient: server.Client(),
		logger:     slog.Default(),
	}
	_ = key

	_, err := client.fetchChainFromURL(context.Background(), server.URL+"/cert")
	assert.Error(t, err)
}
