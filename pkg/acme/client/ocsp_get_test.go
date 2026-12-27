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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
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
	"golang.org/x/crypto/ocsp"
)

// =============================================================================
// OCSP Tests (ocsp.go)
// =============================================================================

func TestGetOCSPErrors_Coverage90(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		_, err := GetOCSP(context.Background(), nil, nil, "", nil)
		if !errors.Is(err, ErrInvalidCertificate) {
			t.Errorf("expected ErrInvalidCertificate, got %v", err)
		}
	})

	t.Run("nil issuer", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		_, err := GetOCSP(context.Background(), cert, nil, "", nil)
		if !errors.Is(err, ErrOCSPNoIssuer) {
			t.Errorf("expected ErrOCSPNoIssuer, got %v", err)
		}
	})

	t.Run("no OCSP responder", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		issuer := createCov90TestCert(t, "Issuer")
		_, err := GetOCSP(context.Background(), cert, issuer, "", nil)
		if !errors.Is(err, ErrOCSPNoResponder) {
			t.Errorf("expected ErrOCSPNoResponder, got %v", err)
		}
	})
}

// =============================================================================
// GetOCSP with HTTP server mock (ocsp.go)
// =============================================================================

func TestGetOCSP_HTTPMock_Client90(t *testing.T) {
	// Create issuer key and cert
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Issuer"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	issuerDER, _ := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	issuer, _ := x509.ParseCertificate(issuerDER)

	// Create server that returns bad status
	t.Run("server returns non-200 status", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer server.Close()

		// Create a certificate with OCSP URL
		certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		certTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "Test Cert"},
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(24 * time.Hour),
			OCSPServer:   []string{server.URL},
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, certTemplate, issuerTemplate, &certKey.PublicKey, issuerKey)
		cert, _ := x509.ParseCertificate(certDER)

		_, err := GetOCSP(context.Background(), cert, issuer, server.URL, server.Client())
		if err == nil {
			t.Error("expected error for server error")
		}
	})

	t.Run("invalid OCSP response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", OCSPContentType)
			w.Write([]byte("invalid ocsp response"))
		}))
		defer server.Close()

		certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		certTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(3),
			Subject:      pkix.Name{CommonName: "Test Cert"},
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(24 * time.Hour),
			OCSPServer:   []string{server.URL},
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, certTemplate, issuerTemplate, &certKey.PublicKey, issuerKey)
		cert, _ := x509.ParseCertificate(certDER)

		_, err := GetOCSP(context.Background(), cert, issuer, server.URL, server.Client())
		if err == nil {
			t.Error("expected error for invalid OCSP response")
		}
	})

	t.Run("request read error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Read but don't write anything - this will cause a read error
			_, _ = io.ReadAll(r.Body)
			// Close connection abruptly by not writing response
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, _ := hj.Hijack()
				conn.Close()
			}
		}))
		defer server.Close()

		certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		certTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(4),
			Subject:      pkix.Name{CommonName: "Test Cert"},
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(24 * time.Hour),
			OCSPServer:   []string{server.URL},
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, certTemplate, issuerTemplate, &certKey.PublicKey, issuerKey)
		cert, _ := x509.ParseCertificate(certDER)

		_, err := GetOCSP(context.Background(), cert, issuer, server.URL, server.Client())
		if err == nil {
			t.Error("expected error for connection error")
		}
	})
}

// =============================================================================
// OCSP Tests
// =============================================================================

func TestCoveragePush_GetOCSP_HTTPError(t *testing.T) {
	// Create certificate with OCSP server
	cert := coveragePushGenerateCertWithOCSP(t, "http://ocsp.invalid.test")
	issuer, _ := generateTestCertificate(t, "issuer")

	// Use short timeout to fail quickly
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_, err := GetOCSP(ctx, cert, issuer, cert.OCSPServer[0], nil)
	require.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}

func TestCoveragePush_GetOCSP_MockServer(t *testing.T) {
	// Create CA and end-entity certificate
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "Test CA",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	// Create mock OCSP server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Create OCSP response
		now := time.Now()
		// IssuerHash is pinned to SHA-256: ocsp.Response's zero value
		// defaults to SHA-1, and crypto/sha1 panics rather than erroring
		// under GODEBUG=fips140=only, which would crash this mock
		// responder instead of letting it serve an ordinary response.
		template := ocsp.Response{
			Status:       ocsp.Good,
			SerialNumber: big.NewInt(2),
			ThisUpdate:   now,
			NextUpdate:   now.Add(24 * time.Hour),
			ProducedAt:   now,
			IssuerHash:   crypto.SHA256,
		}

		response, err := ocsp.CreateResponse(caCert, caCert, template, caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(response)
	}))
	defer server.Close()

	// Create end-entity certificate with OCSP server
	eeTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName: "Test EE",
		},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().Add(24 * time.Hour),
		OCSPServer:  []string{server.URL},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	eeKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	eeDER, err := x509.CreateCertificate(rand.Reader, eeTemplate, caCert, &eeKey.PublicKey, caKey)
	require.NoError(t, err)
	eeCert, err := x509.ParseCertificate(eeDER)
	require.NoError(t, err)

	// Test GetOCSP
	resp, err := GetOCSP(context.Background(), eeCert, caCert, server.URL, nil)
	require.NoError(t, err)
	assert.True(t, resp.IsGood())
	assert.False(t, resp.IsRevoked())
	assert.False(t, resp.IsUnknown())
}

func TestCoveragePush_GetOCSP_NonOKStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	cert := coveragePushGenerateCertWithOCSP(t, server.URL)
	issuer, _ := generateTestCertificate(t, "issuer")

	_, err := GetOCSP(context.Background(), cert, issuer, server.URL, nil)
	require.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}

// =============================================================================
// Client GetOCSP Method Test
// =============================================================================

func TestCoveragePush_Client_GetOCSP_NoCert(t *testing.T) {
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

	_, err = client.GetOCSP(context.Background(), nil, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidCertificate)
}

func TestCoveragePush_Client_GetOCSP_NoIssuer(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cert, _ := generateTestCertificate(t, "test")

	client := &Client{
		logger:     slog.Default(),
		httpClient: http.DefaultClient,
		config:     &Config{DirectoryURL: "http://localhost"},
		client: &acme.Client{
			DirectoryURL: "http://localhost",
			Key:          privateKey,
		},
	}

	_, err = client.GetOCSP(context.Background(), cert, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrOCSPNoIssuer)
}

func TestCoveragePush_Client_GetOCSP_NoOCSPServer(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cert, _ := generateTestCertificate(t, "test")
	issuer, _ := generateTestCertificate(t, "issuer")

	client := &Client{
		logger:     slog.Default(),
		httpClient: http.DefaultClient,
		config:     &Config{DirectoryURL: "http://localhost"},
		client: &acme.Client{
			DirectoryURL: "http://localhost",
			Key:          privateKey,
		},
	}

	_, err = client.GetOCSP(context.Background(), cert, issuer)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrOCSPNoResponder)
}

func coveragePushGenerateCertWithOCSP(t *testing.T, ocspURL string) *x509.Certificate {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "test",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		OCSPServer:            []string{ocspURL},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert
}
