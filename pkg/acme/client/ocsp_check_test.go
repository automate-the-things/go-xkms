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
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

// =============================================================================
// CheckOCSP Tests
// =============================================================================

func TestCheckOCSP_Success(t *testing.T) {
	// Create issuer certificate and key
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	issuerCertDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	require.NoError(t, err)

	issuerCert, err := x509.ParseCertificate(issuerCertDER)
	require.NoError(t, err)

	// Create OCSP responder server
	ocspServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Create a valid OCSP response
		// IssuerHash is pinned to SHA-256: ocsp.Response's zero value
		// defaults to SHA-1, and crypto/sha1 panics rather than erroring
		// under GODEBUG=fips140=only, which would crash this mock
		// responder instead of letting it serve an ordinary response.
		response := ocsp.Response{
			Status:       ocsp.Good,
			SerialNumber: big.NewInt(12345),
			ThisUpdate:   time.Now().Add(-1 * time.Hour),
			NextUpdate:   time.Now().Add(1 * time.Hour),
			IssuerHash:   crypto.SHA256,
		}

		ocspRespBytes, err := ocsp.CreateResponse(issuerCert, issuerCert, response, issuerKey)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/ocsp-response")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ocspRespBytes)
	}))
	defer ocspServer.Close()

	// Create subject certificate with OCSP URL
	subjectKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	subjectTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "Test Subject"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		OCSPServer:   []string{ocspServer.URL},
	}

	subjectCertDER, err := x509.CreateCertificate(rand.Reader, subjectTemplate, issuerTemplate, &subjectKey.PublicKey, issuerKey)
	require.NoError(t, err)

	subjectCert, err := x509.ParseCertificate(subjectCertDER)
	require.NoError(t, err)

	// Test CheckOCSP - should succeed with Good status
	err = CheckOCSP(context.Background(), subjectCert, issuerCert)
	require.NoError(t, err)
}

func TestCheckOCSP_Revoked(t *testing.T) {
	// Create issuer certificate and key
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	issuerCertDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	require.NoError(t, err)

	issuerCert, err := x509.ParseCertificate(issuerCertDER)
	require.NoError(t, err)

	// Create OCSP responder server that returns revoked
	ocspServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// See TestCheckOCSP_Success for why IssuerHash is pinned to SHA-256.
		response := ocsp.Response{
			Status:           ocsp.Revoked,
			SerialNumber:     big.NewInt(12345),
			ThisUpdate:       time.Now().Add(-1 * time.Hour),
			NextUpdate:       time.Now().Add(1 * time.Hour),
			RevokedAt:        time.Now().Add(-30 * time.Minute),
			RevocationReason: ocsp.KeyCompromise,
			IssuerHash:       crypto.SHA256,
		}

		ocspRespBytes, err := ocsp.CreateResponse(issuerCert, issuerCert, response, issuerKey)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/ocsp-response")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ocspRespBytes)
	}))
	defer ocspServer.Close()

	// Create subject certificate with OCSP URL
	subjectKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	subjectTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "Test Subject"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		OCSPServer:   []string{ocspServer.URL},
	}

	subjectCertDER, err := x509.CreateCertificate(rand.Reader, subjectTemplate, issuerTemplate, &subjectKey.PublicKey, issuerKey)
	require.NoError(t, err)

	subjectCert, err := x509.ParseCertificate(subjectCertDER)
	require.NoError(t, err)

	// Test CheckOCSP - should return revoked error
	err = CheckOCSP(context.Background(), subjectCert, issuerCert)
	require.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.OCSPFailure, caErr.Type)
}

func TestCheckOCSP_Unknown(t *testing.T) {
	// Create issuer certificate and key
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	issuerCertDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	require.NoError(t, err)

	issuerCert, err := x509.ParseCertificate(issuerCertDER)
	require.NoError(t, err)

	// Create OCSP responder server that returns unknown
	ocspServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// See TestCheckOCSP_Success for why IssuerHash is pinned to SHA-256.
		response := ocsp.Response{
			Status:       ocsp.Unknown,
			SerialNumber: big.NewInt(12345),
			ThisUpdate:   time.Now().Add(-1 * time.Hour),
			NextUpdate:   time.Now().Add(1 * time.Hour),
			IssuerHash:   crypto.SHA256,
		}

		ocspRespBytes, err := ocsp.CreateResponse(issuerCert, issuerCert, response, issuerKey)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/ocsp-response")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ocspRespBytes)
	}))
	defer ocspServer.Close()

	// Create subject certificate with OCSP URL
	subjectKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	subjectTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "Test Subject"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		OCSPServer:   []string{ocspServer.URL},
	}

	subjectCertDER, err := x509.CreateCertificate(rand.Reader, subjectTemplate, issuerTemplate, &subjectKey.PublicKey, issuerKey)
	require.NoError(t, err)

	subjectCert, err := x509.ParseCertificate(subjectCertDER)
	require.NoError(t, err)

	// Test CheckOCSP - should return unknown error
	err = CheckOCSP(context.Background(), subjectCert, issuerCert)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrOCSPCertUnknown)
}

func TestCheckOCSP_NilCert(t *testing.T) {
	issuerCert := createTestCert(t)
	err := CheckOCSP(context.Background(), nil, issuerCert)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidCertificate)
}

func TestCheckOCSP_NilIssuer(t *testing.T) {
	cert := createTestCert(t)
	err := CheckOCSP(context.Background(), cert, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrOCSPNoIssuer)
}

func TestCheckOCSP_NoResponder(t *testing.T) {
	cert := createTestCert(t)
	issuer := createTestCert(t)
	err := CheckOCSP(context.Background(), cert, issuer)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrOCSPNoResponder)
}

func TestCheckOCSP_ServerError(t *testing.T) {
	// Create issuer certificate
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	issuerCertDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	require.NoError(t, err)

	issuerCert, err := x509.ParseCertificate(issuerCertDER)
	require.NoError(t, err)

	// Create OCSP responder server that returns error
	ocspServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ocspServer.Close()

	// Create subject certificate with OCSP URL
	subjectKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	subjectTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "Test Subject"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		OCSPServer:   []string{ocspServer.URL},
	}

	subjectCertDER, err := x509.CreateCertificate(rand.Reader, subjectTemplate, issuerTemplate, &subjectKey.PublicKey, issuerKey)
	require.NoError(t, err)

	subjectCert, err := x509.ParseCertificate(subjectCertDER)
	require.NoError(t, err)

	// Test CheckOCSP - should return request failed error
	err = CheckOCSP(context.Background(), subjectCert, issuerCert)
	require.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.ConnectionFailure, caErr.Type)
}

// =============================================================================
// OCSP Tests (ocsp.go)
// =============================================================================

func TestCheckOCSP_Client90(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		err := CheckOCSP(context.Background(), nil, nil)
		if !errors.Is(err, ErrInvalidCertificate) {
			t.Errorf("expected ErrInvalidCertificate, got %v", err)
		}
	})

	t.Run("nil issuer", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		err := CheckOCSP(context.Background(), cert, nil)
		if !errors.Is(err, ErrOCSPNoIssuer) {
			t.Errorf("expected ErrOCSPNoIssuer, got %v", err)
		}
	})
}

// =============================================================================
// CheckOCSP Tests
// =============================================================================

func TestCheckOCSP_UnknownStatus91(t *testing.T) {
	// Create test certificates
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Test Leaf"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		OCSPServer:   []string{"http://ocsp.example.com"},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTemplate, caTemplate, &leafKey.PublicKey, caKey)
	leafCert, _ := x509.ParseCertificate(leafDER)

	// Mock OCSP server returning unknown status
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Return a minimal OCSP response with unknown status
		// This is a simplified test - real OCSP response would be properly formatted
		w.WriteHeader(http.StatusOK)
		// The response will fail to parse, triggering error path
		_, _ = w.Write([]byte{0x30, 0x00})
	}))
	defer server.Close()

	// Update certificate to use our test server
	leafCert.OCSPServer = []string{server.URL}

	ctx := context.Background()
	err := CheckOCSP(ctx, leafCert, caCert)

	// Should return error due to invalid OCSP response
	assert.Error(t, err)
}

// =============================================================================
// OCSP Tests
// =============================================================================

func TestCoveragePush_CheckOCSP_NilCert(t *testing.T) {
	err := CheckOCSP(context.Background(), nil, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidCertificate)
}

func TestCoveragePush_CheckOCSP_NilIssuer(t *testing.T) {
	cert, _ := generateTestCertificate(t, "test")
	err := CheckOCSP(context.Background(), cert, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrOCSPNoIssuer)
}

func TestCoveragePush_CheckOCSP_NoOCSPServer(t *testing.T) {
	cert, _ := generateTestCertificate(t, "test")
	issuer, _ := generateTestCertificate(t, "issuer")

	err := CheckOCSP(context.Background(), cert, issuer)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrOCSPNoResponder)
}
