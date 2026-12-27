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

// TestEnrollDevice_ValidationErrors_Coverage tests EnrollDevice with validation errors
func TestEnrollDevice_ValidationErrors_Coverage(t *testing.T) {
	mockTPM := newMockTPMForEnrollment(t)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	client := &Client{
		config:        &Config{DirectoryURL: "https://example.com", Timeout: 30 * time.Second},
		logger:        slog.Default(),
		accountSigner: key,
	}

	tests := []struct {
		name    string
		config  *EnrollmentConfig
		wantErr bool
	}{
		{
			name:    "nil TPM module",
			config:  &EnrollmentConfig{Challenge: "enroll-01", IPAddress: "192.168.1.1"},
			wantErr: true,
		},
		{
			name:    "empty challenge",
			config:  &EnrollmentConfig{Challenge: "", TPMModule: mockTPM, IPAddress: "192.168.1.1"},
			wantErr: true,
		},
		{
			name:    "empty IP address",
			config:  &EnrollmentConfig{Challenge: "enroll-01", TPMModule: mockTPM, IPAddress: ""},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.EnrollDevice(context.Background(), tt.config)
			assert.Error(t, err)
		})
	}
}

// TestEnrollDevice_EnvVarExpansion_Coverage tests EnrollDevice with environment variable expansion
func TestEnrollDevice_EnvVarExpansion_Coverage(t *testing.T) {
	mockTPM := newMockTPMForEnrollment(t)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	client := &Client{
		config:        &Config{DirectoryURL: "https://example.com", Timeout: 30 * time.Second},
		logger:        slog.Default(),
		accountSigner: key,
	}

	// Test with missing env var
	config := &EnrollmentConfig{
		Challenge: "enroll-01",
		TPMModule: mockTPM,
		IPAddress: "${NONEXISTENT_VAR_FOR_TEST}",
	}

	_, err := client.EnrollDevice(context.Background(), config)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "expand IP address")
}

// TestRequestEndorsementKeyCertificate_Validation_Coverage tests RequestEndorsementKeyCertificate validation
func TestRequestEndorsementKeyCertificate_Validation_Coverage(t *testing.T) {
	mockTPM := newMockTPMForEnrollment(t)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	client := &Client{
		config:        &Config{DirectoryURL: "https://example.com", Timeout: 30 * time.Second},
		logger:        slog.Default(),
		accountSigner: key,
	}

	// Test with invalid config
	config := &EnrollmentConfig{
		Challenge: "", // Invalid
		TPMModule: mockTPM,
		IPAddress: "192.168.1.1",
	}

	_, err := client.RequestEndorsementKeyCertificate(context.Background(), config)
	assert.Error(t, err)
}

// TestRequestEndorsementKeyCertificate_NoEK_Coverage tests RequestEndorsementKeyCertificate with nil EK
func TestRequestEndorsementKeyCertificate_NoEK_Coverage(t *testing.T) {
	mockTPM := newMockTPMForEnrollment(t)
	mockTPM.ekPub = nil // No EK public key

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	client := &Client{
		config:        &Config{DirectoryURL: "https://example.com", Timeout: 30 * time.Second},
		logger:        slog.Default(),
		accountSigner: key,
	}

	config := &EnrollmentConfig{
		Challenge: "endorse-01",
		TPMModule: mockTPM,
		IPAddress: "192.168.1.1",
	}

	_, err := client.RequestEndorsementKeyCertificate(context.Background(), config)
	assert.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.BadPublicKey, caErr.Type)
}

// TestDeviceAttest_Validation_Coverage tests DeviceAttest validation
func TestDeviceAttest_Validation_Coverage(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	client := &Client{
		config:        &Config{DirectoryURL: "https://example.com", Timeout: 30 * time.Second},
		logger:        slog.Default(),
		accountSigner: key,
	}

	// Test with invalid config
	config := &EnrollmentConfig{
		Challenge: "device-attest-01",
		TPMModule: nil, // Invalid
		IPAddress: "192.168.1.1",
	}

	_, err := client.DeviceAttest(context.Background(), config)
	assert.Error(t, err)
}

// TestEnrollDeviceWithMockServer_Coverage tests EnrollDevice with a mock ACME server
func TestEnrollDeviceWithMockServer_Coverage(t *testing.T) {
	mockTPM := newMockTPMForEnrollment(t)

	// Generate test certificates
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	iakTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "IAK"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
	}
	iakDER, _ := x509.CreateCertificate(rand.Reader, iakTemplate, iakTemplate, &key.PublicKey, key)

	idevidTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "IDevID"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
	}
	idevidDER, _ := x509.CreateCertificate(rand.Reader, idevidTemplate, idevidTemplate, &key.PublicKey, key)

	// Combine certificates
	certChainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: iakDER})
	certChainPEM = append(certChainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idevidDER})...)
	require.NotNil(t, certChainPEM)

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
		case "/new-order":
			w.Header().Set("Location", server.URL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"status":         "pending",
				"expires":        time.Now().Add(24 * time.Hour).Format(time.RFC3339),
				"identifiers":    []map[string]string{{"type": "permanent-identifier", "value": "192.168.1.1"}},
				"authorizations": []string{server.URL + "/authz/1"},
				"finalize":       server.URL + "/finalize/1",
			})
		case "/authz/1":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "pending",
				"identifier": map[string]string{
					"type":  "permanent-identifier",
					"value": "192.168.1.1",
				},
				"challenges": []map[string]interface{}{
					{
						"type":   "enroll-01",
						"url":    server.URL + "/challenge/1",
						"token":  "test-token",
						"status": "pending",
					},
				},
				"expires": time.Now().Add(24 * time.Hour).Format(time.RFC3339),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	// Create ACME client with server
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

	config := &EnrollmentConfig{
		Challenge: "enroll-01",
		TPMModule: mockTPM,
		IPAddress: "192.168.1.1",
		Port:      "0",
	}

	// This will fail at authorization since our mock server doesn't complete the flow
	// but it tests the initial validation and order creation
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := client.EnrollDevice(ctx, config)
	// Expected to fail since we don't complete the ACME flow
	assert.Error(t, err)
}

// =============================================================================
// Enrollment Tests
// =============================================================================

func TestCoveragePush_DeviceAttest_InvalidConfig(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client := &Client{
		logger:        slog.Default(),
		accountSigner: privateKey,
		config:        &Config{DirectoryURL: "http://localhost"},
	}

	// Invalid config - missing challenge type
	config := &EnrollmentConfig{}
	_, err = client.DeviceAttest(context.Background(), config)
	require.Error(t, err)
}

func TestCoveragePush_RequestEndorsementKeyCertificate_NilEK(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client := &Client{
		logger:        slog.Default(),
		accountSigner: privateKey,
		config:        &Config{DirectoryURL: "http://localhost"},
	}

	// Mock with nil EK
	config := &EnrollmentConfig{
		Challenge: string(ChallengeTypeEndorse01),
		TPMModule: &coveragePushTPMModule{ekPubKey: nil},
		IPAddress: "192.168.1.1",
	}

	_, err = client.RequestEndorsementKeyCertificate(context.Background(), config)
	require.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.BadPublicKey, caErr.Type)
}

func TestCoveragePush_EnrollDevice_InvalidEnvVar(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client := &Client{
		logger:        slog.Default(),
		accountSigner: privateKey,
		config:        &Config{DirectoryURL: "http://localhost"},
	}

	config := &EnrollmentConfig{
		Challenge: string(ChallengeTypeEnroll01),
		TPMModule: &coveragePushTPMModule{ekPubKey: &privateKey.PublicKey},
		IPAddress: "${MISSING_ENV_VAR_COVERAGE}",
	}

	_, err = client.EnrollDevice(context.Background(), config)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expand IP address")
}
