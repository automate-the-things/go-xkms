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
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// coveragePushTPMModule implements TPMModule for coverage testing
type coveragePushTPMModule struct {
	ekPubKey         crypto.PublicKey
	ekCert           *x509.Certificate
	ekAttrs          *KeyAttributes
	iakAttrs         *KeyAttributes
	idevidCSR        *IDevIDCSR
	activatedSecret  []byte
	ekCertError      error
	ekAttrsError     error
	iakAttrsError    error
	idevidCSRError   error
	activateError    error
	attestErr        error
	provisionEKError error
	closeError       error
}

func (m *coveragePushTPMModule) EK() crypto.PublicKey {
	return m.ekPubKey
}

func (m *coveragePushTPMModule) EKCertificate() (*x509.Certificate, error) {
	if m.ekCertError != nil {
		return nil, m.ekCertError
	}
	return m.ekCert, nil
}

func (m *coveragePushTPMModule) EKAttributes() (*KeyAttributes, error) {
	if m.ekAttrsError != nil {
		return nil, m.ekAttrsError
	}
	return m.ekAttrs, nil
}

func (m *coveragePushTPMModule) TPMManufacturer() (string, error) { return testTPMManufacturer, nil }
func (m *coveragePushTPMModule) TPMDescription() (*TPMDescription, error) {
	return testTPMDescription(), nil
}

func (m *coveragePushTPMModule) IAKAttributes() (*KeyAttributes, error) {
	if m.iakAttrsError != nil {
		return nil, m.iakAttrsError
	}
	return m.iakAttrs, nil
}

func (m *coveragePushTPMModule) CreateIDevID(qualifyingData []byte) (*IDevIDCSR, error) {
	if m.idevidCSRError != nil {
		return nil, m.idevidCSRError
	}
	return m.idevidCSR, nil
}

func (m *coveragePushTPMModule) ActivateCredential(credentialBlob, encryptedSecret []byte) ([]byte, error) {
	if m.activateError != nil {
		return nil, m.activateError
	}
	return m.activatedSecret, nil
}

func (m *coveragePushTPMModule) ProvisionEKCert(certDER []byte) error {
	return m.provisionEKError
}

func (m *coveragePushTPMModule) ProvisionIAKCert(cert *x509.Certificate) error {
	return nil
}

// DeviceIdentity implements TPMModule with the fixed test identity.
func (m *coveragePushTPMModule) DeviceIdentity() (string, error) { return testDeviceIdentity, nil }

func (m *coveragePushTPMModule) CreateAttestedKey(name, keyAuth string) (*AttestedKey, error) {
	if m.attestErr != nil {
		return nil, m.attestErr
	}
	return newTestAttestedKey(keyAuth)
}

func (m *coveragePushTPMModule) Close() error {
	return m.closeError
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

// =============================================================================
// Enrollment Tests
// =============================================================================

func TestCoveragePush_EnrollmentConfig_Validate(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name    string
		config  *EnrollmentConfig
		wantErr error
	}{
		{
			name:    "empty challenge",
			config:  &EnrollmentConfig{},
			wantErr: ErrInvalidChallenge,
		},
		{
			name: "invalid challenge type",
			config: &EnrollmentConfig{
				Challenge: "invalid-challenge",
			},
			wantErr: ErrInvalidChallenge,
		},
		{
			name: "missing TPM module",
			config: &EnrollmentConfig{
				Challenge: string(ChallengeTypeEnroll01),
			},
			wantErr: ErrMissingTPMModule,
		},
		{
			name: "missing IP address",
			config: &EnrollmentConfig{
				Challenge: string(ChallengeTypeEnroll01),
				TPMModule: &coveragePushTPMModule{ekPubKey: &privateKey.PublicKey},
			},
			wantErr: ErrInvalidIPAddress,
		},
		{
			name: "valid enroll-01 config",
			config: &EnrollmentConfig{
				Challenge: string(ChallengeTypeEnroll01),
				TPMModule: &coveragePushTPMModule{ekPubKey: &privateKey.PublicKey},
				IPAddress: "192.168.1.1",
			},
			wantErr: nil,
		},
		{
			name: "valid endorse-01 config",
			config: &EnrollmentConfig{
				Challenge: string(ChallengeTypeEndorse01),
				TPMModule: &coveragePushTPMModule{ekPubKey: &privateKey.PublicKey},
				IPAddress: "192.168.1.1",
			},
			wantErr: nil,
		},
		{
			name: "valid device-attest-01 config",
			config: &EnrollmentConfig{
				Challenge: string(ChallengeTypeDeviceAttest01),
				TPMModule: &coveragePushTPMModule{ekPubKey: &privateKey.PublicKey},
				IPAddress: "192.168.1.1",
			},
			wantErr: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if tt.wantErr != nil {
				require.Error(t, err)
				var caErr *caerrors.TrustedCAError
				if errors.As(err, &caErr) {
					assert.Equal(t, caerrors.Malformed, caErr.Type)
				} else {
					assert.ErrorIs(t, err, tt.wantErr)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCoveragePush_ExpandEnvVars(t *testing.T) {
	// Set test environment variable
	require.NoError(t, os.Setenv("TEST_VAR_COVERAGE", "test-value"))
	defer func() { _ = os.Unsetenv("TEST_VAR_COVERAGE") }()

	tests := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{
			name:    "no env vars",
			input:   "192.168.1.1",
			want:    "192.168.1.1",
			wantErr: nil,
		},
		{
			name:    "single env var",
			input:   "${TEST_VAR_COVERAGE}",
			want:    "test-value",
			wantErr: nil,
		},
		{
			name:    "env var with prefix",
			input:   "prefix-${TEST_VAR_COVERAGE}",
			want:    "prefix-test-value",
			wantErr: nil,
		},
		{
			name:    "missing env var",
			input:   "${MISSING_VAR_COVERAGE}",
			want:    "",
			wantErr: ErrEnvVarNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := expandEnvVars(tt.input)
			if tt.wantErr != nil {
				require.Error(t, err)
				var caErr *caerrors.TrustedCAError
				if errors.As(err, &caErr) {
					assert.Equal(t, caerrors.Malformed, caErr.Type)
				} else {
					assert.ErrorIs(t, err, tt.wantErr)
				}
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.want, result)
			}
		})
	}
}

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

// =============================================================================
// DeactivateAccount Tests
// =============================================================================

func TestCoveragePush_DeactivateAccount_NoStorage(t *testing.T) {
	// Create mock server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status": "deactivated"}`))
	}))
	defer server.Close()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client := &Client{
		logger:       slog.Default(),
		httpClient:   server.Client(),
		storage:      nil, // No storage
		accountEmail: "test@example.com",
		config:       &Config{DirectoryURL: server.URL},
		client: &acme.Client{
			DirectoryURL: server.URL,
			Key:          privateKey,
			HTTPClient:   server.Client(),
		},
	}

	// This will fail because acme.Client.DeactivateReg needs proper ACME directory
	err = client.DeactivateAccount(context.Background())
	// Error is expected because we don't have a real ACME server
	require.Error(t, err)
}

// =============================================================================
// COSE Algorithm Tests
// =============================================================================

func TestCoveragePush_COSEAlgorithmFromSignatureAlgorithm(t *testing.T) {
	tests := []struct {
		name     string
		sigAlgo  x509.SignatureAlgorithm
		expected COSEAlgorithm
	}{
		{"ES256", x509.ECDSAWithSHA256, COSEAlgorithmES256},
		{"ES384", x509.ECDSAWithSHA384, COSEAlgorithmES384},
		{"ES512", x509.ECDSAWithSHA512, COSEAlgorithmES512},
		{"RS256", x509.SHA256WithRSA, COSEAlgorithmRS256},
		{"RS384", x509.SHA384WithRSA, COSEAlgorithmRS384},
		{"RS512", x509.SHA512WithRSA, COSEAlgorithmRS512},
		{"PS256", x509.SHA256WithRSAPSS, COSEAlgorithmPS256},
		{"PS384", x509.SHA384WithRSAPSS, COSEAlgorithmPS384},
		{"PS512", x509.SHA512WithRSAPSS, COSEAlgorithmPS512},
		{"EdDSA", x509.PureEd25519, COSEAlgorithmEdDSA},
		{"Unknown", x509.MD5WithRSA, COSEAlgorithmUnknown},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := COSEAlgorithmFromSignatureAlgorithm(tt.sigAlgo)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestCoveragePush_SignatureAlgorithmFromCOSE(t *testing.T) {
	tests := []struct {
		name     string
		coseAlg  COSEAlgorithm
		expected x509.SignatureAlgorithm
	}{
		{"ES256", COSEAlgorithmES256, x509.ECDSAWithSHA256},
		{"ES384", COSEAlgorithmES384, x509.ECDSAWithSHA384},
		{"ES512", COSEAlgorithmES512, x509.ECDSAWithSHA512},
		{"RS256", COSEAlgorithmRS256, x509.SHA256WithRSA},
		{"RS384", COSEAlgorithmRS384, x509.SHA384WithRSA},
		{"RS512", COSEAlgorithmRS512, x509.SHA512WithRSA},
		{"PS256", COSEAlgorithmPS256, x509.SHA256WithRSAPSS},
		{"PS384", COSEAlgorithmPS384, x509.SHA384WithRSAPSS},
		{"PS512", COSEAlgorithmPS512, x509.SHA512WithRSAPSS},
		{"EdDSA", COSEAlgorithmEdDSA, x509.PureEd25519},
		{"Unknown", COSEAlgorithmUnknown, x509.UnknownSignatureAlgorithm},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := SignatureAlgorithmFromCOSE(tt.coseAlg)
			assert.Equal(t, tt.expected, result)
		})
	}
}
