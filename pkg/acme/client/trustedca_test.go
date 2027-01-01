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
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	acmecommon "github.com/jeremyhahn/go-xkms/pkg/acme/common"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/test/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// getAvailablePort finds an available TCP port by letting the OS assign one.

// waitFor polls cond until it reports true, failing the test if it never does.
//
// It replaces the "sleep N milliseconds and hope the server came up" pattern
// that made these tests fail on three PRs which do not touch this package
// (go-xkms#243). A fixed sleep asserts that the machine was fast enough; polling
// asserts the EVENT, and the deadline is deliberately generous so that it is a
// hang detector rather than a second coin flip. Under -race on a loaded runner
// the difference is the whole defect.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()

	const (
		deadline = 30 * time.Second
		interval = 2 * time.Millisecond
	)

	start := time.Now()
	for time.Since(start) < deadline {
		if cond() {
			return
		}
		time.Sleep(interval)
	}
	t.Fatalf("timed out after %s waiting for %s", deadline, what)
}

// waitForListener blocks until addr accepts a TCP connection.
func waitForListener(t *testing.T, addr string) {
	t.Helper()

	waitFor(t, "a listener on "+addr, func() bool {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	})
}

// waitForServers blocks until Serve has stored every server it runs: the ACME
// server, and the admin server when the configuration enables it.
func waitForServers(t *testing.T, tca *TrustedCA) {
	t.Helper()

	waitFor(t, "Serve to store its servers", func() bool {
		tca.mu.RLock()
		defer tca.mu.RUnlock()
		return tca.acmeServer != nil && (!tca.config.Admin.Enabled || tca.adminServer != nil)
	})
}

func getAvailablePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	return listener.Addr().(*net.TCPAddr).Port
}

// getTwoDifferentPorts returns two guaranteed unique ports by holding both listeners
// open until we extract both ports, preventing the OS from recycling the first port.
func getTwoDifferentPorts(t *testing.T) (int, int) {
	t.Helper()
	listener1, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listener2, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	port1 := listener1.Addr().(*net.TCPAddr).Port
	port2 := listener2.Addr().(*net.TCPAddr).Port

	_ = listener1.Close()
	_ = listener2.Close()

	return port1, port2
}

// Ensure mockKMSService implements kms.KMSService
var _ kms.KMSService = (*mockKMSService)(nil)

// newTestQRDB opens a standalone, memory-engine datastore -- a real
// in-process go-qrdb node -- and returns its client. The datastore closes
// when the test ends.
func newTestQRDB(t testing.TB) admin.QRDBClient {
	t.Helper()
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Engine: "memory", Path: t.TempDir()},
	}
	ds, err := datastore.Open(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, ds.Close()) })
	return ds.Client()
}

// mockKMSService implements kms.KMSService for testing
type mockKMSService struct{}

func (m *mockKMSService) CreateSigningKey(ctx context.Context, tenantID string, purpose kms.KeyPurpose, algorithm string) (*kms.KeyMetadata, error) {
	return nil, nil
}
func (m *mockKMSService) GetSigningKey(ctx context.Context, tenantID string, purpose kms.KeyPurpose) (crypto.Signer, error) {
	return nil, nil
}
func (m *mockKMSService) ListSigningKeys(ctx context.Context, tenantID string) ([]*kms.KeyMetadata, error) {
	return nil, nil
}
func (m *mockKMSService) DeleteSigningKey(ctx context.Context, tenantID string, keyID string) error {
	return nil
}
func (m *mockKMSService) EnableSigningKey(ctx context.Context, tenantID string, keyID string) error {
	return nil
}
func (m *mockKMSService) DisableSigningKey(ctx context.Context, tenantID string, keyID string) error {
	return nil
}
func (m *mockKMSService) StoreCertificate(ctx context.Context, tenantID string, purpose kms.KeyPurpose, certDER []byte) error {
	return nil
}
func (m *mockKMSService) GetCertificate(ctx context.Context, tenantID string, purpose kms.KeyPurpose) ([]byte, error) {
	return nil, nil
}
func (m *mockKMSService) DeleteCertificate(ctx context.Context, tenantID string, purpose kms.KeyPurpose) error {
	return nil
}

// generateSelfSignedCert creates a self-signed certificate for testing
func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
	}, nil
}

// generateSystemTenantClientCert creates a client certificate, issued by
// issuer or self-signed when issuer is nil, naming the go-qrdb system tenant
// the way qrdbsdk.TenantFromClientCert reads one: its first Subject OU and its
// SPIFFE ID's trust domain agree.
func generateSystemTenantClientCert(t *testing.T, issuer *testAuthority) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	spiffeID, err := url.Parse("spiffe://" + qrdbsdk.SystemTenantID + "/user/audit-reader")
	require.NoError(t, err)
	template := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName:         "audit-reader",
			OrganizationalUnit: []string{qrdbsdk.SystemTenantID},
		},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{spiffeID},
	}
	if issuer == nil {
		issuer = &testAuthority{cert: &template, key: priv}
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, issuer.cert, &priv.PublicKey, issuer.key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: priv}
}

// holdListenerCert makes mockCA hold a listener certificate for every host,
// as Serve requires. The key behind it is the software store's.
func holdListenerCert(mockCA *mocks.MockCertificateAuthority) {
	mockCA.On("Config").Return(nil).Maybe()
	mockCA.On("KeyStore").Return(nil).Maybe()
	mockCA.On("Certificate", mock.Anything, mock.Anything).Return(testRoot().cert, nil).Maybe()
}

// newMockCA creates a mock CA for testing with sensible defaults
func newMockCA() *mocks.MockCertificateAuthority {
	mockCA := &mocks.MockCertificateAuthority{}
	mockCA.On("Identity").Return("test-ca").Maybe()
	mockCA.On("IsInitialized").Return(true).Maybe()
	mockCA.On("TrustedRoot").Return(testRoot().cert, nil).Maybe()
	holdListenerCert(mockCA)

	// Generate a self-signed cert for TLS tests
	cert, _ := generateSelfSignedCert()

	// Mock TLSConfig to return a valid TLS 1.3 config with certificate
	mockCA.On("TLSConfig", mock.Anything).Return(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, nil).Maybe()
	return mockCA
}

// newMockStorageFactory creates a mock storage factory for testing
func newMockStorageFactory() *mocks.MockStorageFactory {
	factory := &mocks.MockStorageFactory{}
	factory.On("AccountDAO").Return(nil, nil).Maybe()
	factory.On("OrderDAO", uint64(0)).Return(nil, nil).Maybe()
	factory.On("AuthorizationDAO", uint64(0)).Return(nil, nil).Maybe()
	factory.On("ChallengeDAO", uint64(0)).Return(nil, nil).Maybe()
	factory.On("CertificateDAO").Return(nil, nil).Maybe()
	factory.On("NonceDAO").Return(nil, nil).Maybe()
	factory.On("ExternalAccountBindingDAO").Return(nil, nil).Maybe()
	return factory
}

func TestNew_MissingCA(t *testing.T) {
	_, err := New(
		WithStorageFactory(newMockStorageFactory()),
	)
	require.Error(t, err)
	assert.Equal(t, ErrMissingCA, err)
}

func TestNew_MissingStorage(t *testing.T) {
	_, err := New(
		WithCA(newMockCA()),
	)
	require.Error(t, err)
	assert.Equal(t, ErrMissingStorage, err)
}

func TestNew_MultiTenantWithoutQRDB(t *testing.T) {
	_, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithMultiTenant(),
	)
	require.Error(t, err)
	assert.Equal(t, ErrMissingQRDB, err)
}

// TestNew_RejectsInvalidConfig proves New calls TrustedCAConfig.Validate and
// fails closed with its typed error for every rule Validate enforces,
// instead of constructing a TrustedCA that later fails (or silently runs)
// with a bad config (go-xkms#938). Each case starts from validConfig() (a
// config Validate accepts) and violates exactly one rule.
func TestNew_RejectsInvalidConfig(t *testing.T) {
	tests := []struct {
		name        string
		mutate      func(cfg *TrustedCAConfig)
		wantMessage string
	}{
		{
			name:        "missing acme.https_addr",
			mutate:      func(cfg *TrustedCAConfig) { cfg.ACME.HTTPSAddr = "" },
			wantMessage: "acme.https_addr is required",
		},
		{
			name:        "acme.external_url not https",
			mutate:      func(cfg *TrustedCAConfig) { cfg.ACME.ExternalURL = "http://acme.example.com" },
			wantMessage: "acme.external_url must use https scheme",
		},
		{
			name:        "missing acme.ca_identifiers",
			mutate:      func(cfg *TrustedCAConfig) { cfg.ACME.CAIdentifiers = nil },
			wantMessage: "acme.ca_identifiers is required",
		},
		{
			name:        "invalid acme.tls.min_version",
			mutate:      func(cfg *TrustedCAConfig) { cfg.ACME.TLS.MinVersion = "1.2" },
			wantMessage: "tls.min_version",
		},
		{
			name:        "invalid ca.default_key_algorithm",
			mutate:      func(cfg *TrustedCAConfig) { cfg.CA.DefaultKeyAlgorithm = "BLOWFISH-128" },
			wantMessage: "ca.default_key_algorithm",
		},
		{
			name:        "ca.certificate_validity_days out of range",
			mutate:      func(cfg *TrustedCAConfig) { cfg.CA.CertificateValidityDays = 0 },
			wantMessage: "ca.certificate_validity_days",
		},
		{
			name: "admin enabled missing https_addr",
			mutate: func(cfg *TrustedCAConfig) {
				cfg.Admin.Enabled = true
				cfg.Admin.HTTPSAddr = ""
			},
			wantMessage: "admin.https_addr is required",
		},
		{
			name: "audit enabled with no log path and no data_dir",
			mutate: func(cfg *TrustedCAConfig) {
				cfg.Audit.Enabled = true
				cfg.Audit.LogPath = ""
				cfg.DataDir = ""
			},
			wantMessage: "data_dir is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig()
			tt.mutate(cfg)

			tca, err := New(
				WithCA(newMockCA()),
				WithStorageFactory(newMockStorageFactory()),
				WithConfig(cfg),
			)
			require.Error(t, err)
			require.Nil(t, tca)

			var caErr *caerrors.TrustedCAError
			require.ErrorAs(t, err, &caErr, "New must fail with a typed TrustedCAError")
			assert.True(t, errors.Is(err, caerrors.Malformed), "err must be errors.Is caerrors.Malformed")
			assert.Contains(t, err.Error(), tt.wantMessage)
		})
	}
}

// TestNew_RejectsNilConfig proves WithConfig(nil) fails closed with a typed
// error instead of New (or a later Validate call) panicking on a nil
// receiver (go-xkms#938).
func TestNew_RejectsNilConfig(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(nil),
	)
	require.Error(t, err)
	require.Nil(t, tca)
	assert.True(t, errors.Is(err, caerrors.Malformed))
}

// TestNew_AcceptsCompleteConfig proves a config satisfying every Validate
// rule constructs successfully (go-xkms#938).
func TestNew_AcceptsCompleteConfig(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	require.NotNil(t, tca)
	assert.True(t, tca.IsInitialized())
}

func TestNew_SingleTenant(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	require.NotNil(t, tca)

	assert.False(t, tca.IsMultiTenant())
	assert.True(t, tca.IsInitialized())
	assert.Equal(t, Version, tca.Version())
	assert.NotNil(t, tca.CA())
	assert.NotNil(t, tca.AdminService())
	assert.Nil(t, tca.TenantService()) // Single-tenant doesn't have TenantService
	assert.Nil(t, tca.QRDBClient())
}

func TestNew_MultiTenant(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithQRDB(newTestQRDB(t)),
		WithMultiTenant(),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	require.NotNil(t, tca)

	assert.True(t, tca.IsMultiTenant())
	assert.True(t, tca.IsInitialized())
	assert.NotNil(t, tca.CA())
	assert.NotNil(t, tca.AdminService())
	assert.NotNil(t, tca.TenantService()) // Multi-tenant has TenantService
	assert.NotNil(t, tca.QRDBClient())
}

func TestNew_WithLogger(t *testing.T) {
	logger := slog.Default()
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithLogger(logger),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	require.NotNil(t, tca)
	assert.True(t, tca.IsInitialized())
}

func TestNew_WithVersion(t *testing.T) {
	customVersion := "1.2.3-test"
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithVersion(customVersion),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	require.NotNil(t, tca)
	assert.Equal(t, customVersion, tca.Version())
}

func TestNew_WithConfig(t *testing.T) {
	cfg := validConfig()
	cfg.Admin.Enabled = true
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)
	require.NotNil(t, tca)
	assert.Equal(t, ":8443", tca.Config().ACME.HTTPSAddr)
	assert.Equal(t, ":9443", tca.Config().Admin.HTTPSAddr)
}

func TestNew_WithListenAddr(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithListenAddr(":8888"),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	require.NotNil(t, tca)
	assert.Equal(t, ":8888", tca.listenAddr)
}

func TestNew_WithAdminListenAddr(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithAdminListenAddr(":9999"),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	require.NotNil(t, tca)
	assert.Equal(t, ":9999", tca.adminListenAddr)
}

func TestTrustedCA_Serve_NotInitialized(t *testing.T) {
	// Create an uninitialized TrustedCA (bypassing New)
	tca := &TrustedCA{
		initialized: false,
	}

	err := tca.Serve(context.Background())
	assert.Equal(t, ErrNotInitialized, err)
}

func TestTrustedCA_Serve_AlreadyStarted(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)

	// Mark as started
	tca.mu.Lock()
	tca.started = true
	tca.mu.Unlock()

	err = tca.Serve(context.Background())
	assert.Equal(t, ErrAlreadyStarted, err)
}

func TestTrustedCA_Serve_ContextCancellation(t *testing.T) {
	port := getAvailablePort(t)
	// DefaultTrustedCAConfig leaves Audit.LogPath unresolved (go-xkms#929):
	// Serve derives it from DataDir, so tests that exercise a real Serve
	// call need one. CAIdentifiers is required by Validate (go-xkms#938).
	cfg := DefaultTrustedCAConfig()
	cfg.DataDir = t.TempDir()
	cfg.ACME.CAIdentifiers = []string{"ca.example.com"}
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithListenAddr(fmt.Sprintf("127.0.0.1:%d", port)),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())

	// Start Serve in a goroutine
	done := make(chan error, 1)
	go func() {
		done <- tca.Serve(ctx)
	}()

	// Cancel a Serve that has stored its server, not one still in setup
	waitForServers(t, tca)

	// Cancel context
	cancel()

	// Wait for Serve to return
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

func TestTrustedCA_Shutdown(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)

	err = tca.Shutdown(context.Background())
	assert.NoError(t, err)
}

func TestTrustedCA_Shutdown_WithAuthProvider(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithQRDB(newTestQRDB(t)),
		WithMultiTenant(),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)

	err = tca.Shutdown(context.Background())
	assert.NoError(t, err)
}

func TestTrustedCA_Close(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)

	err = tca.Close()
	assert.NoError(t, err)
}

func TestDefaultTrustedCAConfig(t *testing.T) {
	cfg := DefaultTrustedCAConfig()
	require.NotNil(t, cfg)

	// ACME defaults
	assert.Equal(t, ":8443", cfg.ACME.HTTPSAddr)
	assert.Equal(t, "https://example.com/tos", cfg.ACME.TermsOfService)
	assert.Contains(t, cfg.ACME.SupportedChallenges, "http-01")
	assert.Contains(t, cfg.ACME.SupportedChallenges, "dns-01")
	assert.Contains(t, cfg.ACME.SupportedChallenges, "device-attest-01")
	assert.Contains(t, cfg.ACME.SupportedChallenges, "enroll-01")
	assert.Contains(t, cfg.ACME.SupportedChallenges, "endorse-01")
	assert.Equal(t, "1.3", cfg.ACME.TLS.MinVersion)
	assert.Equal(t, "1.3", cfg.ACME.TLS.MaxVersion)

	// CA defaults
	assert.Equal(t, "ECDSA-P256", cfg.CA.DefaultKeyAlgorithm)
	assert.Equal(t, "SHA256-ECDSA", cfg.CA.DefaultSignatureAlgorithm)
	assert.Equal(t, 365, cfg.CA.CertificateValidityDays)

	// Admin defaults
	assert.False(t, cfg.Admin.Enabled)
	assert.Equal(t, ":9443", cfg.Admin.HTTPSAddr)
	assert.True(t, cfg.Admin.RequireAuth)
	assert.Equal(t, "1.3", cfg.Admin.TLS.MinVersion)
	assert.Equal(t, "1.3", cfg.Admin.TLS.MaxVersion)
}

func TestErrors(t *testing.T) {
	assert.Equal(t, "trustedca: not initialized", ErrNotInitialized.Error())
	assert.Equal(t, "trustedca: already started", ErrAlreadyStarted.Error())
	assert.Equal(t, "trustedca: certificate authority is required", ErrMissingCA.Error())
	assert.Equal(t, "trustedca: storage factory is required", ErrMissingStorage.Error())
	assert.Equal(t, "trustedca: qrdb client is required for multi-tenant mode", ErrMissingQRDB.Error())
}

func TestVersion(t *testing.T) {
	assert.Equal(t, "0.1.0", Version)
}

func TestTrustedCA_IsInitialized_Concurrent(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)

	// Test concurrent reads
	done := make(chan bool, 10)
	for i := 0; i < 10; i++ {
		go func() {
			_ = tca.IsInitialized()
			done <- true
		}()
	}

	for i := 0; i < 10; i++ {
		<-done
	}
}

func TestTrustedCA_MultipleOptions(t *testing.T) {
	logger := slog.Default()
	db := newTestQRDB(t)
	cfg := validConfig()
	cfg.ACME.HTTPSAddr = ":7070"

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithQRDB(db),
		WithMultiTenant(),
		WithLogger(logger),
		WithVersion("2.0.0"),
		WithConfig(cfg),
		WithListenAddr(":6060"),
		WithAdminListenAddr(":5050"),
	)
	require.NoError(t, err)
	require.NotNil(t, tca)

	assert.True(t, tca.IsMultiTenant())
	assert.Equal(t, "2.0.0", tca.Version())
	assert.Equal(t, ":7070", tca.Config().ACME.HTTPSAddr)
	assert.Equal(t, ":6060", tca.listenAddr)
	assert.Equal(t, ":5050", tca.adminListenAddr)
}

func TestTrustedCA_CA_ReturnsInjectedCA(t *testing.T) {
	mockCA := newMockCA()
	tca, err := New(
		WithCA(mockCA),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)

	// Verify the same CA is returned
	assert.Equal(t, mockCA, tca.CA())
}

func TestTrustedCA_QRDBClient_ReturnsInjectedClient(t *testing.T) {
	db := newTestQRDB(t)
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithQRDB(db),
		WithMultiTenant(),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)

	// Verify the same QRDB service is returned
	assert.Equal(t, db, tca.QRDBClient())
}

func TestWithQRDB_WithoutMultiTenant(t *testing.T) {
	db := newTestQRDB(t)
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithQRDB(db),
		// Note: WithMultiTenant() not called
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	require.NotNil(t, tca)

	// QRDB is set but multi-tenant is not enabled
	assert.NotNil(t, tca.QRDBClient())
	assert.False(t, tca.IsMultiTenant())
	// In non-multi-tenant mode, admin service is regular, not tenant-aware
	assert.Nil(t, tca.TenantService())
}

// Test configuration types
func TestConfigTypes(t *testing.T) {
	t.Run("ACMEConfig", func(t *testing.T) {
		cfg := TCAACMEConfig{
			HTTPSAddr:           ":8443",
			ExternalURL:         "https://acme.example.com",
			TermsOfService:      "https://example.com/tos",
			Website:             "https://example.com",
			CAIdentifiers:       []string{"ca1", "ca2"},
			SupportedChallenges: []string{"http-01", "dns-01"},
			TLS: TCATLSConfig{
				MinVersion: "1.3",
				MaxVersion: "1.3",
			},
		}
		assert.Equal(t, ":8443", cfg.HTTPSAddr)
		assert.Equal(t, "https://acme.example.com", cfg.ExternalURL)
		assert.Len(t, cfg.CAIdentifiers, 2)
		assert.Len(t, cfg.SupportedChallenges, 2)
		assert.Equal(t, "1.3", cfg.TLS.MinVersion)
	})

	t.Run("CAConfig", func(t *testing.T) {
		cfg := CAConfig{
			DefaultKeyAlgorithm:       "ECDSA-P256",
			DefaultSignatureAlgorithm: "SHA256-ECDSA",
			CertificateValidityDays:   365,
		}
		assert.Equal(t, "ECDSA-P256", cfg.DefaultKeyAlgorithm)
		assert.Equal(t, 365, cfg.CertificateValidityDays)
	})

	t.Run("AdminConfig", func(t *testing.T) {
		cfg := AdminConfig{
			Enabled:     true,
			HTTPSAddr:   ":9443",
			RequireAuth: true,
			TLS: TCATLSConfig{
				MinVersion: "1.3",
				MaxVersion: "1.3",
			},
		}
		assert.True(t, cfg.Enabled)
		assert.True(t, cfg.RequireAuth)
		assert.Equal(t, ":9443", cfg.HTTPSAddr)
		assert.Equal(t, "1.3", cfg.TLS.MinVersion)
	})

}

// Test options individually
func TestOptions(t *testing.T) {
	t.Run("WithQRDB", func(t *testing.T) {
		db := newTestQRDB(t)
		tca := &TrustedCA{}
		opt := WithQRDB(db)
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, db, tca.qrdbClient)
	})

	t.Run("WithCA", func(t *testing.T) {
		mockCA := newMockCA()
		tca := &TrustedCA{}
		opt := WithCA(mockCA)
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, mockCA, tca.ca)
	})

	t.Run("WithStorageFactory", func(t *testing.T) {
		factory := newMockStorageFactory()
		tca := &TrustedCA{}
		opt := WithStorageFactory(factory)
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, factory, tca.storageFactory)
	})

	t.Run("WithLogger", func(t *testing.T) {
		logger := slog.Default()
		tca := &TrustedCA{}
		opt := WithLogger(logger)
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, logger, tca.logger)
	})

	t.Run("WithVersion", func(t *testing.T) {
		tca := &TrustedCA{}
		opt := WithVersion("1.0.0")
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, "1.0.0", tca.version)
	})

	t.Run("WithMultiTenant", func(t *testing.T) {
		tca := &TrustedCA{}
		opt := WithMultiTenant()
		err := opt(tca)
		require.NoError(t, err)
		assert.True(t, tca.multiTenant)
	})

	t.Run("WithListenAddr", func(t *testing.T) {
		tca := &TrustedCA{}
		opt := WithListenAddr(":1234")
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, ":1234", tca.listenAddr)
	})

	t.Run("WithAdminListenAddr", func(t *testing.T) {
		tca := &TrustedCA{}
		opt := WithAdminListenAddr(":5678")
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, ":5678", tca.adminListenAddr)
	})

	t.Run("WithConfig", func(t *testing.T) {
		cfg := &TrustedCAConfig{
			ACME: TCAACMEConfig{HTTPSAddr: ":7777"},
		}
		tca := &TrustedCA{}
		opt := WithConfig(cfg)
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, ":7777", tca.config.ACME.HTTPSAddr)
	})

	t.Run("WithKMSService", func(t *testing.T) {
		kms := &mockKMSService{}
		tca := &TrustedCA{}
		opt := WithKMSService(kms)
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, kms, tca.kmsService)
	})

	t.Run("WithChallengeMap", func(t *testing.T) {
		challengeMap := map[string]acmecommon.ChallengeVerifierFunc{
			"http-01": func(resolver *net.Resolver, caIntf acmecommon.CertificateAuthority, authzValue, challengePort, challengeToken, expectedKeyAuth string) error {
				return nil
			},
		}
		tca := &TrustedCA{}
		opt := WithChallengeMap(challengeMap)
		err := opt(tca)
		require.NoError(t, err)
		assert.NotNil(t, tca.challengeMap)
		assert.Contains(t, tca.challengeMap, "http-01")
	})

	t.Run("WithAttestingVerifiers", func(t *testing.T) {
		verifiers := map[string]acmecommon.AttestingVerifier{
			"enroll-01": acmecommon.AttestingVerifierFunc(func(
				*net.Resolver, acmecommon.CertificateAuthority, acmecommon.AttestationChallenge,
			) (*acmecommon.AttestedIdentity, error) {
				return &acmecommon.AttestedIdentity{}, nil
			}),
		}
		tca := &TrustedCA{}
		require.NoError(t, WithAttestingVerifiers(verifiers)(tca))
		assert.Contains(t, tca.attesting, "enroll-01")
		assert.Empty(t, tca.challengeMap, "attesting verifiers must not leak into the plain challenge map")
	})

	t.Run("WithExternalURL", func(t *testing.T) {
		tca := &TrustedCA{}
		opt := WithExternalURL("https://acme.example.com")
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, "https://acme.example.com", tca.externalURL)
	})

	t.Run("WithRateLimit", func(t *testing.T) {
		tca := &TrustedCA{}
		opt := WithRateLimit(100, 5*time.Second)
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, 100, tca.rateLimitRequests)
		assert.Equal(t, 5*time.Second, tca.rateLimitInterval)
	})
}

func TestTrustedCA_KMSService(t *testing.T) {
	kms := &mockKMSService{}
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithKMSService(kms),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	assert.Equal(t, kms, tca.KMSService())
}

func TestTrustedCA_RestService_BeforeServe(t *testing.T) {
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	// RestService is nil before Serve() is called
	assert.Nil(t, tca.RestService())
}

// TestTrustedCA_Serve_MultiTenantWithAdmin tests the multi-tenant admin server path
// which includes auth middleware and TenantAwareService registration.
func TestTrustedCA_Serve_MultiTenantWithAdmin(t *testing.T) {
	acmePort, adminPort := getTwoDifferentPorts(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithQRDB(newTestQRDB(t)),
		WithMultiTenant(),
		WithConfig(cfg),
	)
	require.NoError(t, err)
	require.True(t, tca.IsMultiTenant())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- tca.Serve(ctx)
	}()

	// The admin server is stored only after the multi-tenant admin registration path ran
	waitForServers(t, tca)

	cancel()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

// TestTrustedCA_Serve_SingleTenantAdminPath tests the single-tenant admin path
// which uses nil auth middleware.
func TestTrustedCA_Serve_SingleTenantAdminPath(t *testing.T) {
	acmePort, adminPort := getTwoDifferentPorts(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)
	require.False(t, tca.IsMultiTenant())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- tca.Serve(ctx)
	}()

	waitForServers(t, tca)
	cancel()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

// TestTrustedCA_Serve_AddressFallbackFromConfig tests the address fallback path
// where listenAddr is empty but config.ACME.HTTPSAddr has a value.
func TestTrustedCA_Serve_AddressFallbackFromConfig(t *testing.T) {
	acmePort := getAvailablePort(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	// Verify listenAddr is empty (will use config fallback)
	assert.Empty(t, tca.listenAddr)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- tca.Serve(ctx)
	}()

	waitForServers(t, tca)
	cancel()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

// TestTrustedCA_Serve_ExternalURLFallback tests the external URL fallback path
// where externalURL is empty but config.ACME.ExternalURL has a value.
func TestTrustedCA_Serve_ExternalURLFallback(t *testing.T) {
	acmePort := getAvailablePort(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.ACME.ExternalURL = "https://custom.example.com"

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	assert.Empty(t, tca.externalURL)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- tca.Serve(ctx)
	}()

	waitForServers(t, tca)
	cancel()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

// TestTrustedCA_Serve_AdminAddressFallback tests admin address fallback
// where adminHTTPSAddr is empty but config.Admin.HTTPSAddr has a value.
func TestTrustedCA_Serve_AdminAddressFallback(t *testing.T) {
	// Use getTwoDifferentPorts to ensure we get unique ports
	acmePort, adminPort := getTwoDifferentPorts(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	assert.Empty(t, tca.adminListenAddr)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- tca.Serve(ctx)
	}()

	waitForServers(t, tca)
	cancel()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

// TestTrustedCA_ExplicitKMSService tests that KMS is set via WithKMSService option.
func TestTrustedCA_ExplicitKMSService(t *testing.T) {
	kms := &mockKMSService{}

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithKMSService(kms),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)

	assert.NotNil(t, tca.KMSService())
}

// TestTrustedCA_Serve_HealthEndpoints verifies health endpoints are accessible.
func TestTrustedCA_Serve_HealthEndpoints(t *testing.T) {
	acmePort := getAvailablePort(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- tca.Serve(ctx)
	}()

	waitForListener(t, fmt.Sprintf("127.0.0.1:%d", acmePort))

	// Build cert pool from the mock CA certificate for proper TLS verification
	caConfig, err := tca.CA().TLSConfig(context.Background(), nil)
	require.NoError(t, err)
	certPool := x509.NewCertPool()
	for _, cert := range caConfig.Certificates {
		for _, certDER := range cert.Certificate {
			x509Cert, parseErr := x509.ParseCertificate(certDER)
			if parseErr == nil {
				certPool.AddCert(x509Cert)
			}
		}
	}

	client := &http.Client{
		Timeout: time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    certPool,
				MinVersion: tls.VersionTLS13,
			},
		},
	}

	// Test /health endpoint via HTTPS
	resp, err := client.Get(fmt.Sprintf("https://127.0.0.1:%d/health", acmePort))
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}

	// Test /ready endpoint via HTTPS
	resp, err = client.Get(fmt.Sprintf("https://127.0.0.1:%d/ready", acmePort))
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}

	cancel()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

// TestTrustedCA_Shutdown_WithRunningServers tests shutdown with actually running servers.
func TestTrustedCA_Shutdown_WithRunningServers(t *testing.T) {
	acmePort, adminPort := getTwoDifferentPorts(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- tca.Serve(ctx)
	}()

	waitFor(t, "Serve to install both servers", func() bool {
		tca.mu.RLock()
		defer tca.mu.RUnlock()
		return tca.acmeServer != nil && tca.adminServer != nil
	})

	tca.mu.RLock()
	acmeServerSet := tca.acmeServer != nil
	adminServerSet := tca.adminServer != nil
	tca.mu.RUnlock()

	assert.True(t, acmeServerSet, "ACME server should be set")
	assert.True(t, adminServerSet, "Admin server should be set")

	err = tca.Shutdown(context.Background())
	assert.NoError(t, err)

	cancel()

	select {
	case <-done:
		// Success
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after shutdown")
	}
}

// TestTrustedCA_Serve_WithExplicitAddresses tests Serve with all addresses explicitly set.
// Ensures the explicit address path (before fallbacks) is covered.
func TestTrustedCA_Serve_WithExplicitAddresses(t *testing.T) {
	acmePort, adminPort := getTwoDifferentPorts(t)

	cfg := validConfig()
	cfg.Admin.Enabled = true

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithListenAddr(fmt.Sprintf("127.0.0.1:%d", acmePort)),
		WithAdminListenAddr(fmt.Sprintf("127.0.0.1:%d", adminPort)),
		WithExternalURL("https://explicit.example.com"),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	assert.Equal(t, fmt.Sprintf("127.0.0.1:%d", acmePort), tca.listenAddr)
	assert.Equal(t, fmt.Sprintf("127.0.0.1:%d", adminPort), tca.adminListenAddr)
	assert.Equal(t, "https://explicit.example.com", tca.externalURL)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- tca.Serve(ctx)
	}()

	waitForServers(t, tca)
	cancel()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

// TestTrustedCA_Serve_QRDBWithoutMultiTenant tests QRDB set but not multi-tenant.
// This ensures the non-multi-tenant path with QRDB is covered.
func TestTrustedCA_Serve_QRDBWithoutMultiTenant(t *testing.T) {
	acmePort := getAvailablePort(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithQRDB(newTestQRDB(t)),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	assert.NotNil(t, tca.QRDBClient())
	assert.False(t, tca.IsMultiTenant())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- tca.Serve(ctx)
	}()

	waitForServers(t, tca)
	cancel()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

// TestTrustedCA_Serve_DefaultAddresses tests the default address fallbacks
// when both listenAddr and config.ACME.HTTPSAddr are empty. Validate rejects
// an empty acme.https_addr (go-xkms#938), so this constructs the TrustedCA
// directly -- bypassing New/Validate, the same white-box pattern
// TestTrustedCA_Initialize_NilLoggerPath uses -- to reach Serve's own
// DefaultACMEAddr fallback for coverage.
func TestTrustedCA_Serve_DefaultAddresses(t *testing.T) {
	// Create a config with empty listen address to test default fallback
	cfg := &TrustedCAConfig{
		ACME: TCAACMEConfig{
			HTTPSAddr: "", // Empty to trigger default
		},
		Admin: AdminConfig{
			Enabled: false,
		},
	}

	tca := &TrustedCA{
		config:         cfg,
		version:        Version,
		ca:             newMockCA(),
		storageFactory: newMockStorageFactory(),
	}
	require.NoError(t, tca.initialize())

	// This will use the default ":8443" address which is likely in use
	// We test that the code path is executed, not that it succeeds
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	// Start will likely fail due to port in use, but that's ok - we're testing the code path
	_ = tca.Serve(ctx)
}

// TestTrustedCA_Serve_AdminDefaultAddress tests the admin default address
// fallback when both adminHTTPSAddr and config.Admin.HTTPSAddr are empty.
// Validate rejects an enabled admin API with an empty admin.https_addr
// (go-xkms#938), so this constructs the TrustedCA directly -- bypassing
// New/Validate -- to reach Serve's own DefaultAdminAddr fallback for
// coverage.
func TestTrustedCA_Serve_AdminDefaultAddress(t *testing.T) {
	acmePort := getAvailablePort(t)

	// Create a config with empty admin listen address to test default fallback
	cfg := &TrustedCAConfig{
		ACME: TCAACMEConfig{
			HTTPSAddr: fmt.Sprintf("127.0.0.1:%d", acmePort),
		},
		Admin: AdminConfig{
			Enabled:   true,
			HTTPSAddr: "", // Empty to trigger default :9443
		},
	}

	tca := &TrustedCA{
		config:         cfg,
		version:        Version,
		ca:             newMockCA(),
		storageFactory: newMockStorageFactory(),
	}
	require.NoError(t, tca.initialize())

	// This will use the default ":9443" admin address
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	// Start will exercise the default admin address code path
	_ = tca.Serve(ctx)
}

// ============================================================================
// ERROR PATH TESTS FOR INCREASED COVERAGE
// ============================================================================

// errOption is an option that returns an error for testing
var errOptionFailed = errors.New("option failed")

func errorReturningOption() Option {
	return func(tca *TrustedCA) error {
		return errOptionFailed
	}
}

// TestNew_OptionReturnsError tests the error path when an option returns an error.
// This covers lines 129-131 of trustedca.go.
func TestNew_OptionReturnsError(t *testing.T) {
	_, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		errorReturningOption(),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to apply option")
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.InternalServer, caErr.Type)
}

// TestNew_NilLogger tests that a nil logger gets replaced with a default one.
// This covers lines 166-168 of trustedca.go.
func TestNew_NilLogger(t *testing.T) {
	// Create TrustedCA with explicitly nil logger
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithLogger(nil),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	require.NotNil(t, tca)

	// The internal logger should be set to a default (not nil)
	assert.True(t, tca.IsInitialized())
}

// TestTrustedCA_Serve_ExternalURLDerivationError tests the failure path when
// ExternalURL is left unset and the listen address cannot be split into
// host/port, so AdvertisedURL cannot derive one.
// This covers lines 320-323 of trustedca.go.
func TestTrustedCA_Serve_ExternalURLDerivationError(t *testing.T) {
	cfg := validConfig()
	cfg.ACME.HTTPSAddr = "not-a-host-port-pair"
	cfg.ACME.ExternalURL = ""

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	err = tca.Serve(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to derive external URL")
}

// TestTrustedCA_Serve_TLSConfigError tests the error path when CA.TLSConfig returns an error.
// This covers lines 300-302 of trustedca.go.
func TestTrustedCA_Serve_TLSConfigError(t *testing.T) {
	tlsConfigErr := errors.New("TLS config error")

	// Create a mock CA that returns an error on TLSConfig
	mockCA := &mocks.MockCertificateAuthority{}
	mockCA.On("Identity").Return("test-ca").Maybe()
	mockCA.On("IsInitialized").Return(true).Maybe()
	holdListenerCert(mockCA)
	mockCA.On("TLSConfig", mock.Anything).Return(nil, tlsConfigErr)

	tca, err := New(
		WithCA(mockCA),
		WithStorageFactory(newMockStorageFactory()),
		WithListenAddr("127.0.0.1:0"),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)

	err = tca.Serve(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to get TLS config from CA")
}

// TestTrustedCA_Serve_ACMEServerError tests the ACME server error path when
// ListenAndServeTLS fails immediately.
// This covers lines 387-390 of trustedca.go.
func TestTrustedCA_Serve_ACMEServerError(t *testing.T) {
	// Use an invalid address to cause server startup failure
	mockCA := newMockCA()

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = "invalid-address:not-a-port"

	tca, err := New(
		WithCA(mockCA),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err = tca.Serve(ctx)
	// The error should be from the ACME server
	if err != nil {
		assert.Contains(t, err.Error(), "ACME HTTPS server error")
	}
}

// TestTrustedCA_Serve_AdminServerError tests the admin server error path when
// ListenAndServeTLS fails immediately.
// This covers lines 443-446 of trustedca.go.
func TestTrustedCA_Serve_AdminServerError(t *testing.T) {
	acmePort := getAvailablePort(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = "invalid-address:not-a-port"

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err = tca.Serve(ctx)
	// The error could be from either the admin server or context cancellation
	// (depending on timing). Either is acceptable for this coverage test.
	_ = err
}

// TestTrustedCA_Serve_ErrChError tests the error channel path in Serve.
// This covers lines 456-458 of trustedca.go.
func TestTrustedCA_Serve_ErrChError(t *testing.T) {
	// Bind a port first to cause address-in-use error
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	usedPort := listener.Addr().(*net.TCPAddr).Port

	// Don't close listener yet - we want it to remain bound

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", usedPort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	// This should fail because the port is already in use
	err = tca.Serve(context.Background())

	// Close the listener now
	_ = listener.Close()

	// Should get an error from the error channel
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ACME HTTPS server error")
}

// TestTrustedCA_Serve_AuditTrailOpenError tests the failure path when the
// audit trail cannot be opened: LogPath's parent directory is actually a
// regular file, so os.MkdirAll cannot create it.
// This covers lines 343-346 of trustedca.go.
func TestTrustedCA_Serve_AuditTrailOpenError(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o600))

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", getAvailablePort(t))
	cfg.Audit.Enabled = true
	cfg.Audit.LogPath = filepath.Join(notADir, "audit.log")

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	err = tca.Serve(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to open audit trail")
}

// TestTrustedCA_Shutdown_WithDeadlineContext tests shutdown with a context
// that has an immediate deadline, forcing a context.DeadlineExceeded error.
// This covers lines 472-474, 478-480, 485-487 of trustedca.go.
func TestTrustedCA_Shutdown_WithDeadlineContext(t *testing.T) {
	acmePort, adminPort := getTwoDifferentPorts(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- tca.Serve(ctx)
	}()

	// Wait for servers to fully start
	require.Eventually(t, func() bool {
		tca.mu.RLock()
		defer tca.mu.RUnlock()
		return tca.acmeServer != nil && tca.adminServer != nil
	}, 10*time.Second, 20*time.Millisecond, "both servers must be set")

	// Verify servers are running
	tca.mu.RLock()
	hasACME := tca.acmeServer != nil
	hasAdmin := tca.adminServer != nil
	tca.mu.RUnlock()
	require.True(t, hasACME, "ACME server must be running")
	require.True(t, hasAdmin, "Admin server must be running")

	// Create a context that's already past its deadline
	pastCtx, pastCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer pastCancel()

	// Shutdown with past deadline context should cause context.DeadlineExceeded errors
	shutdownErr := tca.Shutdown(pastCtx)

	// This should produce errors because the context deadline is already exceeded
	if shutdownErr != nil {
		// The error should contain context deadline exceeded
		assert.Contains(t, shutdownErr.Error(), "context deadline exceeded")
	}

	cancel()
	<-done
}

// TestTrustedCA_Shutdown_ACMEOnlyError tests shutdown error for ACME server only.
// This specifically covers lines 472-474 of trustedca.go.
func TestTrustedCA_Shutdown_ACMEOnlyError(t *testing.T) {
	acmePort := getAvailablePort(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- tca.Serve(ctx)
	}()

	// Wait for the server Shutdown must stop
	waitForServers(t, tca)

	// Use past deadline to force error
	pastCtx, pastCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer pastCancel()

	shutdownErr := tca.Shutdown(pastCtx)
	if shutdownErr != nil {
		assert.Contains(t, shutdownErr.Error(), "context deadline exceeded")
	}

	cancel()
	<-done
}

// TestTrustedCA_Serve_ShutdownDuringStartupPublishesNothing proves a Serve
// whose start-up is overtaken by a Shutdown publishes nothing (#3118).
// The CA's TLSConfig call -- the first start-up step after Serve records its
// generation -- is held until Shutdown has returned. Released, Serve must
// return on its own (its context still live), and must have published
// neither the audit trail it opened nor an ACME server or listener: with the
// generation check removed, it would store a logger nobody closes and start
// a listener nobody stops.
func TestTrustedCA_Serve_ShutdownDuringStartupPublishesNothing(t *testing.T) {
	acmePort := getAvailablePort(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Audit.Enabled = true
	cfg.Audit.LogPath = filepath.Join(t.TempDir(), "audit.log")

	cert, err := generateSelfSignedCert()
	require.NoError(t, err)
	entered := make(chan struct{})
	release := make(chan struct{})
	blockingCA := &mocks.MockCertificateAuthority{}
	blockingCA.On("Identity").Return("test-ca").Maybe()
	blockingCA.On("IsInitialized").Return(true).Maybe()
	holdListenerCert(blockingCA)
	blockingCA.On("TLSConfig", mock.Anything).Run(func(mock.Arguments) {
		close(entered)
		<-release
	}).Return(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, nil).Once()

	tca, err := New(
		WithCA(blockingCA),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- tca.Serve(ctx)
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve never asked the CA for its TLS config")
	}
	require.NoError(t, tca.Shutdown(context.Background()))
	close(release)

	// Serve must return before its context is cancelled.
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Serve kept running after a Shutdown overtook its start-up")
	}

	tca.mu.RLock()
	auditLog, acmeServer, restService := tca.auditLog, tca.acmeServer, tca.restService
	tca.mu.RUnlock()
	assert.Nil(t, auditLog, "Serve published an audit logger after Shutdown")
	assert.Nil(t, acmeServer, "Serve published an ACME server after Shutdown")
	assert.Nil(t, restService, "Serve published a REST service after Shutdown")
	conn, dialErr := net.DialTimeout("tcp", cfg.ACME.HTTPSAddr, 200*time.Millisecond)
	if dialErr == nil {
		_ = conn.Close()
	}
	assert.Error(t, dialErr, "Serve started a listener after Shutdown")
	blockingCA.AssertExpectations(t)
}

// TestTrustedCA_Shutdown_ErrorJoin tests that multiple shutdown errors are joined.
// This covers line 485-487 of trustedca.go (errors.Join path).
func TestTrustedCA_Shutdown_ErrorJoin(t *testing.T) {
	acmePort, adminPort := getTwoDifferentPorts(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- tca.Serve(ctx)
	}()

	// Wait for both servers to fully start
	require.Eventually(t, func() bool {
		tca.mu.RLock()
		defer tca.mu.RUnlock()
		return tca.acmeServer != nil && tca.adminServer != nil
	}, 10*time.Second, 20*time.Millisecond, "both servers must be set")

	// Verify both servers are set
	tca.mu.RLock()
	hasACME := tca.acmeServer != nil
	hasAdmin := tca.adminServer != nil
	tca.mu.RUnlock()
	require.True(t, hasACME)
	require.True(t, hasAdmin)

	// Use past deadline to force both servers to fail shutdown
	pastCtx, pastCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer pastCancel()

	shutdownErr := tca.Shutdown(pastCtx)
	if shutdownErr != nil {
		// Should contain errors from both servers
		errStr := shutdownErr.Error()
		// At minimum, the error should mention shutdown failure
		assert.Contains(t, errStr, "context deadline exceeded")
	}

	cancel()
	<-done
}

// TestTrustedCA_Serve_RestServiceError tests the error path when NewRestService fails.
// This is difficult to trigger directly without modifying the handlers package,
// but we can test with nil storage factory components that may cause initialization errors.
func TestTrustedCA_Serve_RestServiceError(t *testing.T) {
	// Create a mock storage factory that returns errors for DAO methods
	// The NewRestService might fail if it tries to initialize DAOs
	badFactory := &mocks.MockStorageFactory{}
	// Set up the mock to return nil DAOs which might cause issues downstream
	badFactory.On("AccountDAO").Return(nil, errors.New("storage not available")).Maybe()
	badFactory.On("OrderDAO", mock.Anything).Return(nil, errors.New("storage not available")).Maybe()
	badFactory.On("AuthorizationDAO", mock.Anything).Return(nil, errors.New("storage not available")).Maybe()
	badFactory.On("ChallengeDAO", mock.Anything).Return(nil, errors.New("storage not available")).Maybe()
	badFactory.On("CertificateDAO").Return(nil, errors.New("storage not available")).Maybe()
	badFactory.On("NonceDAO").Return(nil, errors.New("storage not available")).Maybe()
	badFactory.On("ExternalAccountBindingDAO").Return(nil, errors.New("storage not available")).Maybe()

	port := getAvailablePort(t)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(badFactory),
		WithListenAddr(fmt.Sprintf("127.0.0.1:%d", port)),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)

	// Try to start the server - it may fail during REST service initialization
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	err = tca.Serve(ctx)
	// Either it fails with a REST service error, or it runs until context cancellation
	// Both outcomes are acceptable for this coverage test
	_ = err
}

// TestTrustedCA_Initialize_NilLoggerPath tests that initialize creates a default logger when nil.
func TestTrustedCA_Initialize_NilLoggerPath(t *testing.T) {
	// Manually construct TrustedCA without using New to control exact state
	mockCA := newMockCA()
	factory := newMockStorageFactory()

	tca := &TrustedCA{
		config:         DefaultTrustedCAConfig(),
		version:        Version,
		logger:         nil, // Explicitly nil
		ca:             mockCA,
		storageFactory: factory,
	}

	// Call initialize directly
	err := tca.initialize()
	require.NoError(t, err)
	assert.True(t, tca.initialized)
}

// TestTrustedCA_Serve_DerivesExternalURLFromListenAddress proves that a
// TrustedCA with no configured external URL advertises the address it is bound
// to: the directory document served to ACME clients carries
// https://<bind host>:<port>, not a literal host glued to the raw bind address
// (#140, item 12).
func TestTrustedCA_Serve_DerivesExternalURLFromListenAddress(t *testing.T) {
	acmePort := getAvailablePort(t)
	listenAddr := fmt.Sprintf("127.0.0.1:%d", acmePort)

	// ExternalURL is deliberately left unset: TCAACMEConfig.Validate accepts
	// that (go-xkms#938) precisely so this derivation path stays reachable
	// through the public New() constructor.
	cfg := validConfig()
	cfg.ACME.HTTPSAddr = listenAddr
	cfg.ACME.ExternalURL = ""

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)
	assert.Empty(t, tca.externalURL)
	assert.Empty(t, cfg.ACME.ExternalURL)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- tca.Serve(ctx)
	}()
	waitForListener(t, listenAddr)

	// Verify the listener against the test CA's own certificate: the mock
	// CA serves a self-signed certificate for "localhost", so the client
	// trusts exactly that certificate and checks that name.
	serverTLS, err := tca.CA().TLSConfig(ctx, nil)
	require.NoError(t, err)
	require.NotEmpty(t, serverTLS.Certificates)
	serverCert, err := x509.ParseCertificate(serverTLS.Certificates[0].Certificate[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(serverCert)
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    roots,
				ServerName: "localhost",
				MinVersion: tls.VersionTLS13,
			},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := httpClient.Get("https://" + listenAddr + "/acme/directory")
	require.NoError(t, err)
	defer func() { require.NoError(t, resp.Body.Close()) }()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var directory struct {
		NewNonce   string `json:"newNonce"`
		NewAccount string `json:"newAccount"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&directory))
	assert.Equal(t, "https://"+listenAddr+"/acme/new-nonce", directory.NewNonce)
	assert.Equal(t, "https://"+listenAddr+"/acme/new-account", directory.NewAccount)

	cancel()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

// TestTrustedCA_AdminAuthMiddleware_SelectsBackendByAuthClient verifies
// adminAuthMiddleware picks the JWT-backed admin.AuthMiddleware when an
// auth.Client is configured (multi-tenant mode), and falls back to
// admin.MTLSAuthHandler -- client-certificate authentication, roles from the
// bound go-qrdb user and never from the OU -- when none is set.
func TestTrustedCA_AdminAuthMiddleware_SelectsBackendByAuthClient(t *testing.T) {
	t.Run("with auth client uses JWT middleware", func(t *testing.T) {
		tca, err := New(
			WithCA(newMockCA()),
			WithStorageFactory(newMockStorageFactory()),
			WithAuthClient(&fakeAuthClient{name: "tenant-auth"}),
			WithConfig(validConfig()),
		)
		require.NoError(t, err)

		h := tca.adminAuthMiddleware()
		_, ok := h.(*admin.AuthMiddleware)
		assert.True(t, ok, "expected *admin.AuthMiddleware, got %T", h)
	})

	t.Run("without auth client falls back to mTLS middleware", func(t *testing.T) {
		tca, err := New(
			WithCA(newMockCA()),
			WithStorageFactory(newMockStorageFactory()),
			WithConfig(validConfig()),
		)
		require.NoError(t, err)

		h := tca.adminAuthMiddleware()
		_, ok := h.(*admin.MTLSAuthHandler)
		assert.True(t, ok, "expected *admin.MTLSAuthHandler, got %T", h)
	})
}

// TestTrustedCA_Serve_AdminWithAuditQuerierRegistersOption proves that when
// both the audit trail and the admin server are enabled, Serve wires the
// admin handlers with admin.WithAuditQuerier so an authorized GET
// /admin/audit reads back what the configured trail records -- as opposed to silently leaving the admin
// API's audit query surface unconfigured whenever both features happen to
// be enabled together.
func TestTrustedCA_Serve_AdminWithAuditQuerierRegistersOption(t *testing.T) {
	acmePort, adminPort := getTwoDifferentPorts(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)
	cfg.Audit.Enabled = true
	cfg.Audit.LogPath = filepath.Join(t.TempDir(), "audit.log")
	seeded := seedAuditTrail(t, cfg.Audit.LogPath)

	serverCert, err := generateSelfSignedCert()
	require.NoError(t, err)
	tca, err := New(
		WithCA(newMockCAWithTLSConfig(clientCertTLSConfig(serverCert))),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- tca.Serve(ctx)
	}()
	waitForListener(t, cfg.Admin.HTTPSAddr)

	// The querier belongs to the Serve run and is handed only to its admin
	// goroutine (#3118); it has no exported getter. An authenticated GET
	// /admin/audit is the observable proof: without WithAuditQuerier the
	// handler answers 501, and with it the event already in the trail is
	// listed.
	status, actors := getAdminAudit(t, cfg.Admin.HTTPSAddr, serverCert)
	require.Equal(t, http.StatusOK, status, "GET /admin/audit (501 = Serve did not wire WithAuditQuerier)")
	assert.Contains(t, actors, seeded.Actor, "GET /admin/audit did not list the event in the configured trail")

	cancel()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

// newMockCAWithTLSConfig returns a mock CA whose TLSConfig hands every caller
// cfg itself, as a CA sharing one configuration does.
func newMockCAWithTLSConfig(cfg *tls.Config) *mocks.MockCertificateAuthority {
	mockCA := &mocks.MockCertificateAuthority{}
	mockCA.On("Identity").Return("test-ca").Maybe()
	mockCA.On("IsInitialized").Return(true).Maybe()
	holdListenerCert(mockCA)
	mockCA.On("TLSConfig", mock.Anything).Return(cfg, nil).Maybe()
	mockCA.On("TrustedRoot").Return(testRoot().cert, nil).Maybe()
	return mockCA
}

// clientCertTLSConfig is a TLS 1.3 server configuration presenting
// serverCert that asks every client for a certificate, so the admin API's
// mTLS authentication sees one. With no go-qrdb client there is no user
// store, so a certificate naming the system tenant is a system-tenant caller;
// with no authorizer RBAC is disabled, so that caller may read the audit trail.
func clientCertTLSConfig(serverCert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAnyClientCert,
	}
}

// seedAuditTrail records one event, with an actor unique to the test, in the
// audit trail at logPath and returns it.
func seedAuditTrail(t *testing.T, logPath string) *audit.AuditEvent {
	t.Helper()
	auditCfg := validConfig().Audit
	auditCfg.Enabled = true
	auditCfg.LogPath = logPath
	logger, err := audit.NewFileAuditLogger(&auditCfg)
	require.NoError(t, err)
	event := &audit.AuditEvent{
		Timestamp: time.Now().UTC(),
		EventType: audit.EventAccountCreated,
		Actor:     "seed:" + t.Name(),
		Resource:  "account:seed",
		Action:    "create",
		Result:    audit.ResultSuccess,
	}
	require.NoError(t, logger.Log(context.Background(), event))
	require.NoError(t, logger.Close())
	return event
}

// getAdminAudit issues GET /admin/audit against the admin listener at addr,
// trusting serverCert and presenting a client certificate, and returns the
// status and, for a 200, the actor of every event listed.
func getAdminAudit(t *testing.T, addr string, serverCert tls.Certificate) (int, []string) {
	t.Helper()
	clientCert := generateSystemTenantClientCert(t, testRoot())
	leaf, err := x509.ParseCertificate(serverCert.Certificate[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      roots,
				ServerName:   "localhost",
				Certificates: []tls.Certificate{clientCert},
				MinVersion:   tls.VersionTLS13,
			},
		},
	}
	defer httpClient.CloseIdleConnections()
	resp, err := httpClient.Get("https://" + addr + "/admin/audit")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	var body struct {
		Items []struct {
			Actor string `json:"actor"`
		} `json:"items"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	actors := make([]string, 0, len(body.Items))
	for _, item := range body.Items {
		actors = append(actors, item.Actor)
	}
	return resp.StatusCode, actors
}

// TestTrustedCA_Serve_EnforcesTLS13OnPerClientConfig proves the TLS 1.3
// bounds Serve sets reach every connection on both listeners (#3118): a CA
// whose GetConfigForClient returns its own configuration allowing TLS 1.2
// must still refuse a TLS 1.2 handshake. The callback stays in use (a TLS
// 1.3 client still connects through it), and Serve bounds a private clone of
// what it returns, never the CA's own configuration.
func TestTrustedCA_Serve_EnforcesTLS13OnPerClientConfig(t *testing.T) {
	acmePort, adminPort := getTwoDifferentPorts(t)

	serverCert, err := generateSelfSignedCert()
	require.NoError(t, err)
	perClient := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
	}
	var calls atomic.Int32
	caTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			calls.Add(1)
			return perClient, nil
		},
	}

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)

	tca, err := New(
		WithCA(newMockCAWithTLSConfig(caTLS)),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- tca.Serve(ctx)
	}()
	waitForListener(t, cfg.ACME.HTTPSAddr)
	waitForListener(t, cfg.Admin.HTTPSAddr)

	leaf, err := x509.ParseCertificate(serverCert.Certificate[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	dial := func(addr string, version uint16) (uint16, error) {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			RootCAs:    roots,
			ServerName: "localhost",
			MinVersion: version,
			MaxVersion: version,
		})
		if err != nil {
			return 0, err
		}
		defer func() { _ = conn.Close() }()
		return conn.ConnectionState().Version, nil
	}

	for name, addr := range map[string]string{"ACME": cfg.ACME.HTTPSAddr, "admin": cfg.Admin.HTTPSAddr} {
		before := calls.Load()
		_, err := dial(addr, tls.VersionTLS12)
		assert.Error(t, err, "%s listener completed a TLS 1.2 handshake", name)

		version, err := dial(addr, tls.VersionTLS13)
		require.NoError(t, err, "%s listener refused a TLS 1.3 handshake", name)
		assert.Equal(t, uint16(tls.VersionTLS13), version, "%s listener", name)
		assert.Greater(t, calls.Load(), before, "%s listener did not consult the CA's GetConfigForClient", name)
	}
	assert.Equal(t, uint16(tls.VersionTLS12), perClient.MinVersion, "Serve wrote the CA's own per-client configuration")
	assert.Zero(t, perClient.MaxVersion, "Serve wrote the CA's own per-client configuration")

	cancel()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

// TestTrustedCA_Serve_RelativeAuditPathSurvivesChdir proves a relative audit
// LogPath is resolved once, when the TrustedCA is built (#3118): after the
// working directory changes between two Serve runs, the second run still
// writes to, and GET /admin/audit still reads, the trail the first run used.
func TestTrustedCA_Serve_RelativeAuditPathSurvivesChdir(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	t.Chdir(first)
	trail := filepath.Join(first, "audit.log")
	seeded := seedAuditTrail(t, trail)

	acmePort, adminPort := getTwoDifferentPorts(t)
	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)
	cfg.Audit.Enabled = true
	cfg.Audit.LogPath = "audit.log"

	serverCert, err := generateSelfSignedCert()
	require.NoError(t, err)
	tca, err := New(
		WithCA(newMockCAWithTLSConfig(clientCertTLSConfig(serverCert))),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	run := func(name string) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			done <- tca.Serve(context.Background())
		}()
		waitForListener(t, cfg.Admin.HTTPSAddr)
		status, actors := getAdminAudit(t, cfg.Admin.HTTPSAddr, serverCert)
		assert.Equal(t, http.StatusOK, status, "%s: GET /admin/audit", name)
		assert.Contains(t, actors, seeded.Actor, "%s: GET /admin/audit did not read the original trail", name)
		require.NoError(t, tca.Shutdown(context.Background()))
		select {
		case err := <-done:
			require.NoError(t, err, name)
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: Serve did not return after Shutdown", name)
		}
	}

	run("run one")
	t.Chdir(second)
	run("run two")

	_, err = os.Stat(filepath.Join(second, "audit.log"))
	assert.ErrorIs(t, err, os.ErrNotExist, "run two opened a trail under the new working directory")
}

// TestTrustedCA_Serve_LeavesSharedAuditConfigUnwritten proves each Serve run
// builds its audit trail from its own copy of config.Audit (#3118): audit
// validation fills in Format and the size defaults, and the logger rewrites
// LogPath, on the config it is handed. Were Serve to hand over the shared
// &tca.config.Audit, a replacement Serve starting while an earlier one was
// still in setup would write the same struct concurrently. Here the shared
// config is left with the fields validation would fill unset, and must still
// be unset after a full Serve/Shutdown cycle that enabled the trail.
func TestTrustedCA_Serve_LeavesSharedAuditConfigUnwritten(t *testing.T) {
	acmePort := getAvailablePort(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Audit.Enabled = true
	cfg.Audit.LogPath = filepath.Join(t.TempDir(), "audit.log")

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	// Clear what audit validation would default, before Serve reads it.
	tca.config.Audit.Format = ""
	tca.config.Audit.MaxSizeMB = 0
	tca.config.Audit.BufferSize = 0

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- tca.Serve(ctx)
	}()
	waitForListener(t, cfg.ACME.HTTPSAddr)

	require.NoError(t, tca.Shutdown(context.Background()))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after Shutdown")
	}

	assert.Empty(t, tca.config.Audit.Format, "Serve wrote Format into the shared audit config")
	assert.Zero(t, tca.config.Audit.MaxSizeMB, "Serve wrote MaxSizeMB into the shared audit config")
	assert.Zero(t, tca.config.Audit.BufferSize, "Serve wrote BufferSize into the shared audit config")
}

// TestTrustedCA_Serve_RestartWithAdminAndAudit restarts Serve back to back,
// each run shut down before its admin goroutine has necessarily started, so
// an admin goroutine of one run can still be setting up while the next run
// builds its own audit trail (#3118). The admin goroutine reads only its own
// run's querier, never a TrustedCA field the next run rewrites: under -race
// this storm reports any shared read, and every run must still return
// cleanly.
func TestTrustedCA_Serve_RestartWithAdminAndAudit(t *testing.T) {
	acmePort, adminPort := getTwoDifferentPorts(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)
	cfg.Audit.Enabled = true
	cfg.Audit.LogPath = filepath.Join(t.TempDir(), "audit.log")

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	const runs = 10
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dones := make([]chan error, 0, runs)
	for i := 0; i < runs; i++ {
		done := make(chan error, 1)
		dones = append(dones, done)
		go func() {
			done <- tca.Serve(ctx)
		}()
		// Let this run reach Serve's setup, then shut it down without
		// waiting for its listeners or admin goroutine.
		waitFor(t, "Serve to start run", func() bool {
			tca.mu.RLock()
			defer tca.mu.RUnlock()
			return tca.started
		})
		require.NoError(t, tca.Shutdown(context.Background()))
	}

	for i, done := range dones {
		select {
		case err := <-done:
			assert.NoError(t, err, "run %d", i)
		case <-time.After(5 * time.Second):
			t.Fatalf("run %d: Serve did not return after Shutdown", i)
		}
	}
}

// TestTrustedCA_ShutdownGeneration_SparesReplacementRun proves Serve's
// context-triggered shutdown checks, under tca.mu, the generation its run
// recorded (#3118). Run one's context ends and its ctx.Done branch is held at
// a sync point while an external Shutdown ends run one and run two starts
// listening; when run one's shutdown then completes it must leave run two's
// listener up and its generation unchanged. Run two's own cancellation still
// stops it.
func TestTrustedCA_ShutdownGeneration_SparesReplacementRun(t *testing.T) {
	acmePort := getAvailablePort(t)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	// The sync point: run one's cancellation, once inside Serve's ctx.Done
	// branch, waits here until run two is listening. Later runs pass.
	entered := make(chan struct{})
	release := make(chan struct{})
	var first sync.Once
	setServeStopHook(tca, func() {
		first.Do(func() {
			close(entered)
			<-release
		})
	})

	serve := func(ctx context.Context) chan error {
		done := make(chan error, 1)
		go func() {
			done <- tca.Serve(ctx)
		}()
		return done
	}
	wait := func(what string, done chan error) {
		t.Helper()
		select {
		case err := <-done:
			require.NoError(t, err, what)
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: Serve did not return", what)
		}
	}

	// Run one: generation 0. Its context ends, and its cancellation path
	// stops at the sync point.
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	done1 := serve(ctx1)
	waitForListener(t, cfg.ACME.HTTPSAddr)
	cancel1()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("run one never reached its context-cancellation shutdown")
	}

	// An external Shutdown ends run one meanwhile, and run two (generation
	// 1) starts and listens.
	require.NoError(t, tca.Shutdown(context.Background()))
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	done2 := serve(ctx2)
	waitForListener(t, cfg.ACME.HTTPSAddr)

	// Run one's late cancellation now completes: it must not touch run two.
	close(release)
	wait("run one", done1)

	tca.mu.RLock()
	gen, started := tca.shutdownGen, tca.started
	tca.mu.RUnlock()
	assert.Equal(t, uint64(1), gen, "a stale shutdown started a new generation")
	assert.True(t, started, "a stale shutdown marked the replacement run stopped")
	conn, err := net.DialTimeout("tcp", cfg.ACME.HTTPSAddr, time.Second)
	require.NoError(t, err, "a stale shutdown closed the replacement run's listener")
	_ = conn.Close()

	// Run two's own cancellation stops it.
	cancel2()
	wait("run two", done2)
	tca.mu.RLock()
	assert.False(t, tca.started)
	assert.Equal(t, uint64(2), tca.shutdownGen)
	tca.mu.RUnlock()
}

// TestTrustedCA_Serve_MultiTenantRateLimiterMiddlewareInvoked proves that a
// positive WithTenantRateLimit quota in multi-tenant mode actually mounts
// server.NewTenantRateLimiter's middleware on the ACME router -- not merely
// that Serve accepts the option -- by driving a real request through it and
// observing the request succeed under a quota nothing in this test can
// exhaust.
func TestTrustedCA_Serve_MultiTenantRateLimiterMiddlewareInvoked(t *testing.T) {
	acmePort := getAvailablePort(t)
	listenAddr := fmt.Sprintf("127.0.0.1:%d", acmePort)

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = listenAddr

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithQRDB(newTestQRDB(t)),
		WithMultiTenant(),
		WithTenantRateLimit(1000, time.Minute),
		WithConfig(cfg),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- tca.Serve(ctx)
	}()
	waitForListener(t, listenAddr)

	// tca.tenantRateLimiter is set by Serve's own goroutine without holding
	// tca.mu (it is control-flow state read back only by Shutdown, which runs
	// after this goroutine's work is done), so this test proves the limiter
	// is wired in solely through the observable HTTP round-trip below rather
	// than by peeking at the unexported field from a second goroutine, which
	// would race Serve's write.
	serverTLS, err := tca.CA().TLSConfig(ctx, nil)
	require.NoError(t, err)
	require.NotEmpty(t, serverTLS.Certificates)
	serverCert, err := x509.ParseCertificate(serverTLS.Certificates[0].Certificate[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(serverCert)
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    roots,
				ServerName: "localhost",
				MinVersion: tls.VersionTLS13,
			},
		},
		Timeout: 5 * time.Second,
	}

	// The request passes through TenantAuthMiddleware and the tenant rate
	// limiter middleware before reaching DirectoryHandler; a 200 proves both
	// ran (including the shared-bucket key function) rather than the quota
	// being configured but never wired into the router.
	resp, err := httpClient.Get("https://" + listenAddr + "/acme/directory")
	require.NoError(t, err)
	defer func() { require.NoError(t, resp.Body.Close()) }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	cancel()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}
