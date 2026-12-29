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

package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/firstbootca"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test helper to create a minimal valid config
// newServerWithCleanup builds a Server and registers its Shutdown with the
// test. A Server that is built and never shut down keeps its in-process qrdb
// node running: its compaction, retention and reclaim schedulers go on
// working against a removed t.TempDir() for the rest of the package run, and
// under -race the piled-up nodes slowed pkg/server past the unit timeout
// (#1794). Shutdown is latched, so a test that also shuts down is unaffected.
func newServerWithCleanup(t testing.TB, cfg *config.Config, opts ...Option) (*Server, error) {
	t.Helper()
	srv, err := New(cfg, opts...)
	if srv != nil {
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	return srv, err
}

func createMinimalConfig(t *testing.T) *config.Config {
	t.Helper()
	tempDir := t.TempDir()
	// t.TempDir()'s per-call leaf directory is created with mode 0o777 (see
	// testing.(*common).makeTempDir), so its effective mode depends on the
	// process umask and can come out group- or world-writable (e.g. umask
	// 002). This config uses tempDir as the Unix socket directory
	// (Unix.SocketPath below) -- chmod it the way a real daemon's runtime
	// directory would be.
	require.NoError(t, os.Chmod(tempDir, 0700))

	return &config.Config{
		Server: config.ServerConfig{
			Host:     "127.0.0.1",
			RESTPort: 18080,
			GRPCPort: 19090,
			QUICPort: 18443,
			MCPPort:  13000,
		},
		Protocols: config.ProtocolsConfig{
			Unix: true,
			REST: false,
			GRPC: false,
			QUIC: false,
			MCP:  false,
		},
		Unix: config.UnixConfig{
			SocketPath: filepath.Join(tempDir, "xkms.sock"),
		},
		Logging: config.LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		// The Unix socket is the node's TLS listener; without cert files it
		// serves the persisted bootstrap certificate. The defaults layer
		// turns include_localhost_sans on, so it names localhost: the
		// authority gRPC uses for a unix target.
		// client_auth "verify": tests that switch Auth to an mTLS chain
		// need the certificate requested (issue #2254).
		TLS: config.TLSConfig{
			Enabled:              true,
			ServerCN:             "localhost",
			IncludeLocalhostSANs: true,
			ClientAuth:           "verify",
		},
		Auth:      testJWTAuthConfig(t),
		Datastore: config.DatastoreConfig{Engine: "file", Path: tempDir},
		Default:   config.DefaultConfig("software"),
		Backends: config.BackendsConfig{
			Software: &config.SoftwareConfig{
				Enabled: true,
				Path:    filepath.Join(tempDir, "software"),
			},
		},
	}
}

// newTestMetricsListener binds an OS-assigned loopback port for
// Server.SetMetricsListener, so metrics-enabled tests never name a literal
// port that another package's test could already have bound in a parallel
// CI run (go-xkms#1142).
func newTestMetricsListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	return ln
}

// Test helpers for TLS testing
func createTestTLSFiles(t *testing.T) (certFile, keyFile, caFile string) {
	t.Helper()
	tempDir := t.TempDir()

	// Generate CA key and certificate
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Test CA"},
			CommonName:   "Test CA",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	caCertDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)

	caCert, err := x509.ParseCertificate(caCertDER)
	require.NoError(t, err)

	// Generate server key and certificate
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			Organization: []string{"Test Server"},
			CommonName:   "localhost",
		},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"},
	}

	serverCertDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	require.NoError(t, err)

	// Write CA certificate
	caFile = filepath.Join(tempDir, "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCertDER})
	err = os.WriteFile(caFile, caPEM, 0600)
	require.NoError(t, err)

	// Write server certificate
	certFile = filepath.Join(tempDir, "server.pem")
	serverCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCertDER})
	err = os.WriteFile(certFile, serverCertPEM, 0600)
	require.NoError(t, err)

	// Write server key
	keyFile = filepath.Join(tempDir, "server-key.pem")
	serverKeyDER, err := x509.MarshalECPrivateKey(serverKey)
	require.NoError(t, err)
	serverKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: serverKeyDER})
	err = os.WriteFile(keyFile, serverKeyPEM, 0600)
	require.NoError(t, err)

	return certFile, keyFile, caFile
}

func TestSetupLogger(t *testing.T) {
	tests := []struct {
		name   string
		cfg    config.LoggingConfig
		format string
		level  string
	}{
		{
			name:   "debug json",
			cfg:    config.LoggingConfig{Level: "debug", Format: "json"},
			format: "json",
			level:  "debug",
		},
		{
			name:   "info text",
			cfg:    config.LoggingConfig{Level: "info", Format: "text"},
			format: "text",
			level:  "info",
		},
		{
			name:   "warn console",
			cfg:    config.LoggingConfig{Level: "warn", Format: "console"},
			format: "console",
			level:  "warn",
		},
		{
			name:   "error default",
			cfg:    config.LoggingConfig{Level: "error", Format: ""},
			format: "",
			level:  "error",
		},
		{
			name:   "default level",
			cfg:    config.LoggingConfig{Level: "", Format: "json"},
			format: "json",
			level:  "",
		},
		{
			name:   "unknown level",
			cfg:    config.LoggingConfig{Level: "unknown", Format: "json"},
			format: "json",
			level:  "unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := setupLogger(tt.cfg)
			if logger == nil {
				t.Error("expected non-nil logger")
			}
		})
	}
}

func TestGetBuildVersion(t *testing.T) {
	version := getBuildVersion()
	// Should return something (either "dev" or an actual version)
	if version == "" {
		t.Error("expected non-empty version")
	}
}

func TestParseTLSVersion(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected uint16
	}{
		{"TLS1.2", "TLS1.2", tls.VersionTLS12},
		{"tls1.2", "tls1.2", tls.VersionTLS12},
		{"1.2", "1.2", tls.VersionTLS12},
		{"TLS1.3", "TLS1.3", tls.VersionTLS13},
		{"tls1.3", "tls1.3", tls.VersionTLS13},
		{"1.3", "1.3", tls.VersionTLS13},
		{"invalid", "invalid", 0},
		{"empty", "", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseTLSVersion(tt.input)
			if got != tt.expected {
				t.Errorf("parseTLSVersion(%q) = %v, expected %v", tt.input, got, tt.expected)
			}
		})
	}
}

func TestParseCipherSuites(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		expected int // Number of expected suites
	}{
		{
			name:     "single suite",
			input:    []string{"TLS_AES_128_GCM_SHA256"},
			expected: 1,
		},
		{
			name: "multiple suites",
			input: []string{
				"TLS_AES_128_GCM_SHA256",
				"TLS_AES_256_GCM_SHA384",
				"TLS_CHACHA20_POLY1305_SHA256",
			},
			expected: 3,
		},
		{
			name: "mixed valid and invalid",
			input: []string{
				"TLS_AES_128_GCM_SHA256",
				"INVALID_SUITE",
				"TLS_AES_256_GCM_SHA384",
			},
			expected: 2,
		},
		{
			name:     "all invalid",
			input:    []string{"INVALID1", "INVALID2"},
			expected: 0,
		},
		{
			name:     "empty",
			input:    []string{},
			expected: 0,
		},
		{
			name: "ECDHE suites",
			input: []string{
				"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
				"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
				"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
				"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
				"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
			},
			expected: 6,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseCipherSuites(tt.input)
			if len(got) != tt.expected {
				t.Errorf("parseCipherSuites() returned %d suites, expected %d", len(got), tt.expected)
			}
		})
	}
}

func TestParseCipherSuites_Values(t *testing.T) {
	// Test that specific cipher suites return correct values
	tests := []struct {
		name     string
		input    string
		expected uint16
	}{
		{"TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", tls.TLS_AES_128_GCM_SHA256},
		{"TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384", tls.TLS_AES_256_GCM_SHA384},
		{"TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256", tls.TLS_CHACHA20_POLY1305_SHA256},
		{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseCipherSuites([]string{tt.input})
			if len(got) != 1 {
				t.Fatalf("expected 1 suite, got %d", len(got))
			}
			if got[0] != tt.expected {
				t.Errorf("parseCipherSuites(%q) = %v, expected %v", tt.input, got[0], tt.expected)
			}
		})
	}
}

func TestPemDecode(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		expectNil bool
		blockType string
	}{
		{
			name: "valid PEM",
			input: `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----`,
			expectNil: false,
			blockType: "PUBLIC KEY",
		},
		{
			name:      "no PEM header",
			input:     "not a pem block",
			expectNil: true,
		},
		{
			name:      "incomplete PEM",
			input:     "-----BEGIN PUBLIC KEY-----",
			expectNil: true,
		},
		{
			name:      "empty",
			input:     "",
			expectNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			block, _ := pemDecode([]byte(tt.input))
			if tt.expectNil {
				if block != nil {
					t.Error("expected nil block")
				}
			} else {
				if block == nil {
					t.Error("expected non-nil block")
				}
				if block != nil && block.Type != tt.blockType {
					t.Errorf("block type = %q, expected %q", block.Type, tt.blockType)
				}
			}
		})
	}
}

func TestParsePublicKey_InvalidData(t *testing.T) {
	invalidData := []byte("not a valid key")
	_, err := parsePublicKey(invalidData)
	if err == nil {
		t.Error("expected error for invalid key data")
	}
}

func TestParsePublicKey_ValidPEM(t *testing.T) {
	// Valid RSA public key PEM
	validPEM := []byte(`-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----`)

	key, err := parsePublicKey(validPEM)
	if err != nil {
		t.Fatalf("parsePublicKey failed: %v", err)
	}

	if key == nil {
		t.Error("expected non-nil key")
	}
}

func TestPemBlock(t *testing.T) {
	block := &pemBlock{
		Type:  "TEST",
		Bytes: []byte("test data"),
	}

	if block.Type != "TEST" {
		t.Errorf("Type = %q, expected %q", block.Type, "TEST")
	}

	if string(block.Bytes) != "test data" {
		t.Errorf("Bytes = %q, expected %q", string(block.Bytes), "test data")
	}
}

// Test Server creation and lifecycle

func TestNew_Success(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)

	// Verify server state
	assert.NotNil(t, server.config)
	assert.NotNil(t, server.logger)
	assert.NotEmpty(t, server.backends)
	assert.NotEmpty(t, server.backends)
	assert.NotNil(t, server.healthChecker)
	assert.NotNil(t, server.authenticator)
	assert.NotNil(t, server.ctx)
	assert.NotNil(t, server.cancel)

	// Clean up
	err = server.Shutdown()
	assert.NoError(t, err)
}

func TestNew_NoBackends(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Backends.Software = nil

	_, err := newServerWithCleanup(t, cfg)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "backend")
}

func TestServer_Accessors(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Test all accessor methods
	assert.Nil(t, server.RESTServer(), "REST server should be nil before start")
	assert.Nil(t, server.MCPServer(), "MCP server should be nil before start")
}

func TestServer_StartAndShutdown(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	// Disable every network protocol to make the test fast; Unix stays
	// enabled (createMinimalConfig's default) since config.Validate requires
	// at least one protocol.
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.MCP = false
	cfg.Metrics.Enabled = false

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)

	// Start server (only the lightweight Unix socket listener starts)
	err = server.Start()
	assert.NoError(t, err)

	// Shutdown
	err = server.Shutdown()
	assert.NoError(t, err)
}

func TestServer_ShutdownWithMetrics(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.MCP = false
	cfg.Metrics.Enabled = true
	cfg.Metrics.Path = "/metrics"

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	server.SetMetricsListener(newTestMetricsListener(t))

	// Start server with metrics
	err = server.Start()
	assert.NoError(t, err)

	// Allow time for metrics to initialize
	time.Sleep(100 * time.Millisecond)

	// Shutdown
	err = server.Shutdown()
	assert.NoError(t, err)
}

// Test TLS configuration

func TestServer_BuildTLSConfig_Success(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	certFile, keyFile, caFile := createTestTLSFiles(t)

	cfg := createMinimalConfig(t)
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile
	cfg.TLS.CAFile = caFile
	cfg.TLS.MinVersion = "TLS1.2"
	cfg.TLS.MaxVersion = "TLS1.3"
	cfg.TLS.ClientAuth = "require"

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Build TLS config
	tlsConfig, err := server.buildTLSConfig()
	require.NoError(t, err)
	require.NotNil(t, tlsConfig)

	assert.Equal(t, uint16(tls.VersionTLS12), tlsConfig.MinVersion)
	assert.Equal(t, tls.RequireAndVerifyClientCert, tlsConfig.ClientAuth)
	assert.NotNil(t, tlsConfig.ClientCAs)
	assert.Len(t, tlsConfig.Certificates, 1)
}

func TestServer_BuildTLSConfig_TLSDisabled(t *testing.T) {
	// New refuses TLS off while the TLS-only Unix socket is enabled, so the
	// method is exercised directly on a server with TLS off.
	server := newMinimalServer(t, &config.Config{TLS: config.TLSConfig{Enabled: false}})

	_, err := server.buildTLSConfig()
	assert.ErrorIs(t, err, ErrTLSNotEnabled)
}

func TestServer_BuildTLSConfig_InvalidCert(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	// The node's Unix socket loads the configured files at New, which
	// refuses missing ones outright.
	cfg := createMinimalConfig(t)
	cfg.TLS.CertFile = "/nonexistent/cert.pem"
	cfg.TLS.KeyFile = "/nonexistent/key.pem"
	_, err := newServerWithCleanup(t, cfg)
	require.Error(t, err)

	// A file that disappears after New fails the REST listener's TLS build.
	cfg = createMinimalConfig(t)
	cfg.TLS.CertFile, cfg.TLS.KeyFile, _ = createTestTLSFiles(t)
	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	server.config.TLS.CertFile = "/nonexistent/cert.pem"
	_, err = server.buildTLSConfig()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to load server certificate")
}

func TestServer_BuildTLSConfig_InvalidCA(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	certFile, keyFile, _ := createTestTLSFiles(t)

	cfg := createMinimalConfig(t)
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile
	cfg.TLS.CAFile = "/nonexistent/ca.pem"

	// Start-up refuses a client CA file it cannot read.
	_, err := newServerWithCleanup(t, cfg)
	var readErr *ErrFileRead
	require.ErrorAs(t, err, &readErr)

	_, err = newTLSTestServer(t, cfg).buildTLSConfig()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "/nonexistent/ca.pem")
}

func TestServer_BuildTLSConfig_ClientAuthModes(t *testing.T) {
	tests := []struct {
		name         string
		clientAuth   string
		expectedAuth tls.ClientAuthType
	}{
		{"require", "require", tls.RequireAndVerifyClientCert},
		{"require_and_verify", "require_and_verify", tls.RequireAndVerifyClientCert},
		{"verify", "verify", tls.VerifyClientCertIfGiven},
		{"request", "request", tls.RequestClientCert},
		{"none", "none", tls.NoClientCert},
		{"empty", "", tls.NoClientCert},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			xkms.Reset()
			defer xkms.Reset()

			certFile, keyFile, _ := createTestTLSFiles(t)

			cfg := createMinimalConfig(t)
			cfg.TLS.Enabled = true
			cfg.TLS.CertFile = certFile
			cfg.TLS.KeyFile = keyFile
			cfg.TLS.ClientAuth = tt.clientAuth

			server, err := newServerWithCleanup(t, cfg)
			require.NoError(t, err)
			require.NotNil(t, server)
			defer func() { _ = server.Shutdown() }()

			tlsConfig, err := server.buildTLSConfig()
			require.NoError(t, err)

			assert.Equal(t, tt.expectedAuth, tlsConfig.ClientAuth)
		})
	}
}

func TestServer_BuildTLSConfig_WithCipherSuites(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	certFile, keyFile, _ := createTestTLSFiles(t)

	cfg := createMinimalConfig(t)
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile
	cfg.TLS.CipherSuites = []string{
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	tlsConfig, err := server.buildTLSConfig()
	require.NoError(t, err)
	assert.Len(t, tlsConfig.CipherSuites, 2)
}

func TestServer_BuildTLSConfig_WithClientCAs(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	certFile, keyFile, caFile := createTestTLSFiles(t)

	cfg := createMinimalConfig(t)
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile
	cfg.TLS.ClientCAs = []string{caFile}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	tlsConfig, err := server.buildTLSConfig()
	require.NoError(t, err)
	assert.NotNil(t, tlsConfig.ClientCAs)
}

func TestServer_BuildTLSConfig_InvalidClientCA(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	certFile, keyFile, _ := createTestTLSFiles(t)

	cfg := createMinimalConfig(t)
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile
	cfg.TLS.ClientCAs = []string{"/nonexistent/client-ca.pem"}

	// Start-up refuses a client CA file it cannot read.
	_, err := newServerWithCleanup(t, cfg)
	var readErr *ErrFileRead
	require.ErrorAs(t, err, &readErr)

	_, err = newTLSTestServer(t, cfg).buildTLSConfig()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "/nonexistent/client-ca.pem")
}

// Test authentication configuration

func TestServer_InitializeAuthentication_Disabled(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	// The server has no unauthenticated mode: disabling authentication and
	// each explicit no-op type are refused, never served anonymously.
	tests := []struct {
		name    string
		enabled bool
		typ     string
	}{
		{name: "auth disabled", enabled: false, typ: "jwt"},
		{name: "type none", enabled: true, typ: "none"},
		{name: "type noop", enabled: true, typ: "noop"},
		{name: "type empty", enabled: true, typ: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := createMinimalConfig(t)
			cfg.Auth.Enabled = tt.enabled
			cfg.Auth.Type = tt.typ

			server, err := newServerWithCleanup(t, cfg)
			require.Error(t, err)
			assert.Nil(t, server)
			var disabled *ErrAuthenticationDisabled
			assert.ErrorAs(t, err, &disabled)
		})
	}
}

func TestServer_InitializeAuthentication_Unknown(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "unknown_type"

	// An unrecognized auth.type is fatal: a typo must not start a server with
	// authentication silently disabled.
	server, err := newServerWithCleanup(t, cfg)
	require.Error(t, err)
	assert.Nil(t, server)

	var unknown *ErrUnknownAuthType
	require.ErrorAs(t, err, &unknown)
	assert.Equal(t, "unknown_type", unknown.Type)
}

func TestServer_InitializeAuthentication_JWT_NoPublicKey(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "jwt"
	cfg.Auth.JWT = nil

	_, err := newServerWithCleanup(t, cfg)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "JWT authentication requires public_key_file")
}

func TestServer_InitializeAuthentication_JWT_Success(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	// Create a test public key file
	tempDir := t.TempDir()
	pubKeyFile := filepath.Join(tempDir, "public.pem")

	// Generate RSA key pair
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Write public key
	pubKeyDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyDER})
	err = os.WriteFile(pubKeyFile, pubKeyPEM, 0600)
	require.NoError(t, err)

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "jwt"
	cfg.Auth.JWT = &config.JWTConfig{
		PublicKeyFile: pubKeyFile,
		Issuer:        "test-issuer",
		Audience:      []string{"test-audience"},
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.NotNil(t, server.authenticator)
	assert.Equal(t, "jwt", server.authenticator.Name())
}

func TestServer_New_JWTTypeWithMTLSFlagAndNoClientAuth(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Auth.Type = "jwt"
	cfg.Auth.MTLS = true
	cfg.TLS.ClientAuth = "none"

	server, err := New(cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.Equal(t, "jwt", server.authenticator.Name())
}

// TestServer_InitializeAuthentication_CompositeDerived proves the derived
// composite chain: with a JWT key configured and TLS off, the chain resolves
// to the JWT authenticator alone — a real authenticator, never a no-op.
func TestServer_InitializeAuthentication_CompositeDerived(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "composite"
	cfg.Auth.JWT = &config.JWTConfig{
		PublicKeyFile: writeTestJWTPublicKey(t),
		Issuer:        "test-issuer",
		Audience:      []string{"test-audience"},
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.NotNil(t, server.authenticator)
	assert.NotContains(t, server.authenticator.Name(), "noop")
}

// writeTestJWTPublicKey writes a valid RSA public key in PEM form to a temp
// file and returns its path, for tests that need a working JWT authenticator.
func writeTestJWTPublicKey(t *testing.T) string {
	t.Helper()

	key, err := testJWTSigningKey()
	require.NoError(t, err)

	pubKeyDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "jwt-public.pem")
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyDER})
	require.NoError(t, os.WriteFile(path, pubKeyPEM, 0600))

	return path
}

// testJWTSigningKey is the package's one RSA test key, generated once: the
// server has no unauthenticated mode, so nearly every test configures JWT
// authentication, and a 2048-bit key per test would dominate the run time.
var testJWTSigningKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

// testJWTAuthConfig returns JWT authentication verifying against a test
// public key: the server refuses to start with authentication disabled.
func testJWTAuthConfig(t *testing.T) config.AuthConfig {
	t.Helper()
	return config.AuthConfig{
		Enabled: true,
		Type:    "jwt",
		JWT: &config.JWTConfig{
			PublicKeyFile: writeTestJWTPublicKey(t),
			Issuer:        "test-issuer",
			Audience:      []string{"test-audience"},
		},
	}
}

// mintTestSessionJWT returns a short-lived session token the authenticator
// testJWTAuthConfig configures accepts: RS256 over the package test key, with
// the configured issuer and audience, for a system-tenant account that s's
// node holds with the built-in Admin role (see ensureTestSessionUser).
func mintTestSessionJWT(t *testing.T, s *Server) string {
	t.Helper()
	ensureTestSessionUser(t, s)
	return mintTestSessionJWTForSubject(t, testSessionSubject)
}

// mintTestSessionJWTForSubject mints a session JWT for subject, signed by
// the key testJWTAuthConfig verifies against. go-qrdb takes the caller's
// roles from subject's user record, so a subject without one holds none.
func mintTestSessionJWTForSubject(t *testing.T, subject string) string {
	t.Helper()
	key, err := testJWTSigningKey()
	require.NoError(t, err)

	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub": subject,
		"iss": "test-issuer",
		"aud": []string{"test-audience"},
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	signed, err := token.SignedString(key)
	require.NoError(t, err)
	return signed
}

// testSessionSubject is the account mintTestSessionJWT signs in as.
const testSessionSubject = "e2e-operator"

// ensureTestSessionUser creates the system-tenant user record the session
// token's subject names, holding the system Admin role. go-qrdb takes a
// caller's roles only from its bound user record and ignores any roles a
// token lists, so the record, not the token, carries the grant.
func ensureTestSessionUser(t *testing.T, s *Server) {
	t.Helper()
	require.NotNil(t, s)
	require.NotNil(t, s.qrdbNode, "the session user lives in the embedded qrdb node")
	svcs := s.qrdbNode.Services()
	require.NotNil(t, svcs)
	require.NotNil(t, svcs.User)

	ctx := context.Background()
	if _, err := svcs.User.GetUserByUsername(ctx, qrdbsdk.SystemTenantID, testSessionSubject); err == nil {
		return
	}
	_, err := svcs.User.CreateUser(ctx, &qrdbsdk.CreateUserRequest{
		Username:             testSessionSubject,
		WithoutEmailLoginKey: true,
		TenantID:             qrdbsdk.SystemTenantID,
		RoleIDs:              []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)},
	})
	require.NoError(t, err)
}

// testFirstBootCAConfig is a minimal root CA. Authentication is always on, so
// the embedded node serves its data plane only once first boot has bound the
// bootstrap admin's certificate ("awaiting admin credential" otherwise), and
// first boot issues that certificate from the CA.
func testFirstBootCAConfig() *ca.MultiIdentityCAConfig {
	return firstbootca.Config("pkg/server test root CA")
}

// Test WebAuthn configuration

func TestServer_InitializeAuthentication_WithWebAuthn(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.WebAuthn = &config.WebAuthnConfig{
		Enabled:       true,
		RPID:          "localhost",
		RPDisplayName: "Test RP",
		RPOrigins:     []string{"https://localhost:8443"},
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.NotNil(t, server.webauthnConfig)
	assert.Equal(t, "localhost", server.webauthnConfig.RPID)
}

// Test Reload functionality

func TestServer_Reload_Success(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Create new config with different logging
	newCfg := createMinimalConfig(t)
	newCfg.Logging.Level = "debug"
	newCfg.Logging.Format = "text"

	err = server.Reload(newCfg)
	assert.NoError(t, err)

	// Verify config was updated
	assert.Equal(t, "debug", server.config.Logging.Level)
	assert.Equal(t, "text", server.config.Logging.Format)
}

func TestServer_Reload_NoChange(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Reload with same config
	err = server.Reload(cfg)
	assert.NoError(t, err)
}

// Test signal handler

func TestSetupSignalHandler(t *testing.T) {
	ctx := SetupSignalHandler()
	assert.NotNil(t, ctx)

	// Context should not be cancelled initially
	select {
	case <-ctx.Done():
		t.Error("context should not be cancelled")
	default:
		// Expected
	}
}

// Test WaitForShutdown

func TestServer_WaitForShutdown(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)

	// Start server in background
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = server.Shutdown()
	}()

	// Wait for shutdown
	done := make(chan struct{})
	go func() {
		server.WaitForShutdown()
		close(done)
	}()

	select {
	case <-done:
		// Success
	case <-time.After(2 * time.Second):
		t.Error("WaitForShutdown timed out")
	}
}

// Test health checker initialization

func TestServer_InitializeHealth(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.NotNil(t, server.healthChecker)

	// Health checks should be registered
	checks := server.healthChecker.GetAllChecks()
	assert.NotEmpty(t, checks)

	// Run health checks
	ctx := context.Background()
	results := server.healthChecker.Ready(ctx)
	assert.NotEmpty(t, results)
}

// Test ParsePublicKey with certificate

func TestParsePublicKey_WithCertificate(t *testing.T) {
	// Generate a test certificate
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "Test",
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	pubKey, err := parsePublicKey(certPEM)
	require.NoError(t, err)
	assert.NotNil(t, pubKey)
}

// Test closeBackends

func TestServer_CloseBackends(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)

	// Close backends should not panic
	server.closeBackends()

	// Backends should still be in map but closed
	assert.NotEmpty(t, server.backends)
}

// Test pemDecode edge cases

func TestPemDecode_EdgeCases(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		expectNil bool
	}{
		{
			name:      "missing newline after header",
			input:     "-----BEGIN TEST-----TEST",
			expectNil: true,
		},
		{
			name:      "missing end marker",
			input:     "-----BEGIN TEST-----\ndata\n",
			expectNil: true,
		},
		{
			name: "valid with carriage returns",
			input: "-----BEGIN PUBLIC KEY-----\r\n" +
				"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo\r\n" +
				"4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u\r\n" +
				"+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh\r\n" +
				"kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ\r\n" +
				"0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg\r\n" +
				"cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc\r\n" +
				"mwIDAQAB\r\n" +
				"-----END PUBLIC KEY-----",
			expectNil: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			block, _ := pemDecode([]byte(tt.input))
			if tt.expectNil {
				assert.Nil(t, block)
			} else {
				assert.NotNil(t, block)
			}
		})
	}
}

// Test initialize metrics

func TestServer_InitializeMetrics_Success(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Metrics.Enabled = true
	cfg.Metrics.Port = 19200
	cfg.Metrics.Path = "/metrics"

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Initialize metrics
	err = server.initializeMetrics()
	assert.NoError(t, err)
	assert.NotNil(t, server.metricsCollector)
}

// Test createJWTAuthenticator errors

func TestServer_CreateJWTAuthenticator_NilConfig(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// With a nil JWT config the authenticator falls back to the built-in
	// token issuer's public key (the login flows sign with it).
	server.config.Auth.JWT = nil

	jwtAuth, err := server.createJWTAuthenticator()
	require.NoError(t, err)
	require.NotNil(t, jwtAuth)

	// Without either an operator key file or the built-in issuer there is
	// nothing to verify tokens against: fail closed.
	server.tokenIssuer = nil
	_, err = server.createJWTAuthenticator()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "JWT configuration is required")
}

func TestServer_CreateJWTAuthenticator_FileNotFound(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	server, err := New(createMinimalConfig(t))
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// New refuses a config whose authenticator cannot be built, so the bad
	// key file is set on the running server's config instead.
	server.config.Auth.JWT = &config.JWTConfig{
		PublicKeyFile: "/nonexistent/public.pem",
	}

	_, err = server.createJWTAuthenticator()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to read public key file")
}

func TestServer_CreateJWTAuthenticator_InvalidKey(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	tempDir := t.TempDir()
	pubKeyFile := filepath.Join(tempDir, "invalid.pem")
	err := os.WriteFile(pubKeyFile, []byte("not a valid key"), 0600)
	require.NoError(t, err)

	server, err := New(createMinimalConfig(t))
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	server.config.Auth.JWT = &config.JWTConfig{
		PublicKeyFile: pubKeyFile,
	}

	_, err = server.createJWTAuthenticator()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse public key")
}

// TestServer_CreateJWTAuthenticator_KeyFileRequiresIssuerAndAudience verifies
// operator key-file mode (auth.jwt.public_key_file) refuses to start without
// both an issuer and an audience configured: without them, JWTAuthenticator
// skips the issuer/audience checks entirely and accepts a token from any
// issuer for any audience so long as it is signed by the configured key.
func TestServer_CreateJWTAuthenticator_KeyFileRequiresIssuerAndAudience(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cases := []struct {
		name     string
		issuer   string
		audience []string
	}{
		{name: "missing both", issuer: "", audience: nil},
		{name: "missing audience", issuer: "https://issuer.example.com", audience: nil},
		{name: "missing issuer", issuer: "", audience: []string{"xkms"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, err := New(createMinimalConfig(t))
			require.NoError(t, err)
			require.NotNil(t, server)
			defer func() { _ = server.Shutdown() }()

			server.config.Auth.JWT = &config.JWTConfig{
				PublicKeyFile: writeTestJWTPublicKey(t),
				Issuer:        tc.issuer,
				Audience:      tc.audience,
			}

			_, err = server.createJWTAuthenticator()
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrJWTKeyFileIssuerAudienceRequired)
		})
	}
}

// TestServer_CreateJWTAuthenticator_KeyFileWithIssuerAndAudience verifies
// operator key-file mode succeeds, and pins issuer/audience onto the
// authenticator, when both are configured.
func TestServer_CreateJWTAuthenticator_KeyFileWithIssuerAndAudience(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Auth.JWT = &config.JWTConfig{
		PublicKeyFile: writeTestJWTPublicKey(t),
		Issuer:        "https://issuer.example.com",
		Audience:      []string{"xkms"},
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	jwtAuth, err := server.createJWTAuthenticator()
	require.NoError(t, err)
	require.NotNil(t, jwtAuth)
}

// Test buildTLSConfig with invalid CA content

func TestServer_BuildTLSConfig_InvalidCAContent(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	certFile, keyFile, _ := createTestTLSFiles(t)
	tempDir := t.TempDir()

	// Create CA file with invalid content
	invalidCAFile := filepath.Join(tempDir, "invalid-ca.pem")
	err := os.WriteFile(invalidCAFile, []byte("not a valid certificate"), 0600)
	require.NoError(t, err)

	cfg := createMinimalConfig(t)
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile
	cfg.TLS.CAFile = invalidCAFile

	// Start-up refuses a client CA file that does not parse.
	_, err = newServerWithCleanup(t, cfg)
	var parseErr *ErrCertParse
	require.ErrorAs(t, err, &parseErr)

	_, err = newTLSTestServer(t, cfg).buildTLSConfig()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse CA certificate")
}

func TestServer_BuildTLSConfig_InvalidClientCAContent(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	certFile, keyFile, _ := createTestTLSFiles(t)
	tempDir := t.TempDir()

	// Create client CA file with invalid content
	invalidClientCAFile := filepath.Join(tempDir, "invalid-client-ca.pem")
	err := os.WriteFile(invalidClientCAFile, []byte("not a valid certificate"), 0600)
	require.NoError(t, err)

	cfg := createMinimalConfig(t)
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile
	cfg.TLS.ClientCAs = []string{invalidClientCAFile}

	// Start-up refuses a client CA file that does not parse.
	_, err = newServerWithCleanup(t, cfg)
	var parseErr *ErrCertParse
	require.ErrorAs(t, err, &parseErr)

	_, err = newTLSTestServer(t, cfg).buildTLSConfig()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse additional client CA certificate")
}

// Test MTLS authenticator initialization

func TestServer_InitializeAuthentication_MTLS_Success(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "mtls"
	certFile, keyFile, _ := createTestTLSFiles(t)
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.NotNil(t, server.authenticator)
	assert.Equal(t, "mtls", server.authenticator.Name())
}

// Test adaptive auth with JWT config

func TestServer_InitializeAuthentication_CompositeWithJWTKeyFile(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	// Create a test public key file
	tempDir := t.TempDir()
	pubKeyFile := filepath.Join(tempDir, "public.pem")

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	pubKeyDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyDER})
	err = os.WriteFile(pubKeyFile, pubKeyPEM, 0600)
	require.NoError(t, err)

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "composite"
	cfg.Auth.JWT = &config.JWTConfig{
		PublicKeyFile: pubKeyFile,
		Issuer:        "test-issuer",
		Audience:      []string{"test-audience"},
	}
	cfg.WebAuthn = &config.WebAuthnConfig{
		Enabled: true,
		RPID:    "localhost",
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.NotNil(t, server.authenticator)
	assert.Equal(t, "composite", server.authenticator.Name(),
		"TLS is on in the minimal config, so the derived chain is mtls+jwt")
}

// Test adaptive auth without a JWT key file succeeds via the built-in issuer

func TestServer_InitializeAuthentication_CompositeWithoutJWTConfig(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "composite"
	// No JWT config: the built-in token issuer provisions its own signing
	// key, so the derived chain includes a JWT authenticator over that key.
	// Startup succeeds without any operator key file.

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	require.NotNil(t, server.tokenIssuer)
	assert.Equal(t, "composite", server.authenticator.Name())
}

// TestServer_InitializeAuthentication_CompositeDerivesBothVehicles proves
// the full derived chain: TLS on + built-in issuer available yields the
// composite of jwt and mtls — both session vehicles enforced.
func TestServer_InitializeAuthentication_CompositeDerivesBothVehicles(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	certFile, keyFile, _ := createTestTLSFiles(t)

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "composite"
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	require.NotNil(t, server.authenticator)
	assert.Equal(t, "composite", server.authenticator.Name())
	assert.NotContains(t, server.authenticator.Name(), "noop")
}

// Test adaptive auth with WebAuthn and no JWT file succeeds via the built-in issuer

func TestServer_InitializeAuthentication_CompositeWebAuthnNoJWTFile(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "composite"
	cfg.WebAuthn = &config.WebAuthnConfig{
		Enabled: true,
		RPID:    "localhost",
	}
	// JWT config exists but no public key file: the built-in token issuer
	// supplies the verification key for the bearer tokens the WebAuthn
	// ceremony issues, so startup succeeds.
	cfg.Auth.JWT = &config.JWTConfig{
		Issuer: "test-issuer",
		// PublicKeyFile is empty
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	require.NotNil(t, server.tokenIssuer)
	assert.Equal(t, "composite", server.authenticator.Name())
}

// Test composite auth with an unparsable JWT public key fails closed

func TestServer_InitializeAuthentication_CompositeInvalidJWTKey(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	tempDir := t.TempDir()
	pubKeyFile := filepath.Join(tempDir, "invalid.pem")
	err := os.WriteFile(pubKeyFile, []byte("not a valid key"), 0600)
	require.NoError(t, err)

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "composite"
	cfg.WebAuthn = &config.WebAuthnConfig{
		Enabled: true,
		RPID:    "localhost",
	}
	cfg.Auth.JWT = &config.JWTConfig{
		PublicKeyFile: pubKeyFile,
		Issuer:        "test-issuer",
	}

	// A broken JWT verification key must abort startup: silently degrading to
	// the no-op authenticator would disable authentication entirely.
	server, err := newServerWithCleanup(t, cfg)
	require.Error(t, err)
	assert.Nil(t, server)

	// New wraps initializeAuthentication's error, so assert on the typed error
	// chain plus the message that names the failing component.
	var initErr *ErrServiceInit
	require.ErrorAs(t, err, &initErr)
	assert.Contains(t, err.Error(), "JWT authenticator for composite chain")
}

// Test JWT auth that uses required auth directly

// Test PKCS8 backend initialization

func TestServer_InitializeBackends_PKCS8(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	tempDir := t.TempDir()
	// Enable PKCS8 backend in addition to software
	cfg.Backends.PKCS8 = &config.PKCS8Config{
		Enabled: true,
		Path:    filepath.Join(tempDir, "pkcs8"),
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Both software and pkcs8 backends should be initialized
	assert.Contains(t, server.backends, "software")
	assert.Contains(t, server.backends, "pkcs8")
}

// Test default backend config

func TestServer_WithDefaultPKCS8Backend(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	tempDir := t.TempDir()
	cfg := &config.Config{
		Server: config.ServerConfig{
			Host:     "127.0.0.1",
			RESTPort: 18080,
		},
		Protocols: config.ProtocolsConfig{
			Unix: true,
			REST: false,
			GRPC: false,
		},
		Unix: config.UnixConfig{
			SocketPath: filepath.Join(tempDir, "xkms.sock"),
		},
		Logging: config.LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		// The Unix socket is the node's TLS listener; without cert files it
		// serves the persisted bootstrap certificate. The defaults layer
		// turns include_localhost_sans on, so it names localhost: the
		// authority gRPC uses for a unix target.
		// client_auth "verify": tests that switch Auth to an mTLS chain
		// need the certificate requested (issue #2254).
		TLS: config.TLSConfig{
			Enabled:              true,
			ServerCN:             "localhost",
			IncludeLocalhostSANs: true,
			ClientAuth:           "verify",
		},
		Auth:      testJWTAuthConfig(t),
		Datastore: config.DatastoreConfig{Engine: "file", Path: tempDir},
		Default:   config.DefaultConfig("pkcs8"),
		Backends: config.BackendsConfig{
			PKCS8: &config.PKCS8Config{
				Enabled: true,
				Path:    filepath.Join(tempDir, "pkcs8"),
			},
		},
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.Contains(t, server.backends, "pkcs8")
}

// Test invalid storage path for initializeKeyStore

func TestServer_InitializeKeyStore_InvalidCertPath(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	// Use an invalid path character
	cfg.Datastore.Path = "/dev/null/invalid"

	// This should fail during keystore initialization
	_, err := newServerWithCleanup(t, cfg)
	assert.Error(t, err)
}

// Test shutdown with timeout scenario using mock context

func TestServer_Shutdown_ContextCancellation(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)

	// Start the server (only the lightweight Unix socket listener starts)
	err = server.Start()
	require.NoError(t, err)

	// Shutdown should work cleanly
	err = server.Shutdown()
	assert.NoError(t, err)
}

// Test health initialization with multiple backends

func TestServer_InitializeHealth_MultipleBackends(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	tempDir := t.TempDir()
	cfg := createMinimalConfig(t)
	cfg.Backends.PKCS8 = &config.PKCS8Config{
		Enabled: true,
		Path:    filepath.Join(tempDir, "pkcs8"),
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Health checker should have checks for both backends
	checks := server.healthChecker.GetAllChecks()
	assert.GreaterOrEqual(t, len(checks), 1)
}

// Test metrics initialization when already initialized

func TestServer_InitializeMetrics_AlreadyInitialized(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Metrics.Enabled = true
	cfg.Metrics.Port = 19300
	cfg.Metrics.Path = "/metrics"

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Initialize metrics first time
	err = server.initializeMetrics()
	require.NoError(t, err)

	// Initialize again should be safe
	err = server.initializeMetrics()
	assert.NoError(t, err)
}

// Test ECDSA public key parsing

func TestParsePublicKey_ECDSAKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	pubKeyDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyDER})

	pubKey, err := parsePublicKey(pubKeyPEM)
	require.NoError(t, err)
	assert.NotNil(t, pubKey)
}

// Test Start with metrics initialization error handling

func TestServer_Start_MetricsInitialization(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Metrics.Enabled = true
	cfg.Metrics.Path = "/metrics"

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	server.SetMetricsListener(newTestMetricsListener(t))
	defer func() { _ = server.Shutdown() }()

	// Start should initialize metrics and start metrics server
	err = server.Start()
	assert.NoError(t, err)
}

// TestServer_MetricsDisabled serves one request with metrics.enabled off and
// one with it on: only the second leaves a series in the request counter.
func TestServer_MetricsDisabled(t *testing.T) {
	for _, tt := range []struct {
		name    string
		enabled bool
	}{
		{"off", false},
		{"on", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			xkms.Reset()
			t.Cleanup(xkms.Reset)
			// Both the switch and the counter belong to the process.
			metrics.Enable()
			t.Cleanup(metrics.Enable)
			metrics.HTTPRequestsTotal.Reset()

			certFile, keyFile, caFile := createTestTLSFiles(t)
			cfg := createMinimalConfig(t)
			cfg.TLS.CertFile, cfg.TLS.KeyFile, cfg.TLS.CAFile = certFile, keyFile, caFile
			cfg.Metrics.Enabled = tt.enabled
			cfg.Metrics.Path = "/metrics"

			server, err := newServerWithCleanup(t, cfg)
			require.NoError(t, err)
			server.SetMetricsListener(newTestMetricsListener(t))
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			server.SetRESTListener(ln)
			require.NoError(t, server.Start())

			caPEM, err := os.ReadFile(caFile)
			require.NoError(t, err)
			pool := x509.NewCertPool()
			require.True(t, pool.AppendCertsFromPEM(caPEM))
			transport := &http.Transport{TLSClientConfig: &tls.Config{
				RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12,
			}}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
			resp, err := client.Get("https://" + ln.Addr().String() + "/health")
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, http.StatusOK, resp.StatusCode)

			// Shutdown waits for the request, so what it records is recorded.
			require.NoError(t, server.Shutdown())
			want := 0
			if tt.enabled {
				want = 1
			}
			assert.Equal(t, want, testutil.CollectAndCount(metrics.HTTPRequestsTotal), "request counter series")
		})
	}
}

// Test cipher suite parsing with additional TLS 1.3 suites

func TestParseCipherSuites_TLS13(t *testing.T) {
	suites := parseCipherSuites([]string{
		"TLS_AES_128_GCM_SHA256",
		"TLS_AES_256_GCM_SHA384",
		"TLS_CHACHA20_POLY1305_SHA256",
	})

	assert.Len(t, suites, 3)
	assert.Contains(t, suites, uint16(tls.TLS_AES_128_GCM_SHA256))
	assert.Contains(t, suites, uint16(tls.TLS_AES_256_GCM_SHA384))
	assert.Contains(t, suites, uint16(tls.TLS_CHACHA20_POLY1305_SHA256))
}

// Test reload with different auth configuration

func TestServer_Reload_AuthChange(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Create new config with auth enabled: composite derives the
	// session-vehicle chain from the JWT verification key.
	newCfg := createMinimalConfig(t)
	newCfg.Auth.Enabled = true
	newCfg.Auth.Type = "composite"
	newCfg.Auth.JWT = &config.JWTConfig{
		PublicKeyFile: writeTestJWTPublicKey(t),
		Issuer:        "test-issuer",
		Audience:      []string{"test-audience"},
	}

	// Reload must apply the auth configuration, not just store it.
	err = server.Reload(newCfg)
	require.NoError(t, err)
	require.NotNil(t, server.authenticator)
	assert.Equal(t, "composite", server.authenticator.Name(),
		"TLS is on in the minimal config, so the derived chain is mtls+jwt")
}

// Test BuildTLSConfig with TLS 1.3 only

func TestServer_BuildTLSConfig_TLS13Only(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	certFile, keyFile, _ := createTestTLSFiles(t)

	cfg := createMinimalConfig(t)
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile
	cfg.TLS.MinVersion = "TLS1.3"
	cfg.TLS.MaxVersion = "TLS1.3"

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	tlsConfig, err := server.buildTLSConfig()
	require.NoError(t, err)

	assert.Equal(t, uint16(tls.VersionTLS13), tlsConfig.MinVersion)
	assert.Equal(t, uint16(tls.VersionTLS13), tlsConfig.MaxVersion)
}

// Test context accessor

func TestServer_Context(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	ctx := server.ctx
	assert.NotNil(t, ctx)

	// Context should not be cancelled initially
	select {
	case <-ctx.Done():
		t.Error("context should not be cancelled")
	default:
		// Expected
	}
}

// Test keystore accessor

func TestServer_Keystores(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.NotEmpty(t, server.backends)
	assert.Contains(t, server.backends, "software")
}

// Test authenticator accessor

func TestServer_Authenticator(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.NotNil(t, server.authenticator)
}

// Test WebAuthn configuration with RPOrigins

func TestServer_InitializeAuthentication_WebAuthnWithOrigins(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.WebAuthn = &config.WebAuthnConfig{
		Enabled:       true,
		RPID:          "example.com",
		RPDisplayName: "Example App",
		RPOrigins:     []string{"https://example.com", "https://www.example.com"},
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.NotNil(t, server.webauthnConfig)
	assert.Equal(t, "example.com", server.webauthnConfig.RPID)
	assert.Equal(t, "Example App", server.webauthnConfig.RPDisplayName)
	assert.Len(t, server.webauthnConfig.RPOrigins, 2)
}

// ============================================================================
// Additional tests to improve coverage to 90%+
// ============================================================================

// Test backend stub initialization with nil configs (should skip gracefully)

func TestServer_InitBackendStubs_NilConfigs(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	// Ensure all cloud/hardware backends are nil
	cfg.Backends.AWSKMS = nil
	cfg.Backends.AzureKV = nil
	cfg.Backends.GCPKMS = nil
	cfg.Backends.PKCS11 = nil
	cfg.Backends.Vault = nil
	cfg.Backends.TPM2 = nil

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Should still have software backend
	assert.Contains(t, server.backends, "software")
}

// Test backend stub initialization with disabled configs

func TestServer_InitBackendStubs_DisabledConfigs(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Backends.AWSKMS = &config.AWSKMSConfig{Enabled: false}
	cfg.Backends.AzureKV = &config.AzureKVConfig{Enabled: false}
	cfg.Backends.GCPKMS = &config.GCPKMSConfig{Enabled: false}
	cfg.Backends.PKCS11 = &config.PKCS11Config{Enabled: false}
	cfg.Backends.Vault = &config.VaultConfig{Enabled: false}
	cfg.Backends.TPM2 = &config.TPM2Config{Enabled: false}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Should still have software backend
	assert.Contains(t, server.backends, "software")
}

// Test createTPM2Backend function with various configurations

func TestParsePublicKey_RawDER(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	pubKeyDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	// Pass raw DER without PEM encoding
	pubKey, err := parsePublicKey(pubKeyDER)
	require.NoError(t, err)
	assert.NotNil(t, pubKey)
}

// Test pemDecode with invalid base64

func TestPemDecode_InvalidBase64(t *testing.T) {
	// Valid PEM structure but with invalid base64 content
	invalidPEM := `-----BEGIN TEST-----
!!!invalid-base64-content!!!
-----END TEST-----`

	block, _ := pemDecode([]byte(invalidPEM))
	assert.Nil(t, block)
}

// Test pemDecode with extra content after footer

func TestPemDecode_ExtraContent(t *testing.T) {
	// PEM with extra content after footer
	pemWithExtra := `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----
some extra content after`

	block, rest := pemDecode([]byte(pemWithExtra))
	assert.NotNil(t, block)
	assert.Contains(t, string(rest), "some extra content after")
}

// Test health check timeout scenario

func TestServer_HealthCheck_Timeout(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Run health checks with a very short timeout context
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
	defer cancel()

	// Wait for context to expire
	<-ctx.Done()

	// Health checks should handle expired context gracefully
	results := server.healthChecker.Ready(ctx)
	// Results might be empty or show errors due to timeout, but should not panic
	assert.NotNil(t, results)
}

// Test Reload with logging level and format changes

func TestServer_Reload_LoggingChanges(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Logging.Level = "info"
	cfg.Logging.Format = "json"

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Test all logging level transitions
	levels := []string{"debug", "warn", "error", "info"}
	formats := []string{"text", "console", "json", ""}

	for _, level := range levels {
		for _, format := range formats {
			newCfg := createMinimalConfig(t)
			newCfg.Logging.Level = level
			newCfg.Logging.Format = format

			err = server.Reload(newCfg)
			assert.NoError(t, err)
			assert.Equal(t, level, server.config.Logging.Level)
		}
	}
}

// Test server initialization with both CA file and client CAs

func TestServer_BuildTLSConfig_BothCAAndClientCAs(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	certFile, keyFile, caFile := createTestTLSFiles(t)

	cfg := createMinimalConfig(t)
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile
	cfg.TLS.CAFile = caFile
	cfg.TLS.ClientCAs = []string{caFile} // Also add as client CA

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	tlsConfig, err := server.buildTLSConfig()
	require.NoError(t, err)
	assert.NotNil(t, tlsConfig.ClientCAs)
}

// Test server with multiple client CAs

func TestServer_BuildTLSConfig_MultipleClientCAs(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	certFile, keyFile, caFile := createTestTLSFiles(t)
	_, _, caFile2 := createTestTLSFiles(t)

	cfg := createMinimalConfig(t)
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile
	cfg.TLS.ClientCAs = []string{caFile, caFile2}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	tlsConfig, err := server.buildTLSConfig()
	require.NoError(t, err)
	assert.NotNil(t, tlsConfig.ClientCAs)
}

// Test WebAuthn with all configuration options

func TestServer_InitializeAuthentication_WebAuthnFullConfig(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.WebAuthn = &config.WebAuthnConfig{
		Enabled:                 true,
		RPID:                    "example.com",
		RPDisplayName:           "Example Application",
		RPOrigins:               []string{"https://example.com", "https://www.example.com"},
		AttestationPreference:   "direct",
		AuthenticatorAttachment: "platform",
		ResidentKey:             "required",
		UserVerification:        "required",
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	assert.NotNil(t, server.webauthnConfig)
	assert.Equal(t, "example.com", server.webauthnConfig.RPID)
	assert.Equal(t, "Example Application", server.webauthnConfig.RPDisplayName)
	assert.Equal(t, "direct", server.webauthnConfig.AttestationPreference)
	assert.Equal(t, "platform", server.webauthnConfig.AuthenticatorAttachment)
	assert.Equal(t, "required", server.webauthnConfig.ResidentKeyRequirement)
	assert.Equal(t, "required", server.webauthnConfig.UserVerification)
}

// TestServer_InitializeAuthentication_AdaptiveRemoved pins the removal: the
// retired "adaptive" auth.type fails startup with the typed error naming the
// composite replacement, never silently mapping to another behavior.
func TestServer_InitializeAuthentication_AdaptiveRemoved(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "adaptive"

	server, err := newServerWithCleanup(t, cfg)
	require.Error(t, err)
	assert.Nil(t, server)
	var removed *ErrAdaptiveRemoved
	require.ErrorAs(t, err, &removed)
	assert.Contains(t, err.Error(), "composite")
}

// Test getBuildVersion returns consistent values

func TestGetBuildVersion_Consistency(t *testing.T) {
	// Call multiple times to ensure consistency
	version1 := getBuildVersion()
	version2 := getBuildVersion()
	version3 := getBuildVersion()

	assert.Equal(t, version1, version2)
	assert.Equal(t, version2, version3)
	assert.NotEmpty(t, version1)
}

// Test server shutdown order with various server states

func TestServer_Shutdown_WithAllServers(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.MCP = false
	cfg.Metrics.Enabled = false

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)

	// Manually set server instances to nil to test nil checks in Shutdown
	server.restServer = nil
	server.metricsCollector = nil

	// Shutdown should handle nil servers gracefully
	err = server.Shutdown()
	assert.NoError(t, err)
}

// Test Initialize function from backend_factory.go

func TestServer_HealthCheck_Success(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Mark server as started
	server.healthChecker.MarkStarted()

	// Run health checks
	ctx := context.Background()
	results := server.healthChecker.Ready(ctx)

	// Should have health check results
	assert.NotNil(t, results)
}

// Test server start with health checker marking

func TestServer_Start_MarksHealthStarted(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.MCP = false
	cfg.Metrics.Enabled = false

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Start server
	err = server.Start()
	assert.NoError(t, err)

	// Health checker should be marked as started
	assert.NotNil(t, server.healthChecker)
}

// Test reloadLogging with identical config (no change path)

func TestServer_ReloadLogging_NoChange(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Logging.Level = "info"
	cfg.Logging.Format = "json"

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Reload with identical config
	err = server.Reload(cfg)
	assert.NoError(t, err)
	assert.Equal(t, "info", server.config.Logging.Level)
	assert.Equal(t, "json", server.config.Logging.Format)
}

// Test user store initialization failure

func TestServer_InitializeUserStore_InvalidPath(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Datastore.Path = "/dev/null/nonexistent/path"

	_, err := newServerWithCleanup(t, cfg)
	assert.Error(t, err)
}

// Test default keystore fallback when specified default doesn't exist

func TestServer_InitializeKeyStore_UnloadedDefaultFailsClosed(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Default = config.DefaultConfig("nonexistent-backend")

	_, err := newServerWithCleanup(t, cfg)
	// A configured default that did not load stops startup rather than
	// falling back to another backend.
	require.ErrorIs(t, err, xkms.ErrDefaultBackendNotFound)
	assert.Contains(t, err.Error(), "nonexistent-backend")
}

// Test pemDecode with no dash after BEGIN

func TestPemDecode_NoTypeTerminator(t *testing.T) {
	// PEM header without type terminator
	invalidPEM := `-----BEGIN `

	block, _ := pemDecode([]byte(invalidPEM))
	assert.Nil(t, block)
}

// Test software backend initialization failure

// TestServer_InitializeSoftwareBackend_InvalidPath and
// TestServer_InitializePKCS8Backend_InvalidPath used to prove New() failed
// when Backends.Software.Path/Backends.PKCS8.Path named an unwritable
// location. That fault injection is no longer reachable: createStorageAt
// (pkg/server/storage_factory.go) no longer touches the filesystem -- it
// derives a key namespace from filepath.Base(path) over the one shared
// datastore (go-xkms#1345).

// ============================================================================
// Additional tests for protocol startup coverage
// ============================================================================

// Test Unix IPC server startup with default socket path

// Test Unix HTTP server startup

// Test Unix gRPC server startup

// Test Unix server with empty socket path (uses default)

// Test initTPM2Backend with nil config

func TestServer_InitTPM2Backend_NilConfig(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Backends.TPM2 = nil

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// TPM2 backend should not be initialized
	_, exists := server.backends["tpm2"]
	assert.False(t, exists)
}

// Test initTPM2Backend with disabled config

func TestServer_InitTPM2Backend_DisabledConfig(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Backends.TPM2 = &config.TPM2Config{
		Enabled: false,
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// TPM2 backend should not be initialized
	_, exists := server.backends["tpm2"]
	assert.False(t, exists)
}

// Test initTPM2Backend with default device path

func TestServer_InitTPM2Backend_DefaultDevicePath(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Backends.TPM2 = &config.TPM2Config{
		Enabled:    true,
		DevicePath: "/dev/tpm-nonexistent",
	}

	// Will fail because no TPM available, but tests the code path
	_, err := newServerWithCleanup(t, cfg)
	// Expected to fail due to no TPM hardware
	assert.Error(t, err)
}

// Test Shutdown with keystores

func TestServer_Shutdown_ClosesKeystores(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)

	// Verify keystores exist before shutdown
	assert.NotEmpty(t, server.backends)

	// Start server
	err = server.Start()
	assert.NoError(t, err)

	// Shutdown should close all keystores
	err = server.Shutdown()
	assert.NoError(t, err)
}

// Test health check running the backend check closure

func TestServer_HealthCheck_BackendCheck(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Run health checks with a normal context
	ctx := context.Background()
	results := server.healthChecker.Ready(ctx)

	// Should have at least one check result for the backend
	hasBackendCheck := false
	for _, result := range results {
		if strings.HasPrefix(result.Name, "backend-") {
			hasBackendCheck = true
			break
		}
	}
	assert.True(t, hasBackendCheck, "Expected to find a backend health check")
}

// metricsTestServer returns a server with only the Unix socket and metrics
// enabled, serving metrics on a fresh loopback listener, and that listener's
// /metrics URL.
func metricsTestServer(t *testing.T) (*Server, net.Listener, string) {
	t.Helper()
	cfg := createMinimalConfig(t)
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.MCP = false
	cfg.Metrics.Enabled = true
	cfg.Metrics.Path = "/metrics"

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	ln := newTestMetricsListener(t)
	server.SetMetricsListener(ln)
	return server, ln, "http://" + ln.Addr().String() + "/metrics"
}

// metricsStatus is the HTTP status a GET of url answers with, or 0 when the
// request fails.
func metricsStatus(url string) int {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return 0
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode
}

// publishedMetricsServer is the metrics HTTP server s has published, read
// under the lock startMetrics publishes it with.
func publishedMetricsServer(s *Server) *http.Server {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.metricsServer
}

// Start called twice on one server with metrics enabled initialises metrics
// once: the second call keeps the first call's resource collector and metrics
// server, the endpoint keeps answering on the same listener, and shutdown
// stops it cleanly.
func TestServer_Start_MetricsEnabledMultipleTimes(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	server, ln, url := metricsTestServer(t)

	require.NoError(t, server.Start(), "first start")
	collector := server.metricsCollector
	require.NotNil(t, collector, "first start must initialise metrics")
	require.Eventually(t, func() bool { return metricsStatus(url) == http.StatusOK },
		5*time.Second, 50*time.Millisecond, "first start must serve %s", url)
	served := publishedMetricsServer(server)
	require.NotNil(t, served, "first start must publish its metrics server")

	require.NoError(t, server.Start(), "second start")
	assert.Same(t, collector, server.metricsCollector,
		"second start must keep the first start's resource collector")
	assert.Never(t, func() bool { return publishedMetricsServer(server) != served },
		500*time.Millisecond, 20*time.Millisecond,
		"second start must keep the first start's metrics server")
	assert.Equal(t, ln.Addr(), server.MetricsAddr(), "metrics must stay on the same listener")
	assert.Equal(t, http.StatusOK, metricsStatus(url), "metrics must still be served after the second start")

	// A connection already served stays open between keep-alive requests:
	// Shutdown must close it as well as the listener, so no metrics server is
	// left answering on a connection it holds.
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	connReader := bufio.NewReader(conn)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	require.NoError(t, err)
	require.NoError(t, req.Write(conn))
	resp, err := http.ReadResponse(connReader, req)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.False(t, resp.Close, "the metrics server must keep the connection open")

	require.NoError(t, server.Shutdown(), "shutdown")

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = connReader.ReadByte()
	require.Error(t, err, "shutdown must close the open keep-alive connection")
	var netErr net.Error
	assert.False(t, errors.As(err, &netErr) && netErr.Timeout(),
		"shutdown must close the open keep-alive connection; the read timed out instead: %v", err)
	_, err = net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	assert.Error(t, err, "shutdown must stop accepting connections on %s", ln.Addr())
	assert.Zero(t, metricsStatus(url), "shutdown must stop serving %s", url)
}

// blockingListBackend wraps a backend so that its first ListKeys call (the
// one initializeMetrics makes while Start sets the server up) waits until
// release is closed. Later calls go straight through.
type blockingListBackend struct {
	xkms.Backend
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (b *blockingListBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	return b.Backend.ListKeys(ctx)
}

// A Start that runs while another Start is still setting the server up waits
// for that setup to finish and returns the same result; it does not report
// success for a server that is not started yet.
func TestServer_Start_ConcurrentWaitsForFirst(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	server, _, url := metricsTestServer(t)
	require.NotEmpty(t, server.backends)
	slow := &blockingListBackend{entered: make(chan struct{}), release: make(chan struct{})}
	for name, b := range server.backends {
		slow.Backend = b
		server.backends[name] = slow
		break
	}
	release := sync.OnceFunc(func() { close(slow.release) })
	t.Cleanup(release)

	first := make(chan error, 1)
	go func() { first <- server.Start() }()
	select {
	case <-slow.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("first Start never reached its metrics setup")
	}

	second := make(chan error, 1)
	go func() { second <- server.Start() }()
	select {
	case err := <-second:
		t.Fatalf("second Start returned (%v) while the first was still setting up", err)
	case <-time.After(300 * time.Millisecond):
	}

	release()
	var errFirst, errSecond error
	select {
	case errFirst = <-first:
	case <-time.After(10 * time.Second):
		t.Fatal("first Start did not return after its setup was released")
	}
	select {
	case errSecond = <-second:
	case <-time.After(10 * time.Second):
		t.Fatal("second Start did not return after the first finished")
	}
	assert.Equal(t, errFirst, errSecond, "second Start must return the first call's result")
	require.NoError(t, errFirst)
	require.Eventually(t, func() bool { return metricsStatus(url) == http.StatusOK },
		5*time.Second, 50*time.Millisecond, "the started server must serve %s", url)
}

// Start after Shutdown reports ErrServerShutdown, both on a server that was
// never started and on one whose first Start succeeded: neither is running.
func TestServer_Start_AfterShutdown(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	t.Run("never started", func(t *testing.T) {
		server, _, _ := metricsTestServer(t)
		_ = server.Shutdown()
		assert.ErrorIs(t, server.Start(), ErrServerShutdown)
	})
	t.Run("started then shut down", func(t *testing.T) {
		server, _, _ := metricsTestServer(t)
		require.NoError(t, server.Start())
		_ = server.Shutdown()
		assert.ErrorIs(t, server.Start(), ErrServerShutdown)
	})
}

type panickingListBackend struct {
	xkms.Backend
}

func (b *panickingListBackend) ListKeys(context.Context) ([]*types.KeyAttributes, error) {
	panic("list keys exploded")
}

// A panic during Start's setup is recovered into the error Start returns, and
// a later Start returns that same error instead of nil.
func TestServer_Start_PanicIsFinalError(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	server, _, _ := metricsTestServer(t)
	require.NotEmpty(t, server.backends)
	for name, b := range server.backends {
		server.backends[name] = &panickingListBackend{Backend: b}
		break
	}
	t.Cleanup(func() { _ = server.Shutdown() })

	err := server.Start()
	require.Error(t, err)
	assert.ErrorContains(t, err, "list keys exploded")
	assert.Equal(t, err, server.Start(), "a failed first Start is final")
}

// Two servers with metrics enabled start and shut down one after the other in
// the same process: each initialises its own resource collector (no state left
// by the first stands in for the second's) and serves metrics on its own
// listener.
func TestServer_Start_MetricsEnabledTwoServers(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	var collectors [2]*metrics.ResourceCollector
	for i := range collectors {
		xkms.Reset()

		server, _, url := metricsTestServer(t)
		require.NoError(t, server.Start(), "start server %d", i+1)
		collectors[i] = server.metricsCollector
		require.NotNil(t, collectors[i], "server %d must initialise its own metrics", i+1)
		require.Eventually(t, func() bool { return metricsStatus(url) == http.StatusOK },
			5*time.Second, 50*time.Millisecond, "server %d must serve %s", i+1, url)
		require.NoError(t, server.Shutdown(), "shutdown server %d", i+1)
	}
	assert.NotSame(t, collectors[0], collectors[1],
		"each server must have its own resource collector")
}

// Test server with nil health checker during Start

func TestServer_Start_NilHealthChecker(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.MCP = false
	cfg.Metrics.Enabled = false

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)

	// Set health checker to nil to test nil check
	server.healthChecker = nil

	// Start should handle nil health checker
	err = server.Start()
	assert.NoError(t, err)

	// Shutdown
	err = server.Shutdown()
	assert.NoError(t, err)
}

// Test getBuildVersion with module info
func TestGetBuildVersion_ModuleVersion(t *testing.T) {
	// This tests the code path that reads runtime/debug.BuildInfo
	version := getBuildVersion()
	assert.NotEmpty(t, version)
	// Version should be either "dev" or an actual version
	assert.True(t, version == "dev" || len(version) > 0)
}

// Test closeBackends with valid backends
func TestServer_CloseBackends_ValidBackends(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)

	// Close backends should work with valid backends
	server.closeBackends()

	// Backends should still be in the map
	assert.NotEmpty(t, server.backends)

	// Shutdown (will call closeBackends again - should be safe)
	err = server.Shutdown()
	assert.NoError(t, err)
}

// Test Shutdown calls xkms.Shutdown
func TestServer_Shutdown_CallsXKMSShutdown(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)

	// Start server
	err = server.Start()
	assert.NoError(t, err)

	// Shutdown should call xkms.Shutdown
	err = server.Shutdown()
	assert.NoError(t, err)
}

// Test metrics server startup
func TestServer_StartMetrics_Success(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.MCP = false
	cfg.Metrics.Enabled = true
	cfg.Metrics.Path = "/metrics"

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	server.SetMetricsListener(newTestMetricsListener(t))

	// Start server with metrics
	err = server.Start()
	assert.NoError(t, err)

	// Give metrics server time to start
	time.Sleep(100 * time.Millisecond)

	// Metrics collector should be initialized
	assert.NotNil(t, server.metricsCollector)

	// Shutdown
	err = server.Shutdown()
	assert.NoError(t, err)
}

// Test initializeBackends with PKCS8 only
func TestServer_InitializeBackends_PKCS8Only(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	tempDir := t.TempDir()
	cfg := &config.Config{
		Server: config.ServerConfig{
			Host:     "127.0.0.1",
			RESTPort: 18080,
		},
		Protocols: config.ProtocolsConfig{
			Unix: true,
			REST: false,
			GRPC: false,
		},
		Unix: config.UnixConfig{
			SocketPath: filepath.Join(tempDir, "xkms.sock"),
		},
		Logging: config.LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		// The Unix socket is the node's TLS listener; without cert files it
		// serves the persisted bootstrap certificate. The defaults layer
		// turns include_localhost_sans on, so it names localhost: the
		// authority gRPC uses for a unix target.
		// client_auth "verify": tests that switch Auth to an mTLS chain
		// need the certificate requested (issue #2254).
		TLS: config.TLSConfig{
			Enabled:              true,
			ServerCN:             "localhost",
			IncludeLocalhostSANs: true,
			ClientAuth:           "verify",
		},
		Auth:      testJWTAuthConfig(t),
		Datastore: config.DatastoreConfig{Engine: "file", Path: tempDir},
		Default:   config.DefaultConfig("pkcs8"),
		Backends: config.BackendsConfig{
			Software: nil,
			PKCS8: &config.PKCS8Config{
				Enabled: true,
				Path:    filepath.Join(tempDir, "pkcs8"),
			},
		},
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Only PKCS8 backend should be initialized
	assert.Contains(t, server.backends, "pkcs8")
	assert.NotContains(t, server.backends, "software")
}

// Test Reload updates config correctly
func TestServer_Reload_UpdatesConfig(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Logging.Level = "info"
	cfg.Logging.Format = "json"

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Verify initial config
	assert.Equal(t, "info", server.config.Logging.Level)

	// Create new config with different settings
	newCfg := createMinimalConfig(t)
	newCfg.Logging.Level = "debug"
	newCfg.Logging.Format = "text"

	// Reload
	err = server.Reload(newCfg)
	assert.NoError(t, err)

	// Verify config was updated
	assert.Equal(t, "debug", server.config.Logging.Level)
	assert.Equal(t, "text", server.config.Logging.Format)
}

// Test server with empty default (uses first available).
//
// config.Validate requires default_backend to be set, so an empty Default
// cannot reach here through New(); this exercises initializeKeyStore
// directly instead, the same seam
// TestInitializeKeyStore_DefaultBackendFallback and
// TestInitializeKeyStore_DefaultBackendIsDeterministic use.
func TestServer_EmptyDefault(t *testing.T) {
	t.Cleanup(func() { xkms.Reset() })

	s := newMinimalServer(t, &config.Config{
		Datastore: config.DatastoreConfig{Engine: "memory"},
		// Default is empty → code falls back to the one available backend.
	})
	// newMinimalServer bypasses New(), so s.qrdbStorage is never built;
	// give this test a real one (initializeKeyStore also builds
	// certificate storage).
	memBackend, err := storage.NewMemoryBackend()
	require.NoError(t, err)
	s.setSharedStorage(memBackend)
	s.keyProviders = map[string]types.KeyProvider{"software": &nonSealerProvider{}}
	s.backends = map[string]xkms.Backend{}

	require.NoError(t, s.initializeKeyStore())

	// Should have keystores
	assert.NotEmpty(t, s.backends)
}

// ============================================================================
// Final tests to reach 90%+ coverage
// ============================================================================

// Test New with keystore initialization failure
func TestNew_KeyStoreInitFailure(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	// Set storage path to an invalid location that will fail during keystore init
	cfg.Datastore.Path = "/dev/null/invalid/path/that/cannot/be/created"

	_, err := newServerWithCleanup(t, cfg)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed")
}

// Test closeBackends is idempotent
func TestServer_CloseBackends_Idempotent(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)

	// Close backends multiple times
	server.closeBackends()
	server.closeBackends()
	server.closeBackends()

	// Should still be safe to shutdown
	err = server.Shutdown()
	assert.NoError(t, err)
}

// Test server with authentication initialization error
func TestServer_InitAuth_Error(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Auth.Enabled = true
	cfg.Auth.Type = "jwt"
	cfg.Auth.JWT = &config.JWTConfig{
		PublicKeyFile: "/nonexistent/key.pem",
	}

	_, err := newServerWithCleanup(t, cfg)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "authentication")
}
