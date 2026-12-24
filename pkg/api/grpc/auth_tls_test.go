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

//go:build integration

package grpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/pkcs8"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// setupTestXKMS initializes the global xkms service for tests
func setupTestXKMS(t *testing.T) {
	t.Helper()

	// Reset any previous state
	xkms.Reset()

	// Create in-memory storage
	keyStorage := storage.New()
	certStorage := storage.New()

	// Create PKCS8 backend
	backend, err := pkcs8.NewBackend(&pkcs8.Config{
		KeyStorage: keyStorage,
	})
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}

	// Create keystore
	ks, err := xkms.New(&xkms.BackendConfig{
		Backend:     backend,
		CertStorage: certStorage,
	})
	if err != nil {
		t.Fatalf("Failed to create keystore: %v", err)
	}

	// Initialize global xkms service
	err = xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]xkms.Backend{
			"test": ks,
		},
		DefaultBackend: "test",
	})
	if err != nil {
		t.Fatalf("Failed to initialize xkms: %v", err)
	}
}

// waitForGRPCServer waits for the gRPC server to be ready
func waitForGRPCServer(t *testing.T, server *Server, timeout time.Duration) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		// Check if server port is set (indicates listener is established)
		if server.Port() > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("gRPC server did not become ready within %v", timeout)
}

// newDiscardLogger creates a logger that discards all output
func newDiscardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{
		Level: slog.LevelError,
	}))
}

func TestGRPCServer_NoOpAuthenticator_NoTLS(t *testing.T) {
	// Setup test xkms
	setupTestXKMS(t)
	defer xkms.Reset()

	// Create NoOp authenticator
	authenticator := auth.NewNoOpAuthenticator()

	// Create gRPC server without TLS
	cfg := &ServerConfig{
		Port:           0, // Ephemeral port
		Authenticator:  authenticator,
		EnableLogging:  false,
		EnableRecovery: true,
		Logger:         newDiscardLogger(),
	}

	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Start server in background
	serverErrCh := make(chan error, 1)
	go func() {
		serverErrCh <- server.Start()
	}()
	defer func() {
		if err := server.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
	}()

	// Wait for server to be ready
	waitForGRPCServer(t, server, 5*time.Second)

	// Get the actual port
	port := server.Port()
	addr := fmt.Sprintf("localhost:%d", port)

	// Create client connection (no TLS)
	conn, err := grpc.Dial(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("Failed to connect: %v", err)
	}
	defer func() { _ = conn.Close() }()

	client := pb.NewKeystoreServiceClient(conn)

	// Test health check
	t.Run("HealthCheck", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		resp, err := client.Health(ctx, &pb.HealthRequest{})
		if err != nil {
			t.Fatalf("Health check failed: %v", err)
		}

		if resp.Status != "healthy" {
			t.Errorf("Expected status 'healthy', got '%s'", resp.Status)
		}
	})

	// Test authenticated endpoint (should succeed with NoOp auth)
	t.Run("ListBackends", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		resp, err := client.ListBackends(ctx, &pb.ListBackendsRequest{})
		if err != nil {
			t.Fatalf("ListBackends failed: %v", err)
		}

		if resp.Count == 0 {
			t.Error("Expected at least one backend")
		}
	})
}

// testBearerAuthenticator is a simple authenticator for testing that validates
// requests based on a Bearer token header
type testBearerAuthenticator struct {
	validToken string
}

func (a *testBearerAuthenticator) Name() string {
	return "test-bearer"
}

func (a *testBearerAuthenticator) AuthenticateHTTP(r *http.Request) (*auth.Identity, error) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return nil, &errs.Message{Msg: "no authorization header"}
	}
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return nil, &errs.Message{Msg: "invalid authorization header format"}
	}
	token := strings.TrimPrefix(authHeader, "Bearer ")
	if token != a.validToken {
		return nil, &errs.Message{Msg: "invalid token"}
	}
	return &auth.Identity{
		Subject: "test-user",
		Roles:   []string{"admin"},
		Metadata: map[string]string{
			"scope": "full",
		},
	}, nil
}

func (a *testBearerAuthenticator) AuthenticateGRPC(ctx context.Context, md metadata.MD) (*auth.Identity, error) {
	authValues := md.Get("authorization")
	if len(authValues) == 0 {
		return nil, &errs.Message{Msg: "no authorization metadata"}
	}

	authHeader := authValues[0]
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return nil, &errs.Message{Msg: "invalid authorization header format"}
	}
	token := strings.TrimPrefix(authHeader, "Bearer ")
	if token != a.validToken {
		return nil, &errs.Message{Msg: "invalid token"}
	}
	return &auth.Identity{
		Subject: "test-user",
		Roles:   []string{"admin"},
		Metadata: map[string]string{
			"scope": "full",
		},
	}, nil
}

func TestGRPCServer_BearerTokenAuthenticator_Metadata(t *testing.T) {
	// Setup test xkms
	setupTestXKMS(t)
	defer xkms.Reset()

	// Create Bearer token authenticator
	validToken := "test-token-12345"
	invalidToken := "invalid-token"

	authenticator := &testBearerAuthenticator{validToken: validToken}

	// Create gRPC server
	cfg := &ServerConfig{
		Port:           0,
		Authenticator:  authenticator,
		EnableLogging:  false,
		EnableRecovery: true,
		Logger:         newDiscardLogger(),
	}

	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Start server
	serverErrCh := make(chan error, 1)
	go func() {
		serverErrCh <- server.Start()
	}()
	defer func() {
		if err := server.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
	}()

	// Wait for server to be ready
	waitForGRPCServer(t, server, 5*time.Second)

	port := server.Port()
	addr := fmt.Sprintf("localhost:%d", port)

	// Create client connection
	conn, err := grpc.Dial(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("Failed to connect: %v", err)
	}
	defer func() { _ = conn.Close() }()

	client := pb.NewKeystoreServiceClient(conn)

	// Test with valid Bearer token in metadata
	t.Run("ValidToken", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		// Add Bearer token to metadata
		md := metadata.Pairs("authorization", "Bearer "+validToken)
		ctx = metadata.NewOutgoingContext(ctx, md)

		resp, err := client.ListBackends(ctx, &pb.ListBackendsRequest{})
		if err != nil {
			t.Fatalf("Request with valid Bearer token failed: %v", err)
		}

		if resp.Count == 0 {
			t.Error("Expected at least one backend")
		}
	})

	// Test with invalid Bearer token
	t.Run("InvalidToken", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		md := metadata.Pairs("authorization", "Bearer "+invalidToken)
		ctx = metadata.NewOutgoingContext(ctx, md)

		_, err := client.ListBackends(ctx, &pb.ListBackendsRequest{})
		if err == nil {
			t.Fatal("Expected error with invalid Bearer token, got nil")
		}

		st, ok := status.FromError(err)
		if !ok {
			t.Fatalf("Expected gRPC status error, got: %v", err)
		}

		if st.Code() != codes.Unauthenticated {
			t.Errorf("Expected code Unauthenticated, got %v", st.Code())
		}
	})

	// Test without Authorization header
	t.Run("NoToken", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		_, err := client.ListBackends(ctx, &pb.ListBackendsRequest{})
		if err == nil {
			t.Fatal("Expected error without Bearer token, got nil")
		}

		st, ok := status.FromError(err)
		if !ok {
			t.Fatalf("Expected gRPC status error, got: %v", err)
		}

		if st.Code() != codes.Unauthenticated {
			t.Errorf("Expected code Unauthenticated, got %v", st.Code())
		}
	})
}

func TestGRPCServer_TLS_NoClientCert(t *testing.T) {
	// Generate test CA and server certificate
	ca, err := testutil.GenerateTestCA()
	if err != nil {
		t.Fatalf("Failed to generate CA: %v", err)
	}

	serverCert, err := testutil.GenerateTestServerCert(ca, "localhost")
	if err != nil {
		t.Fatalf("Failed to generate server certificate: %v", err)
	}

	// Setup test xkms
	setupTestXKMS(t)
	defer xkms.Reset()

	// Create TLS config (no client cert required)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverCert.TLSCert},
		MinVersion:   tls.VersionTLS12,
	}

	// Create NoOp authenticator
	authenticator := auth.NewNoOpAuthenticator()

	// Create gRPC server with TLS
	cfg := &ServerConfig{
		Port:           0,
		TLSConfig:      tlsConfig,
		Authenticator:  authenticator,
		EnableLogging:  false,
		EnableRecovery: true,
		Logger:         newDiscardLogger(),
	}

	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Start server
	serverErrCh := make(chan error, 1)
	go func() {
		serverErrCh <- server.Start()
	}()
	defer func() {
		if err := server.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
	}()

	// Wait for server to be ready
	waitForGRPCServer(t, server, 5*time.Second)

	port := server.Port()
	addr := fmt.Sprintf("localhost:%d", port)

	// Create CA cert pool for client
	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(ca.CertPEM)

	// Create TLS credentials
	creds := credentials.NewTLS(&tls.Config{
		RootCAs: caCertPool,
	})

	// Create client connection with TLS
	conn, err := grpc.Dial(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatalf("Failed to connect: %v", err)
	}
	defer func() { _ = conn.Close() }()

	client := pb.NewKeystoreServiceClient(conn)

	// Test TLS connection
	t.Run("TLSConnection", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		resp, err := client.Health(ctx, &pb.HealthRequest{})
		if err != nil {
			t.Fatalf("Health check over TLS failed: %v", err)
		}

		if resp.Status != "healthy" {
			t.Errorf("Expected status 'healthy', got '%s'", resp.Status)
		}
	})

	// Test authenticated endpoint over TLS
	t.Run("AuthenticatedOverTLS", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		resp, err := client.ListBackends(ctx, &pb.ListBackendsRequest{})
		if err != nil {
			t.Fatalf("ListBackends over TLS failed: %v", err)
		}

		if resp.Count == 0 {
			t.Error("Expected at least one backend")
		}
	})
}

func TestGRPCServer_mTLS_ClientCertRequired(t *testing.T) {
	// Generate test CA, server cert, and client cert
	ca, err := testutil.GenerateTestCA()
	if err != nil {
		t.Fatalf("Failed to generate CA: %v", err)
	}

	serverCert, err := testutil.GenerateTestServerCert(ca, "localhost")
	if err != nil {
		t.Fatalf("Failed to generate server certificate: %v", err)
	}

	// The certificate-only mTLS path names a tenant only through
	// qrdbsdk.TenantFromClientCert: the signed certificate carries the OU
	// and the agreeing SPIFFE SAN.
	clientCert, err := testutil.GenerateTestTenantClientCert(ca, "test-client", "acme")
	if err != nil {
		t.Fatalf("Failed to generate client certificate: %v", err)
	}

	// A CA-signed certificate with no tenant claim passes the handshake but
	// names no tenant, so the authenticator refuses it.
	noTenantCert, err := testutil.GenerateTestClientCert(ca, "no-tenant-client")
	if err != nil {
		t.Fatalf("Failed to generate client certificate: %v", err)
	}

	// Setup test xkms
	setupTestXKMS(t)
	defer xkms.Reset()

	// Create CA cert pool for client verification
	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(ca.CertPEM)

	// Create TLS config with client cert verification
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverCert.TLSCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caCertPool,
		MinVersion:   tls.VersionTLS12,
	}

	// Create mTLS authenticator
	authenticator := auth.NewMTLSAuthenticator(nil)

	// The server serves the backends of the xkms service setupTestXKMS
	// initialized.
	xkmsService, err := xkms.Get()
	if err != nil {
		t.Fatalf("Failed to get xkms service: %v", err)
	}

	// Create gRPC server with mTLS
	cfg := &ServerConfig{
		Port:           0,
		TLSConfig:      tlsConfig,
		Authenticator:  authenticator,
		XKMSService:    xkmsService,
		EnableLogging:  false,
		EnableRecovery: true,
		Logger:         newDiscardLogger(),
	}

	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Start server
	serverErrCh := make(chan error, 1)
	go func() {
		serverErrCh <- server.Start()
	}()
	defer func() {
		if err := server.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
	}()

	// Wait for server to be ready
	waitForGRPCServer(t, server, 5*time.Second)

	port := server.Port()
	addr := fmt.Sprintf("localhost:%d", port)

	// Create CA cert pool for client
	caCertPoolClient := x509.NewCertPool()
	caCertPoolClient.AppendCertsFromPEM(ca.CertPEM)

	// Test with valid client certificate
	t.Run("ValidClientCert", func(t *testing.T) {
		// Create TLS credentials with client certificate
		creds := credentials.NewTLS(&tls.Config{
			RootCAs:      caCertPoolClient,
			Certificates: []tls.Certificate{clientCert.TLSCert},
		})

		conn, err := grpc.Dial(addr, grpc.WithTransportCredentials(creds))
		if err != nil {
			t.Fatalf("Failed to connect with client cert: %v", err)
		}
		defer func() { _ = conn.Close() }()

		client := pb.NewKeystoreServiceClient(conn)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		resp, err := client.ListBackends(ctx, &pb.ListBackendsRequest{})
		if err != nil {
			t.Fatalf("Request with valid client cert failed: %v", err)
		}

		if resp.Count == 0 {
			t.Error("Expected at least one backend")
		}
	})

	// Test without client certificate (should fail)
	t.Run("NoClientCert", func(t *testing.T) {
		// Create TLS credentials without client certificate
		creds := credentials.NewTLS(&tls.Config{
			RootCAs: caCertPoolClient,
		})

		conn, err := grpc.Dial(addr, grpc.WithTransportCredentials(creds))
		if err != nil {
			// This is expected - connection should fail without client cert
			t.Logf("Connection failed as expected without client cert: %v", err)
			return
		}
		defer func() { _ = conn.Close() }()

		client := pb.NewKeystoreServiceClient(conn)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		_, err = client.ListBackends(ctx, &pb.ListBackendsRequest{})
		if err == nil {
			t.Error("Expected error when connecting without client cert, but got none")
		}
		// The error should be related to TLS handshake or authentication
		t.Logf("Got expected error: %v", err)
	})

	// Test with a client certificate that names no tenant (refused)
	t.Run("ClientCertWithoutTenant", func(t *testing.T) {
		creds := credentials.NewTLS(&tls.Config{
			RootCAs:      caCertPoolClient,
			Certificates: []tls.Certificate{noTenantCert.TLSCert},
		})

		conn, err := grpc.Dial(addr, grpc.WithTransportCredentials(creds))
		if err != nil {
			t.Fatalf("Failed to connect with client cert: %v", err)
		}
		defer func() { _ = conn.Close() }()

		client := pb.NewKeystoreServiceClient(conn)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		_, err = client.ListBackends(ctx, &pb.ListBackendsRequest{})
		if status.Code(err) != codes.Unauthenticated {
			t.Errorf("Expected Unauthenticated, got %v", err)
		}
	})
}

func TestGRPCServer_AuthenticationFailureScenarios(t *testing.T) {
	tests := []struct {
		name          string
		setupAuth     func() auth.Authenticator
		setupMetadata func(context.Context) context.Context
		expectedCode  codes.Code
		description   string
	}{
		{
			name: "Bearer_EmptyToken",
			setupAuth: func() auth.Authenticator {
				return &testBearerAuthenticator{validToken: "valid-token"}
			},
			setupMetadata: func(ctx context.Context) context.Context {
				md := metadata.Pairs("authorization", "Bearer ")
				return metadata.NewOutgoingContext(ctx, md)
			},
			expectedCode: codes.Unauthenticated,
			description:  "Empty Bearer token should be rejected",
		},
		{
			name: "Bearer_WrongToken",
			setupAuth: func() auth.Authenticator {
				return &testBearerAuthenticator{validToken: "valid-token"}
			},
			setupMetadata: func(ctx context.Context) context.Context {
				md := metadata.Pairs("authorization", "Bearer wrong-token")
				return metadata.NewOutgoingContext(ctx, md)
			},
			expectedCode: codes.Unauthenticated,
			description:  "Wrong Bearer token should be rejected",
		},
		{
			name: "Bearer_MissingToken",
			setupAuth: func() auth.Authenticator {
				return &testBearerAuthenticator{validToken: "valid-token"}
			},
			setupMetadata: func(ctx context.Context) context.Context {
				return ctx // No metadata
			},
			expectedCode: codes.Unauthenticated,
			description:  "Missing Bearer token should be rejected",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Setup test xkms
			setupTestXKMS(t)
			defer xkms.Reset()

			// Create server with the specified authenticator
			cfg := &ServerConfig{
				Port:           0,
				Authenticator:  tt.setupAuth(),
				EnableLogging:  false,
				EnableRecovery: true,
				Logger:         newDiscardLogger(),
			}

			server, err := NewServer(cfg)
			if err != nil {
				t.Fatalf("Failed to create server: %v", err)
			}

			// Start server
			serverErrCh := make(chan error, 1)
			go func() {
				serverErrCh <- server.Start()
			}()
			defer func() {
				if err := server.Stop(); err != nil {
					t.Logf("Failed to stop server: %v", err)
				}
			}()

			// Wait for server to be ready
			waitForGRPCServer(t, server, 5*time.Second)

			port := server.Port()
			addr := fmt.Sprintf("localhost:%d", port)

			// Create client connection
			conn, err := grpc.Dial(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatalf("Failed to connect: %v", err)
			}
			defer func() { _ = conn.Close() }()

			client := pb.NewKeystoreServiceClient(conn)

			// Create context with metadata
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			ctx = tt.setupMetadata(ctx)

			// Make request
			_, err = client.ListBackends(ctx, &pb.ListBackendsRequest{})
			if err == nil {
				t.Fatalf("%s: Expected error, got nil", tt.description)
			}

			st, ok := status.FromError(err)
			if !ok {
				t.Fatalf("Expected gRPC status error, got: %v", err)
			}

			if st.Code() != tt.expectedCode {
				t.Errorf("%s: Expected code %v, got %v", tt.description, tt.expectedCode, st.Code())
			}
		})
	}
}
