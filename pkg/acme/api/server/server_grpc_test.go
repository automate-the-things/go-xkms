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

//go:build !integration

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/jeremyhahn/go-xkms/internal/testtmp"
)

// TestMain gives the tests a short temporary directory, so that the path of a
// Unix socket in it stays within the length limit for any TMPDIR.
func TestMain(m *testing.M) { os.Exit(testtmp.Short(m.Run)) }

// grpcRun is one run of startGRPC. err is what it returned, and may be read
// once done is closed.
type grpcRun struct {
	done chan struct{}
	err  error
}

// startGRPCUntilCleanup runs startGRPC and registers its end: when the test is
// over, also after a failed check, the servers are stopped and startGRPC must
// return nil. A directory the server uses is made before this call, so that it
// is removed after the server has ended.
func startGRPCUntilCleanup(t *testing.T, server *MultiProtocolServer) *grpcRun {
	t.Helper()

	run := &grpcRun{done: make(chan struct{})}
	result := runStartGRPC(server)
	go func() {
		defer close(run.done)
		run.err = <-result
	}()

	t.Cleanup(func() {
		limit := time.After(startGRPCReturnLimit)
		for {
			// Stopped again on each pass: after a failed check startGRPC may
			// not have assigned its server yet.
			stopGRPCServers(server)
			select {
			case <-run.done:
				assert.NoError(t, run.err)
				return
			case <-limit:
				assert.Fail(t, "startGRPC is still blocked after its servers were stopped")
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	})
	return run
}

// stopGRPCServers stops the gRPC servers that are assigned.
func stopGRPCServers(server *MultiProtocolServer) {
	server.mu.RLock()
	grpcServer, grpcUnixServer := server.grpcServer, server.grpcUnixServer
	server.mu.RUnlock()

	if grpcServer != nil {
		grpcServer.Stop()
	}
	if grpcUnixServer != nil {
		grpcUnixServer.Stop()
	}
}

// awaitListener returns once address accepts a connection on network, and
// closes that connection. It fails the test if startGRPC returns first, with
// what it returned, or if no connection is accepted within the limit. An empty
// address means that the listener is not open yet.
func awaitListener(t *testing.T, run *grpcRun, network string, address func() string) {
	t.Helper()

	var lastErr error
	deadline := time.Now().Add(startGRPCReturnLimit)
	for time.Now().Before(deadline) {
		select {
		case <-run.done:
			require.FailNow(t, "startGRPC returned before its listener accepted a connection", "error: %v", run.err)
		default:
		}
		if addr := address(); addr != "" {
			conn, err := net.DialTimeout(network, addr, time.Second)
			if err == nil {
				require.NoError(t, conn.Close())
				return
			}
			lastErr = err
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.FailNow(t, "the gRPC listener accepted no connection", "last dial error: %v", lastErr)
}

// grpcTCPAddress returns the address the TCP listener is bound to, or an empty
// string while it is not open.
func grpcTCPAddress(server *MultiProtocolServer) string {
	server.mu.RLock()
	defer server.mu.RUnlock()
	if server.grpcListener == nil {
		return ""
	}
	return server.grpcListener.Addr().String()
}

// awaitServingTLS is awaitServing over TLS: the client trusts the certificate
// of serverConfig and no other.
func awaitServingTLS(t *testing.T, target string, serverConfig *tls.Config) {
	t.Helper()

	cert, err := x509.ParseCertificate(serverConfig.Certificates[0].Certificate[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)

	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
	})))
	require.NoError(t, err)
	defer func() { assert.NoError(t, conn.Close()) }()

	ctx, cancel := context.WithTimeout(context.Background(), startGRPCReturnLimit)
	defer cancel()
	err = conn.Invoke(ctx, "/none.Service/None", &emptypb.Empty{}, &emptypb.Empty{}, grpc.WaitForReady(true))
	require.Equal(t, codes.Unimplemented, status.Code(err), "the server at %s did not answer: %v", target, err)
}

// TestGRPC_InvalidTCPAddress tests starting gRPC with an invalid TCP address.
func TestGRPC_InvalidTCPAddress(t *testing.T) {
	mockAdmin := &mockAdminService{}

	config := &ServerConfig{
		RESTAddr:        "",
		GRPCAddr:        "invalid-address:99999",
		GRPCUnixPath:    "",
		QUICAddr:        "",
		MCPAddr:         "",
		Logger:          slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError})),
		GRPCRoleMapping: DefaultRoleMapping(),
	}

	server, err := NewMultiProtocolServer(config, mockAdmin, nil, &mockAuthHandler{})
	require.NoError(t, err)

	// startGRPC should return an error for invalid address
	err = server.startGRPC(context.Background())
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to listen on gRPC TCP address")
}

// TestGRPC_InvalidUnixPath tests starting gRPC with an invalid Unix socket path.
func TestGRPC_InvalidUnixPath(t *testing.T) {
	mockAdmin := &mockAdminService{}

	config := &ServerConfig{
		RESTAddr:        "",
		GRPCAddr:        "",
		GRPCUnixPath:    "/nonexistent/directory/test.sock",
		GRPCUnixMode:    0660,
		QUICAddr:        "",
		MCPAddr:         "",
		Logger:          slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError})),
		GRPCRoleMapping: DefaultRoleMapping(),
	}

	server, err := NewMultiProtocolServer(config, mockAdmin, nil, &mockAuthHandler{})
	require.NoError(t, err)

	// startGRPC should return an error for invalid path
	err = server.startGRPC(context.Background())
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to listen on gRPC Unix socket")
}

// TestGRPC_StaleSocketRemovalError tests that a stale file at the socket path
// is replaced and that the server serves there.
func TestGRPC_StaleSocketRemovalError(t *testing.T) {
	mockAdmin := &mockAdminService{}

	// Create temp directory for Unix socket
	tmpDir := t.TempDir()
	unixSocketPath := filepath.Join(tmpDir, "test.sock")

	// Create a stale regular file (not socket)
	f, err := os.Create(unixSocketPath)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	config := &ServerConfig{
		RESTAddr:        "",
		GRPCAddr:        "",
		GRPCUnixPath:    unixSocketPath,
		GRPCUnixMode:    0660,
		QUICAddr:        "",
		MCPAddr:         "",
		Logger:          slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError})),
		GRPCRoleMapping: DefaultRoleMapping(),
	}

	server, err := NewMultiProtocolServer(config, mockAdmin, nil, &mockAuthHandler{})
	require.NoError(t, err)

	// Start gRPC - should succeed after removing the stale file
	run := startGRPCUntilCleanup(t, server)
	awaitListener(t, run, "unix", func() string { return unixSocketPath })
	awaitServing(t, "unix:"+unixSocketPath)
}

// TestDefaultConfig_Values tests the DefaultConfig function.
func TestDefaultConfig_Values(t *testing.T) {
	config := DefaultConfig()

	assert.NotNil(t, config)
	assert.Equal(t, ":8443", config.RESTAddr)
	assert.Equal(t, ":9443", config.GRPCAddr)
	assert.Equal(t, ":9444", config.QUICAddr)
	assert.Equal(t, ":9445", config.MCPAddr)
	assert.Equal(t, DefaultGRPCUnixPath, config.GRPCUnixPath)
	assert.Equal(t, DefaultGRPCUnixMode, config.GRPCUnixMode)
	assert.Equal(t, 30*time.Second, config.ReadTimeout)
	assert.Equal(t, 30*time.Second, config.WriteTimeout)
	assert.NotNil(t, config.GRPCRoleMapping)
}

// TestGRPC_ServerCreation tests that gRPC server is created correctly.
func TestGRPC_ServerCreation(t *testing.T) {
	mockAdmin := &mockAdminService{}
	mockTenant := &mockTenantService{}

	config := &ServerConfig{
		RESTAddr:        "",
		GRPCAddr:        "127.0.0.1:0",
		GRPCUnixPath:    "",
		QUICAddr:        "",
		MCPAddr:         "",
		Logger:          slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError})),
		GRPCRoleMapping: DefaultRoleMapping(),
	}

	server, err := NewMultiProtocolServer(config, mockAdmin, mockTenant, &mockAuthHandler{})
	require.NoError(t, err)

	// Start gRPC and wait until it answers a call
	run := startGRPCUntilCleanup(t, server)
	awaitListener(t, run, "tcp", func() string { return grpcTCPAddress(server) })
	awaitServing(t, grpcTCPAddress(server))

	server.mu.RLock()
	grpcServer := server.grpcServer
	server.mu.RUnlock()

	require.NotNil(t, grpcServer, "gRPC server was not created")
}

// TestGRPC_UnixServerCreation tests that gRPC Unix socket server is created correctly.
func TestGRPC_UnixServerCreation(t *testing.T) {
	mockAdmin := &mockAdminService{}

	// Create temp directory for Unix socket
	tmpDir := t.TempDir()
	unixSocketPath := filepath.Join(tmpDir, "test.sock")

	config := &ServerConfig{
		RESTAddr:        "",
		GRPCAddr:        "",
		GRPCUnixPath:    unixSocketPath,
		GRPCUnixMode:    0660,
		QUICAddr:        "",
		MCPAddr:         "",
		Logger:          slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError})),
		GRPCRoleMapping: DefaultRoleMapping(),
	}

	server, err := NewMultiProtocolServer(config, mockAdmin, nil, &mockAuthHandler{})
	require.NoError(t, err)

	// Start gRPC and wait until it answers a call on the socket
	run := startGRPCUntilCleanup(t, server)
	awaitListener(t, run, "unix", func() string { return unixSocketPath })
	awaitServing(t, "unix:"+unixSocketPath)

	// Verify gRPC Unix server was created
	server.mu.RLock()
	grpcUnixServer := server.grpcUnixServer
	server.mu.RUnlock()

	require.NotNil(t, grpcUnixServer)
}

// TestGRPC_TLSServerCreation tests that gRPC server with TLS is created correctly.
func TestGRPC_TLSServerCreation(t *testing.T) {
	mockAdmin := &mockAdminService{}
	tlsConfig := generateTestTLSConfig(t)

	config := &ServerConfig{
		RESTAddr:        "",
		GRPCAddr:        "127.0.0.1:0",
		GRPCUnixPath:    "",
		QUICAddr:        "",
		MCPAddr:         "",
		TLSConfig:       tlsConfig,
		Logger:          slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError})),
		GRPCRoleMapping: DefaultRoleMapping(),
	}

	server, err := NewMultiProtocolServer(config, mockAdmin, nil, &mockAuthHandler{})
	require.NoError(t, err)

	// Start gRPC and wait until it answers a call
	run := startGRPCUntilCleanup(t, server)
	awaitListener(t, run, "tcp", func() string { return grpcTCPAddress(server) })
	awaitServingTLS(t, grpcTCPAddress(server), tlsConfig)

	server.mu.RLock()
	grpcServer := server.grpcServer
	server.mu.RUnlock()

	require.NotNil(t, grpcServer, "gRPC server was not created")
}

// TestGRPC_NilRoleMapping tests that default role mapping is used when nil.
func TestGRPC_NilRoleMapping(t *testing.T) {
	mockAdmin := &mockAdminService{}

	config := &ServerConfig{
		RESTAddr:        "",
		GRPCAddr:        "127.0.0.1:0",
		GRPCUnixPath:    "",
		QUICAddr:        "",
		MCPAddr:         "",
		GRPCRoleMapping: nil, // Nil role mapping - should use default
		Logger:          slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError})),
	}

	server, err := NewMultiProtocolServer(config, mockAdmin, nil, &mockAuthHandler{})
	require.NoError(t, err)

	// Start gRPC and wait until it answers a call
	run := startGRPCUntilCleanup(t, server)
	awaitListener(t, run, "tcp", func() string { return grpcTCPAddress(server) })
	awaitServing(t, grpcTCPAddress(server))

	server.mu.RLock()
	grpcServer := server.grpcServer
	server.mu.RUnlock()

	require.NotNil(t, grpcServer, "gRPC server was not created")
}
