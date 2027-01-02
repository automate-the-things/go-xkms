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

package unix

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
)

// waitForGRPCServerReady polls until the socket file exists and Start has
// assigned the gRPC server field, replacing a socket-existence poll followed
// by a fixed "additional wait" sleep: the socket file appears (net.Listen)
// before the gRPC server field is assigned (grpc.NewServer under s.mu), so
// polling the socket alone does not prove the field is set yet. The field also
// proves the socket accepts connections, since Start assigns it only after
// net.Listen returned: no probe connection is needed, and none is made, because
// callers count this listener's peers and connections.
func waitForGRPCServerReady(t *testing.T, server *GRPCServer, socketPath string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(socketPath); err == nil && server.GRPCServer() != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("gRPC server on %s was not ready before the deadline", socketPath)
}

func TestNewGRPCServer_NilConfig(t *testing.T) {
	_, err := NewGRPCServer(nil)
	if err == nil {
		t.Error("Expected error for nil config")
	}
}

func TestNewGRPCServer_DefaultConfig(t *testing.T) {
	cfg := &GRPCConfig{}
	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	if server.config.SocketPath != DefaultSocketPath {
		t.Errorf("SocketPath = %v, want %v", server.config.SocketPath, DefaultSocketPath)
	}

	if server.config.SocketMode != 0660 {
		t.Errorf("SocketMode = %v, want 0660", server.config.SocketMode)
	}

	if server.config.MaxRecvMsgSize != 4*1024*1024 {
		t.Errorf("MaxRecvMsgSize = %v, want 4MB", server.config.MaxRecvMsgSize)
	}

	if server.config.MaxSendMsgSize != 4*1024*1024 {
		t.Errorf("MaxSendMsgSize = %v, want 4MB", server.config.MaxSendMsgSize)
	}

	if server.config.ConnectionTimeout != 120*time.Second {
		t.Errorf("ConnectionTimeout = %v, want 120s", server.config.ConnectionTimeout)
	}

	if server.config.MaxConcurrentStreams != 100 {
		t.Errorf("MaxConcurrentStreams = %v, want 100", server.config.MaxConcurrentStreams)
	}
}

func TestNewGRPCServer_CustomConfig(t *testing.T) {
	cfg := &GRPCConfig{
		SocketPath:           "/tmp/custom-grpc.sock",
		SocketMode:           0600,
		MaxRecvMsgSize:       8 * 1024 * 1024,
		MaxSendMsgSize:       8 * 1024 * 1024,
		ConnectionTimeout:    60 * time.Second,
		MaxConcurrentStreams: 200,
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	if server.config.SocketPath != "/tmp/custom-grpc.sock" {
		t.Errorf("SocketPath = %v, want /tmp/custom-grpc.sock", server.config.SocketPath)
	}

	if server.config.SocketMode != 0600 {
		t.Errorf("SocketMode = %v, want 0600", server.config.SocketMode)
	}

	if server.config.MaxRecvMsgSize != 8*1024*1024 {
		t.Errorf("MaxRecvMsgSize = %v, want 8MB", server.config.MaxRecvMsgSize)
	}

	if server.config.MaxSendMsgSize != 8*1024*1024 {
		t.Errorf("MaxSendMsgSize = %v, want 8MB", server.config.MaxSendMsgSize)
	}

	if server.config.ConnectionTimeout != 60*time.Second {
		t.Errorf("ConnectionTimeout = %v, want 60s", server.config.ConnectionTimeout)
	}

	if server.config.MaxConcurrentStreams != 200 {
		t.Errorf("MaxConcurrentStreams = %v, want 200", server.config.MaxConcurrentStreams)
	}
}

func TestGRPCServer_SocketPath(t *testing.T) {
	cfg := &GRPCConfig{
		SocketPath: "/tmp/test-grpc.sock",
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	if server.SocketPath() != "/tmp/test-grpc.sock" {
		t.Errorf("SocketPath() = %v, want /tmp/test-grpc.sock", server.SocketPath())
	}
}

func TestGRPCServer_StartStop(t *testing.T) {
	// Create temp directory for socket
	tmpDir, err := os.MkdirTemp("", "xkms-grpc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	socketPath := filepath.Join(tmpDir, "test-grpc.sock")

	cfg := &GRPCConfig{
		SocketPath: socketPath,
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	// Start server in goroutine
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Start()
	}()

	// Wait for the socket file to exist and the gRPC server field to be
	// assigned (indicating the server started).
	waitForGRPCServerReady(t, server, socketPath)

	// Verify we can get the gRPC server instance
	grpcSrv := server.GRPCServer()
	if grpcSrv == nil {
		t.Error("GRPCServer() returned nil")
	}

	// Stop server
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Stop(ctx); err != nil {
		t.Errorf("Stop() error = %v", err)
	}

	// Check for server errors
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("Server error: %v", err)
		}
	case <-time.After(2 * time.Second):
		// Timeout is OK, server stopped
	}
}

// beforeServeHandler is a slog.Handler that runs hook when Start logs that it
// is about to serve. Start logs that line after it assigns the gRPC server
// and before it calls Serve, on its own goroutine, so hook runs between the
// two steps on every run and not only when the timing falls that way.
type beforeServeHandler struct {
	slog.Handler
	hook func()
}

func (h beforeServeHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "Starting gRPC Unix socket server" {
		h.hook()
	}
	return h.Handler.Handle(ctx, r)
}

// startWithBeforeServe runs Start to its end with hook called just before
// Serve, and returns Start's result.
func startWithBeforeServe(t *testing.T, hook func(*GRPCServer)) error {
	t.Helper()
	tmpDir, err := os.MkdirTemp("", "xkms-grpc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })

	var server *GRPCServer
	hookRan := false
	server, err = NewGRPCServer(&GRPCConfig{
		SocketPath: filepath.Join(tmpDir, "test-grpc.sock"),
		Logger: slog.New(beforeServeHandler{
			Handler: slog.NewTextHandler(io.Discard, nil),
			hook: func() {
				hookRan = true
				hook(server)
			},
		}),
	})
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- server.Start() }()
	select {
	case startErr := <-done:
		if !hookRan {
			t.Fatalf("Start() returned %v without reaching the point before Serve", startErr)
		}
		return startErr
	case <-time.After(30 * time.Second):
		_ = server.Stop(context.Background())
		t.Fatal("Start() did not return: it is serving after the hook ran, or never ran it")
		return nil
	}
}

// TestGRPCServer_StopBeforeServe proves a Stop that lands after Start assigned
// the gRPC server and before it serves is a clean shutdown (#3940).
func TestGRPCServer_StopBeforeServe(t *testing.T) {
	err := startWithBeforeServe(t, func(server *GRPCServer) {
		if server.GRPCServer() == nil {
			t.Error("GRPCServer() returned nil just before Serve")
		}
		if err := server.Stop(context.Background()); err != nil {
			t.Errorf("Stop() error = %v", err)
		}
	})
	if err != nil {
		t.Fatalf("Start() error = %v, want nil after a clean Stop", err)
	}
}

// TestGRPCServer_ServeErrorReturned proves Start still reports a Serve error
// that no Stop caused.
func TestGRPCServer_ServeErrorReturned(t *testing.T) {
	err := startWithBeforeServe(t, func(server *GRPCServer) {
		if err := server.listener.Close(); err != nil {
			t.Errorf("listener Close() error = %v", err)
		}
	})
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Start() error = %v, want %v", err, net.ErrClosed)
	}
}

func TestGRPCServer_StartExistingSocket(t *testing.T) {
	// Create temp directory for socket
	tmpDir, err := os.MkdirTemp("", "xkms-grpc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	socketPath := filepath.Join(tmpDir, "test-grpc.sock")

	// Create an existing socket file
	f, err := os.Create(socketPath)
	if err != nil {
		t.Fatalf("Failed to create socket file: %v", err)
	}
	_ = f.Close()

	// Get initial file info
	initialInfo, err := os.Stat(socketPath)
	if err != nil {
		t.Fatalf("Failed to stat initial socket file: %v", err)
	}

	cfg := &GRPCConfig{
		SocketPath: socketPath,
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	// Start server in goroutine - should remove existing file
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Start()
	}()

	// Wait for socket to be recreated (new socket will have different inode)
	// and for the gRPC server field to be assigned.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		newInfo, err := os.Stat(socketPath)
		if err == nil && !os.SameFile(initialInfo, newInfo) && server.GRPCServer() != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Stop server
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Stop(ctx); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
}

func TestGRPCServer_StopWithoutStart(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "xkms-grpc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	cfg := &GRPCConfig{
		SocketPath: filepath.Join(tmpDir, "test-grpc.sock"),
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	// Stop server without starting - should not error
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Stop(ctx); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
}

// TestGRPCServer_StopBeforeStart verifies the Stop/Start race guard: when
// Stop runs before Start has created the underlying gRPC server, a
// subsequent Start must return promptly instead of serving a listener that
// nothing can ever stop (which would hang the daemon's shutdown WaitGroup).
func TestGRPCServer_StopBeforeStart(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "xkms-grpc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	cfg := &GRPCConfig{
		SocketPath: filepath.Join(tmpDir, "test-grpc.sock"),
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	// Stop first — simulates Shutdown winning the race against the
	// startUnix goroutine before Start assigned the gRPC server.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Stop(ctx); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}

	// Start after Stop must return quickly as a clean shutdown, not
	// block in Serve.
	done := make(chan error, 1)
	go func() { done <- server.Start() }()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Start() after Stop() error = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start() after Stop() did not return; stopped guard not honored")
	}

	// The socket must not be left behind.
	if _, err := os.Stat(cfg.SocketPath); !os.IsNotExist(err) {
		t.Errorf("socket file still exists after Start-after-Stop, stat err = %v", err)
	}
}

func TestGRPCServer_StartInvalidSocketPath(t *testing.T) {
	// Use a path under /dev/null which cannot have subdirectories
	cfg := &GRPCConfig{
		SocketPath: "/dev/null/test-grpc.sock",
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	err = server.Start()
	if err == nil {
		_ = server.Stop(context.Background())
		t.Error("Expected error when creating socket with invalid path")
	}
}

func TestGRPCServer_ClientConnection(t *testing.T) {
	// Create temp directory for socket
	tmpDir, err := os.MkdirTemp("", "xkms-grpc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	socketPath := filepath.Join(tmpDir, "test-grpc.sock")

	cfg := &GRPCConfig{
		SocketPath: socketPath,
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	// Start server in goroutine
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Start()
	}()

	waitForGRPCServerReady(t, server, socketPath)

	// Create a client connection
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := grpc.NewClient("unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		_ = server.Stop(context.Background())
		t.Fatalf("Failed to connect to gRPC server: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Create a client
	client := pb.NewKeystoreServiceClient(conn)

	// Make a simple Health RPC call
	healthReq := &pb.HealthRequest{}
	healthResp, err := client.Health(ctx, healthReq)
	if err != nil {
		_ = server.Stop(context.Background())
		t.Fatalf("Health RPC failed: %v", err)
	}

	if healthResp.Status != "healthy" {
		t.Errorf("Expected status 'healthy', got '%s'", healthResp.Status)
	}

	// Stop server
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopCancel()

	if err := server.Stop(stopCtx); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
}

func TestGRPCServer_MultipleClients(t *testing.T) {
	// Create temp directory for socket
	tmpDir, err := os.MkdirTemp("", "xkms-grpc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	socketPath := filepath.Join(tmpDir, "test-grpc.sock")

	cfg := &GRPCConfig{
		SocketPath: socketPath,
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	// Start server
	go func() {
		_ = server.Start()
	}()

	waitForGRPCServerReady(t, server, socketPath)

	// Create multiple clients
	numClients := 5
	doneCh := make(chan error, numClients)

	for i := 0; i < numClients; i++ {
		go func(clientID int) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := grpc.NewClient("unix://"+socketPath,
				grpc.WithTransportCredentials(insecure.NewCredentials()),
			)
			if err != nil {
				doneCh <- err
				return
			}
			defer func() { _ = conn.Close() }()

			client := pb.NewKeystoreServiceClient(conn)

			// Make Health RPC call
			_, err = client.Health(ctx, &pb.HealthRequest{})
			doneCh <- err
		}(i)
	}

	// Wait for all clients to finish
	for i := 0; i < numClients; i++ {
		select {
		case err := <-doneCh:
			if err != nil {
				t.Errorf("Client %d error: %v", i, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("Client %d timed out", i)
		}
	}

	// Stop server
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Stop(ctx); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
}

func TestGRPCServer_GracefulStopTimeout(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "xkms-grpc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	socketPath := filepath.Join(tmpDir, "test-grpc.sock")

	cfg := &GRPCConfig{
		SocketPath: socketPath,
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	// Start server
	go func() {
		_ = server.Start()
	}()

	waitForGRPCServerReady(t, server, socketPath)

	// Stop server with a very short timeout to trigger timeout path
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
	defer cancel()

	// Should not return error even on timeout
	if err := server.Stop(ctx); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
}

func TestGRPCServer_SocketPermissions(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "xkms-grpc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	socketPath := filepath.Join(tmpDir, "test-grpc.sock")

	cfg := &GRPCConfig{
		SocketPath: socketPath,
		SocketMode: 0640,
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	// Start server
	go func() {
		_ = server.Start()
	}()

	// Wait for the socket to reach the configured mode, not merely to
	// exist: Start() creates the socket via net.Listen and chmods it as a
	// separate second step, so an existence poll can observe the socket at
	// the umask-default mode inside that window (#357). Polling for the
	// asserted condition removes the mid-construction read while still
	// failing at the deadline if the server never sets the mode.
	deadline := time.Now().Add(5 * time.Second)
	var mode os.FileMode
	statted := false
	for time.Now().Before(deadline) {
		if info, err := os.Stat(socketPath); err == nil {
			statted = true
			mode = info.Mode() & os.ModePerm
			if mode == 0640 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	if !statted {
		t.Fatalf("Socket was not created before the deadline")
	}
	if mode != 0640 {
		t.Errorf("Socket permissions = %o, want 0640", mode)
	}

	// Stop server
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Stop(ctx); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
}

func TestGRPCServer_MessageSizeLimits(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "xkms-grpc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	socketPath := filepath.Join(tmpDir, "test-grpc.sock")

	// Set small message size limits for testing
	cfg := &GRPCConfig{
		SocketPath:     socketPath,
		MaxRecvMsgSize: 1024, // 1KB
		MaxSendMsgSize: 1024, // 1KB
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	if server.config.MaxRecvMsgSize != 1024 {
		t.Errorf("MaxRecvMsgSize = %v, want 1024", server.config.MaxRecvMsgSize)
	}

	if server.config.MaxSendMsgSize != 1024 {
		t.Errorf("MaxSendMsgSize = %v, want 1024", server.config.MaxSendMsgSize)
	}

	// Start server
	go func() {
		_ = server.Start()
	}()

	waitForGRPCServerReady(t, server, socketPath)

	// Stop server
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Stop(ctx); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
}

func TestGRPCServer_ConcurrentStreamLimit(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "xkms-grpc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	socketPath := filepath.Join(tmpDir, "test-grpc.sock")

	cfg := &GRPCConfig{
		SocketPath:           socketPath,
		MaxConcurrentStreams: 10,
	}

	server, err := NewGRPCServer(cfg)
	if err != nil {
		t.Fatalf("NewGRPCServer() error = %v", err)
	}

	if server.config.MaxConcurrentStreams != 10 {
		t.Errorf("MaxConcurrentStreams = %v, want 10", server.config.MaxConcurrentStreams)
	}

	// Start server
	go func() {
		_ = server.Start()
	}()

	waitForGRPCServerReady(t, server, socketPath)

	// Stop server
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Stop(ctx); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
}
