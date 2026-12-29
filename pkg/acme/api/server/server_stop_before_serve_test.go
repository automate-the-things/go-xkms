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
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	grpcTCPListeningLine  = "gRPC server listening on TCP"
	grpcUnixListeningLine = "gRPC server listening on Unix socket"

	// startGRPCReturnLimit bounds the wait for startGRPC to return. It only
	// ends a run that has already failed; no passing run depends on it.
	startGRPCReturnLimit = 10 * time.Second
)

// logLineHook is a slog.Handler that runs a function, on the goroutine that
// logs, for each message it has one for. startGRPC logs that a listener is
// listening after it has assigned the gRPC server and before it calls Serve,
// holding no lock, so a hook on that line acts exactly between the two.
type logLineHook struct {
	hooks map[string]func()
}

func (h *logLineHook) Enabled(context.Context, slog.Level) bool { return true }

func (h *logLineHook) Handle(_ context.Context, record slog.Record) error {
	if hook, ok := h.hooks[record.Message]; ok {
		hook()
	}
	return nil
}

func (h *logLineHook) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *logLineHook) WithGroup(string) slog.Handler { return h }

// newHookedGRPCServer returns a server with the given gRPC listeners and the
// handler its log lines go to.
func newHookedGRPCServer(t *testing.T, tcpAddr, unixPath string) (*MultiProtocolServer, *logLineHook) {
	t.Helper()

	handler := &logLineHook{hooks: map[string]func(){}}
	server, err := NewMultiProtocolServer(&ServerConfig{
		GRPCAddr:        tcpAddr,
		GRPCUnixPath:    unixPath,
		Logger:          slog.New(handler),
		GRPCRoleMapping: DefaultRoleMapping(),
	}, &mockAdminService{}, nil, &mockAuthHandler{})
	require.NoError(t, err)
	return server, handler
}

// runStartGRPC runs startGRPC on a goroutine and returns the channel its
// result arrives on.
func runStartGRPC(server *MultiProtocolServer) <-chan error {
	result := make(chan error, 1)
	go func() { result <- server.startGRPC(context.Background()) }()
	return result
}

// awaitStartGRPC returns what startGRPC returned, and fails the test if it
// stays blocked.
func awaitStartGRPC(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(startGRPCReturnLimit):
		require.FailNow(t, "startGRPC is still blocked after its listeners ended")
		return nil
	}
}

// awaitServing returns once the gRPC server at target has answered a call,
// which only a server inside Serve can do. The call names a service that does
// not exist, so the answer is the server's own and needs no identity.
func awaitServing(t *testing.T, target string) {
	t.Helper()

	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func() { assert.NoError(t, conn.Close()) }()

	ctx, cancel := context.WithTimeout(context.Background(), startGRPCReturnLimit)
	defer cancel()
	err = conn.Invoke(ctx, "/none.Service/None", &emptypb.Empty{}, &emptypb.Empty{}, grpc.WaitForReady(true))
	require.Equal(t, codes.Unimplemented, status.Code(err), "the server at %s did not answer: %v", target, err)
}

// TestStartGRPC_StopBeforeServe_TCP stops the TCP server after it is assigned
// and before Serve is called: that is an ordinary shutdown, not an error.
func TestStartGRPC_StopBeforeServe_TCP(t *testing.T) {
	server, handler := newHookedGRPCServer(t, "127.0.0.1:0", "")
	stopped := false
	handler.hooks[grpcTCPListeningLine] = func() {
		server.grpcServer.GracefulStop()
		stopped = true
	}

	require.NoError(t, awaitStartGRPC(t, runStartGRPC(server)))
	require.True(t, stopped, "the server was not stopped before Serve")
}

// TestStartGRPC_StopBeforeServe_Unix is the same stop on the Unix socket.
func TestStartGRPC_StopBeforeServe_Unix(t *testing.T) {
	server, handler := newHookedGRPCServer(t, "", filepath.Join(t.TempDir(), "grpc.sock"))
	stopped := false
	handler.hooks[grpcUnixListeningLine] = func() {
		server.grpcUnixServer.GracefulStop()
		stopped = true
	}

	require.NoError(t, awaitStartGRPC(t, runStartGRPC(server)))
	require.True(t, stopped, "the server was not stopped before Serve")
}

// TestStartGRPC_ShutdownBeforeUnixServe shuts the whole server down while the
// Unix socket server has not reached Serve and the TCP server may have:
// startGRPC returns nil when both have ended.
func TestStartGRPC_ShutdownBeforeUnixServe(t *testing.T) {
	server, handler := newHookedGRPCServer(t, "127.0.0.1:0", filepath.Join(t.TempDir(), "grpc.sock"))
	server.running.Store(true)
	var shutdownErr error
	handler.hooks[grpcUnixListeningLine] = func() {
		shutdownErr = server.Shutdown(context.Background())
	}

	require.NoError(t, awaitStartGRPC(t, runStartGRPC(server)))
	require.NoError(t, shutdownErr)
	require.False(t, server.Running())
}

// TestStartGRPC_ReturnsAfterNormalStop stops both servers while they serve.
// Serve then returns nil, and startGRPC returns once the last one has ended.
func TestStartGRPC_ReturnsAfterNormalStop(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "grpc.sock")
	server, handler := newHookedGRPCServer(t, "127.0.0.1:0", socket)
	listening := make(chan struct{})
	handler.hooks[grpcUnixListeningLine] = func() { close(listening) }

	result := runStartGRPC(server)
	select {
	case <-listening:
	case err := <-result:
		require.FailNow(t, "startGRPC returned before it listened", "error: %v", err)
	}
	awaitServing(t, server.grpcListener.Addr().String())
	awaitServing(t, "unix:"+socket)

	server.grpcServer.GracefulStop()
	// One listener has ended and the other still serves.
	awaitServing(t, "unix:"+socket)
	select {
	case err := <-result:
		require.FailNow(t, "startGRPC returned while the Unix socket was served", "error: %v", err)
	default:
	}

	server.grpcUnixServer.GracefulStop()
	require.NoError(t, awaitStartGRPC(t, result))
}

// TestShutdown_ReturnsAfterStart starts the whole server and shuts it down:
// Shutdown waits for startGRPC, so it returns only if startGRPC does.
func TestShutdown_ReturnsAfterStart(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "grpc.sock")
	server, _ := newHookedGRPCServer(t, "127.0.0.1:0", socket)
	server.config.RESTAddr = "127.0.0.1:0"
	server.config.MCPAddr = "127.0.0.1:0"

	require.NoError(t, server.Start(context.Background()))
	awaitServing(t, "unix:"+socket)

	result := make(chan error, 1)
	go func() { result <- server.Shutdown(context.Background()) }()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(startGRPCReturnLimit):
		require.FailNow(t, "Shutdown is still waiting for startGRPC")
	}
}

// TestStartGRPC_ServeErrorIsReturned closes a listener before Serve accepts on
// it. That is not a stop: the error is returned at once, also while the other
// listener is still served.
func TestStartGRPC_ServeErrorIsReturned(t *testing.T) {
	t.Run("TCP", func(t *testing.T) {
		server, handler := newHookedGRPCServer(t, "127.0.0.1:0", filepath.Join(t.TempDir(), "grpc.sock"))
		var closeErr error
		handler.hooks[grpcTCPListeningLine] = func() { closeErr = server.grpcListener.Close() }

		err := awaitStartGRPC(t, runStartGRPC(server))
		require.NoError(t, closeErr)
		require.ErrorContains(t, err, "gRPC TCP listener error")
		server.grpcUnixServer.Stop()
	})

	t.Run("Unix", func(t *testing.T) {
		server, handler := newHookedGRPCServer(t, "127.0.0.1:0", filepath.Join(t.TempDir(), "grpc.sock"))
		var closeErr error
		handler.hooks[grpcUnixListeningLine] = func() { closeErr = server.grpcUnixListener.Close() }

		err := awaitStartGRPC(t, runStartGRPC(server))
		require.NoError(t, closeErr)
		require.ErrorContains(t, err, "gRPC Unix listener error")
		server.grpcServer.Stop()
	})
}
