// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

// Package peercred drives Unix-socket peer admission end to end: the
// in-process Unix-socket gRPC server asks its qrdbsdk.Authorizer whether
// each connecting peer is admitted, and a refused peer's call fails.
package peercred

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/unix"
)

// startServer runs the Unix-socket gRPC server with the given peer
// admission authorizer on a private socket and returns the socket path.
func startServer(t *testing.T, admission *unix.PeerCredentialPolicy) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	socketPath := filepath.Join(dir, "peercred.sock")

	server, err := unix.NewGRPCServer(&unix.GRPCConfig{
		SocketPath:    socketPath,
		PeerAdmission: admission,
	})
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() { errCh <- server.Start() }()
	t.Cleanup(func() { _ = server.Stop(context.Background()) })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-errCh:
			t.Fatalf("server stopped before it was ready: %v", err)
		default:
		}
		if _, err := os.Stat(socketPath); err == nil && server.GRPCServer() != nil {
			return socketPath
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("gRPC server on %s was not ready before the deadline", socketPath)
	return ""
}

// healthCall makes one Health call over the socket.
func healthCall(t *testing.T, socketPath string) (*pb.HealthResponse, error) {
	t.Helper()
	conn, err := grpc.NewClient("unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return pb.NewKeystoreServiceClient(conn).Health(ctx, &pb.HealthRequest{})
}

func TestPeerAdmission_AuthorizerAdmitsOwnUID(t *testing.T) {
	ownUID := uint32(os.Geteuid())
	socketPath := startServer(t, unix.NewExclusivePeerCredentialPolicy([]uint32{ownUID}, nil))

	resp, err := healthCall(t, socketPath)
	require.NoError(t, err, "a peer the authorizer admits must be served")
	require.Equal(t, "healthy", resp.Status)
}

func TestPeerAdmission_AuthorizerRefusesPeer(t *testing.T) {
	otherUID := uint32(os.Geteuid()) + 1
	socketPath := startServer(t, unix.NewExclusivePeerCredentialPolicy([]uint32{otherUID}, nil))

	_, err := healthCall(t, socketPath)
	require.Error(t, err, "a peer the authorizer refuses must not be served")
	require.Equal(t, codes.Unavailable, status.Code(err), "refusal: %v", err)
}
