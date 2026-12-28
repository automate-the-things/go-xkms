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

package unix

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
)

// TestGRPCServer_DisabledIssueAKCertificateAnsweredAsUnknown serves the Unix
// listener itself behind an interceptor that denies every call it sees. The
// disabled IssueAKCertificate RPC never reaches the interceptor and is
// answered Unimplemented, as an unknown RPC is, while IssueEKCertificate
// reaches it: the listener registers the same filtered KeystoreService
// descriptor as the TCP one (#3140).
func TestGRPCServer_DisabledIssueAKCertificateAnsweredAsUnknown(t *testing.T) {
	socketPath := filepath.Join(privateSocketDir(t), "disabled-ak.sock")
	var (
		mu   sync.Mutex
		seen []string
	)
	deny := func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		mu.Lock()
		seen = append(seen, info.FullMethod)
		mu.Unlock()
		return nil, status.Error(codes.PermissionDenied, "denied by the permission gate")
	}
	server, err := NewGRPCServer(&GRPCConfig{
		SocketPath:        socketPath,
		UnaryInterceptors: []grpc.UnaryServerInterceptor{deny},
	})
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() { errCh <- server.Start() }()
	waitForGRPCServerReady(t, server, socketPath)
	defer func() { _ = server.Stop(context.Background()) }()

	conn, err := grpc.NewClient("unix://"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	invoke := func(method string) codes.Code {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := conn.Invoke(ctx, method, &pb.IssueAKCertificateRequest{
			CommonName: "ak", PublicKey: []byte("key"),
		}, &pb.IssueAKCertificateResponse{})
		return status.Code(err)
	}

	unknown := "/" + pb.KeystoreService_ServiceDesc.ServiceName + "/NoSuchMethod"
	assert.Equal(t, codes.Unimplemented, invoke(unknown), "an unknown RPC")
	assert.Equal(t, codes.Unimplemented, invoke(pb.KeystoreService_IssueAKCertificate_FullMethodName),
		"the disabled IssueAKCertificate RPC must be answered as an unknown one")
	assert.Equal(t, codes.PermissionDenied, invoke(pb.KeystoreService_IssueEKCertificate_FullMethodName),
		"a registered RPC must reach the interceptor")

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{pb.KeystoreService_IssueEKCertificate_FullMethodName}, seen,
		"only the registered RPC may reach the interceptor")
}
