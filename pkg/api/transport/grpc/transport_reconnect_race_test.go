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

package grpc

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// redirectingServer is healthy and sends every CanSeal to a leader nobody
// listens at, so that the interceptor of the connection dials it.
type redirectingServer struct {
	switchedHealthServer
}

func (s *redirectingServer) CanSeal(context.Context, *pb.CanSealRequest) (*pb.CanSealResponse, error) {
	st, err := status.New(codes.FailedPrecondition, "not the leader").WithDetails(&errdetails.ErrorInfo{
		Reason:   notLeaderReason,
		Metadata: map[string]string{leaderAPIAddressAnnotationKey: "127.0.0.1:1"},
	})
	if err != nil {
		return nil, err
	}
	return nil, st.Err()
}

// reconnectTransport returns a transport connected to a redirectingServer.
func reconnectTransport(t *testing.T) *Transport {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	pb.RegisterKeystoreServiceServer(srv, &redirectingServer{})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	cfg := transport.DefaultConfig()
	cfg.TLSEnabled = false
	cfg.Address = lis.Addr().String()
	tr, err := NewWithConfig(cfg)
	require.NoError(t, err)
	require.NoError(t, tr.Connect(context.Background()))
	return tr
}

// TestConnect_ReconnectDuringCalls: a call that runs while Connect or Close
// replaces the connection answers or returns an error. It does not panic.
func TestConnect_ReconnectDuringCalls(t *testing.T) {
	const reconnects = 50
	tr := reconnectTransport(t)
	ctx := context.Background()

	done := make(chan struct{})
	var callers sync.WaitGroup
	for _, call := range []func(){
		func() {
			_, err := tr.Health(ctx)
			if code := status.Code(err); err != nil && !errors.Is(err, ErrNotConnected) && code != codes.Canceled {
				t.Errorf("Health() = %v", err)
			}
		},
		func() {
			if _, err := tr.CanSeal(ctx, "software"); err == nil {
				t.Error("CanSeal() succeeded, want an error")
			}
		},
		func() {
			_, err := tr.SubmitCredential(ctx, &transport.CredentialSubmitRequest{})
			if !errors.Is(err, ErrNotConnected) && !errors.Is(err, ErrNotSupported) {
				t.Errorf("SubmitCredential() = %v", err)
			}
		},
		func() { _, _ = tr.Conn(), tr.Client() },
	} {
		callers.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
					call()
				}
			}
		})
	}
	for i := range reconnects {
		if i%2 == 1 {
			assert.NoError(t, tr.Close())
		}
		assert.NoError(t, tr.Connect(ctx))
	}
	close(done)
	callers.Wait()

	_, err := tr.Health(ctx)
	require.NoError(t, err)
	require.NoError(t, tr.Close())
}

// TestConnect_ConcurrentConnectsKeepOneConnection: of several Connects at the
// same time one connection stays, and it is open.
func TestConnect_ConcurrentConnectsKeepOneConnection(t *testing.T) {
	tr := reconnectTransport(t)
	var connects sync.WaitGroup
	for range 8 {
		connects.Go(func() { assert.NoError(t, tr.Connect(context.Background())) })
	}
	connects.Wait()

	assert.NotEqual(t, connectivity.Shutdown, tr.Conn().GetState())
	_, err := tr.Health(context.Background())
	require.NoError(t, err)
	require.NoError(t, tr.Close())
}
