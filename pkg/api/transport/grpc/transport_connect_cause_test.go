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
	"net"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// endingHealthServer calls end when a health check arrives and holds the answer
// back until the caller has given up.
type endingHealthServer struct {
	pb.UnimplementedKeystoreServiceServer
	end context.CancelFunc
}

func (s *endingHealthServer) Health(ctx context.Context, _ *pb.HealthRequest) (*pb.HealthResponse, error) {
	s.end()
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestConnect_HealthFailureKeepsItsCause checks a caller can tell why the
// health check failed. gRPC reports an ended context as a status, so that
// status is the cause Connect's error has to carry.
func TestConnect_HealthFailureKeepsItsCause(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	pb.RegisterKeystoreServiceServer(srv, &endingHealthServer{end: cancel})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	cfg := transport.DefaultConfig()
	cfg.TLSEnabled = false
	cfg.Address = lis.Addr().String()
	tr, err := NewWithConfig(cfg)
	require.NoError(t, err)

	err = tr.Connect(ctx)
	require.ErrorIs(t, err, ErrConnectionFailed)
	assert.Equal(t, codes.Canceled, status.Code(err))

	// Connect has closed the connection, so there is none left to close.
	assert.Nil(t, tr.Conn())
	assert.Nil(t, tr.Client())
	assert.NoError(t, tr.Close())
}

// TestConnect_ClientFailureKeepsItsCause checks the same for an address gRPC
// cannot parse, which fails before any health check.
func TestConnect_ClientFailureKeepsItsCause(t *testing.T) {
	cfg := transport.DefaultConfig()
	cfg.TLSEnabled = false
	cfg.Address = "%zz"
	tr, err := NewWithConfig(cfg)
	require.NoError(t, err)

	err = tr.Connect(context.Background())
	require.ErrorIs(t, err, ErrConnectionFailed)
	var parseErr *url.Error
	assert.ErrorAs(t, err, &parseErr)
}

// switchedHealthServer answers health checks until it is switched off.
type switchedHealthServer struct {
	pb.UnimplementedKeystoreServiceServer
	off atomic.Bool
}

func (s *switchedHealthServer) Health(context.Context, *pb.HealthRequest) (*pb.HealthResponse, error) {
	if s.off.Load() {
		return nil, status.Error(codes.Unavailable, "switched off")
	}
	return &pb.HealthResponse{Status: "healthy"}, nil
}

// TestConnect_FailedReconnectDisconnects: a Connect that fails after one that
// succeeded leaves the transport disconnected, at whichever step it fails, and
// a later method answers with an error.
func TestConnect_FailedReconnectDisconnects(t *testing.T) {
	for name, fail := range map[string]func(*switchedHealthServer, *transport.Config){
		"health check": func(s *switchedHealthServer, _ *transport.Config) { s.off.Store(true) },
		"address":      func(_ *switchedHealthServer, cfg *transport.Config) { cfg.Address = "%zz" },
		"credentials": func(_ *switchedHealthServer, cfg *transport.Config) {
			cfg.TLSEnabled, cfg.TLSCAFile = true, "no-such-ca.pem"
		},
	} {
		t.Run(name, func(t *testing.T) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			srv := grpc.NewServer()
			healthy := &switchedHealthServer{}
			pb.RegisterKeystoreServiceServer(srv, healthy)
			go func() { _ = srv.Serve(lis) }()
			defer srv.Stop()

			cfg := transport.DefaultConfig()
			cfg.TLSEnabled = false
			cfg.Address = lis.Addr().String()
			tr, err := NewWithConfig(cfg)
			require.NoError(t, err)
			require.NoError(t, tr.Connect(context.Background()))
			first := tr.Conn()

			// A repeated Connect replaces the connection and closes the first one.
			require.NoError(t, tr.Connect(context.Background()))
			assert.Equal(t, connectivity.Shutdown, first.GetState())
			second := tr.Conn()

			fail(healthy, cfg)
			require.Error(t, tr.Connect(context.Background()))
			assert.Equal(t, connectivity.Shutdown, second.GetState())
			assert.Nil(t, tr.Conn())
			assert.Nil(t, tr.Client())

			// SubmitCredential asks only whether the transport is connected.
			_, err = tr.SubmitCredential(context.Background(), &transport.CredentialSubmitRequest{})
			require.ErrorIs(t, err, ErrNotConnected)
			_, err = tr.Health(context.Background())
			require.ErrorIs(t, err, ErrNotConnected)
			assert.NoError(t, tr.Close())
		})
	}
}
