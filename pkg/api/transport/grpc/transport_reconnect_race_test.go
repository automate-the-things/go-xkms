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

// reconnectDuring runs each call in a loop of its own while the transport is
// closed and connected again. Every call runs at least once.
func reconnectDuring(t *testing.T, tr *Transport, calls ...func()) {
	t.Helper()
	const reconnects = 50
	ctx := context.Background()

	done := make(chan struct{})
	var callers sync.WaitGroup
	for _, call := range calls {
		callers.Go(func() {
			for {
				call()
				select {
				case <-done:
					return
				default:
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

// TestConnect_ReconnectDuringCalls: a call that runs while Connect or Close
// replaces the connection answers or returns an error. It does not panic.
func TestConnect_ReconnectDuringCalls(t *testing.T) {
	tr := reconnectTransport(t)
	ctx := context.Background()

	reconnectDuring(t, tr,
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
	)
}

// TestConnect_ReconnectDuringServiceCalls: the methods outside transport.go
// take the client once too. The server implements none of them, so a call
// reaches it and is refused, ends with the connection it began on, or finds
// no connection.
func TestConnect_ReconnectDuringServiceCalls(t *testing.T) {
	ctx := context.Background()
	for name, call := range map[string]func(*Transport) error{
		"Hash": func(tr *Transport) error {
			_, err := tr.Hash(ctx, &transport.HashRequest{})
			return err
		},
		"GetKeyPolicy": func(tr *Transport) error {
			_, err := tr.GetKeyPolicy(ctx, &transport.KeyManagementRequest{})
			return err
		},
		"ListAttestationReferenceValues": func(tr *Transport) error {
			_, err := tr.ListAttestationReferenceValues(ctx)
			return err
		},
		"CryptoPolicyGet": func(tr *Transport) error {
			_, err := tr.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{})
			return err
		},
		"CryptoPolicySet": func(tr *Transport) error {
			_, err := tr.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{})
			return err
		},
		"OIDCCredentialList": func(tr *Transport) error {
			_, err := tr.OIDCCredentialList(ctx, &transport.OIDCCredentialListRequest{})
			return err
		},
		"PKCS11StatePut": func(tr *Transport) error {
			_, err := tr.PKCS11StatePut(ctx, &transport.PKCS11StatePutRequest{})
			return err
		},
		"PKCS11StatePutIfAbsent": func(tr *Transport) error {
			_, err := tr.PKCS11StatePutIfAbsent(ctx, &transport.PKCS11StatePutIfAbsentRequest{})
			return err
		},
		"PKCS11StateCAS": func(tr *Transport) error {
			_, err := tr.PKCS11StateCAS(ctx, &transport.PKCS11StateCASRequest{})
			return err
		},
		"PKCS11StateCAD": func(tr *Transport) error {
			_, err := tr.PKCS11StateCAD(ctx, &transport.PKCS11StateCADRequest{})
			return err
		},
		"PKCS11StateGet": func(tr *Transport) error {
			_, err := tr.PKCS11StateGet(ctx, &transport.PKCS11StateGetRequest{})
			return err
		},
		"PKCS11StateDelete": func(tr *Transport) error {
			_, err := tr.PKCS11StateDelete(ctx, &transport.PKCS11StateDeleteRequest{})
			return err
		},
		"PKCS11StateList": func(tr *Transport) error {
			_, err := tr.PKCS11StateList(ctx, &transport.PKCS11StateListRequest{})
			return err
		},
		"ListSigningKeyBindings": func(tr *Transport) error {
			_, err := tr.ListSigningKeyBindings(ctx)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			tr := reconnectTransport(t)
			reconnectDuring(t, tr, func() {
				err := call(tr)
				if code := status.Code(err); !errors.Is(err, ErrNotConnected) && code != codes.Unimplemented && code != codes.Canceled {
					t.Errorf("%s() = %v", name, err)
				}
			})
		})
	}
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
