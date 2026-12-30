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

package grpc

import (
	"context"
	"encoding/json"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// rawServerCodec hands the server the request bytes as sent and sends a
// reply's bytes as given.
type rawServerCodec struct{}

func (rawServerCodec) Marshal(v interface{}) ([]byte, error) { return *(v.(*[]byte)), nil }

func (rawServerCodec) Unmarshal(data []byte, v interface{}) error {
	*(v.(*[]byte)) = append([]byte(nil), data...)
	return nil
}

func (rawServerCodec) Name() string { return "json" }

// customCall is one call the custom service received.
type customCall struct {
	method string
	body   map[string]interface{}
}

// serveCustomService starts a gRPC server that answers every method of every
// service with {} and records what it received, and returns a transport
// connected to it.
func serveCustomService(t *testing.T) (transport.Transport, func() []customCall) {
	t.Helper()
	var (
		mu    sync.Mutex
		calls []customCall
	)
	handler := func(_ interface{}, stream grpc.ServerStream) error {
		method, _ := grpc.MethodFromServerStream(stream)
		var in []byte
		if err := stream.RecvMsg(&in); err != nil {
			return err
		}
		var body map[string]interface{}
		if err := json.Unmarshal(in, &body); err != nil {
			return err
		}
		mu.Lock()
		calls = append(calls, customCall{method: method, body: body})
		mu.Unlock()
		out := []byte("{}")
		return stream.SendMsg(&out)
	}

	serverTLS, clientTLS := adminTestTLS(t)
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)),
		grpc.ForceServerCodec(rawServerCodec{}), grpc.UnknownServiceHandler(handler))
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	tr, err := NewTransport(&transport.Config{Address: lis.Addr().String(), TLSConfig: clientTLS, Timeout: 10 * time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	return tr, func() []customCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]customCall(nil), calls...)
	}
}

// TestAdminRequest_CustomServicePathIsSentAsIs pins that an explicit service
// path (buildFullMethod) reaches its own service: the AdminService method
// check and the ACME admin field renames apply only to calls that target
// AdminService, so a custom RPC is neither refused locally nor rewritten,
// even when it shares a name with an AdminService method.
func TestAdminRequest_CustomServicePathIsSentAsIs(t *testing.T) {
	tr, received := serveCustomService(t)
	ctx := context.Background()

	_, err := tr.Request(ctx, ServiceAdmin, "/custom.v1.Custom/Ping", map[string]string{"x": "1"})
	require.NoError(t, err, "a custom RPC must reach its service")

	_, err = tr.Request(ctx, ServiceAdmin, "custom.v1.Custom/UpdateTenantUser",
		map[string]interface{}{"id": "u1", "roleIDs": []string{"r1"}})
	require.NoError(t, err)

	calls := received()
	require.Len(t, calls, 2)
	require.Equal(t, "/custom.v1.Custom/Ping", calls[0].method)
	require.Equal(t, map[string]interface{}{"x": "1"}, calls[0].body)
	require.Equal(t, "/custom.v1.Custom/UpdateTenantUser", calls[1].method)
	require.Equal(t, map[string]interface{}{"id": "u1", "roleIDs": []interface{}{"r1"}}, calls[1].body,
		"a custom RPC's fields must not be renamed to AdminService's")
}
