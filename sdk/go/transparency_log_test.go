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

package xkms_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	grpcapi "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	restapi "github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// newTransparencyLogClient connects an embedded client to svc.
func newTransparencyLogClient(t *testing.T, svc *pkgxkms.XKMSService) transport.Client {
	t.Helper()
	tr, err := embedded.New(svc)
	require.NoError(t, err)
	require.NoError(t, tr.Connect(context.Background()))
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })
	return tr
}

func TestTransparencyLog_RoundTrip(t *testing.T) {
	svc, _ := tlogtest.NewService(t, auth.ActionGet, auth.ActionAppendExternal)
	tlogtest.RoundTrip(auth.WithIdentity(context.Background(), tlogtest.Caller()), t, newTransparencyLogClient(t, svc))
}

// refusedAs asserts err is a T under its SDK name.
func refusedAs[T error](t *testing.T, err error) {
	t.Helper()
	var want T
	assert.ErrorAs(t, err, &want)
}

// TestTransparencyLog_TypedRefusals proves an application tells the refusals
// apart by their SDK names.
func TestTransparencyLog_TypedRefusals(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), tlogtest.Caller())
	svc, _ := tlogtest.NewService(t, typedRefusalActions...)
	c := newTransparencyLogClient(t, svc)
	checkTypedRefusals(ctx, t, c)

	for name, call := range tlogtest.Calls(context.Background(), c, "") {
		assert.ErrorIs(t, call(), xkms.ErrTransparencyLogUnauthenticated, name)
	}
	for name, call := range tlogtest.Calls(ctx, newTransparencyLogClient(t, &pkgxkms.XKMSService{}), "") {
		assert.ErrorIs(t, call(), xkms.ErrTransparencyLogNotConfigured, name)
	}
}

// TestTransparencyLog_TypedRefusalsRemote proves a client of a server tells
// the refusals apart by the same names, over gRPC and over REST.
func TestTransparencyLog_TypedRefusalsRemote(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for name, serve := range map[xkms.Protocol]func(*testing.T, *pkgxkms.XKMSService, *auth.Authorizer) string{
		xkms.ProtocolGRPC: serveTransparencyLogGRPC,
		xkms.ProtocolREST: serveTransparencyLogREST,
	} {
		t.Run(string(name), func(t *testing.T) {
			dial := func(svc *pkgxkms.XKMSService, authorizer *auth.Authorizer) xkms.Client {
				c, err := xkms.New(&xkms.BackendConfig{Protocol: name, Address: serve(t, svc, authorizer)})
				require.NoError(t, err)
				t.Cleanup(func() { assert.NoError(t, c.Close()) })
				require.NoError(t, c.Connect(ctx))
				return c
			}
			svc, authorizer := tlogtest.NewService(t, typedRefusalActions...)
			checkTypedRefusals(ctx, t, dial(svc, authorizer))

			for call, refused := range tlogtest.Calls(ctx, dial(&pkgxkms.XKMSService{}, authorizer), "") {
				assert.ErrorIs(t, refused(), xkms.ErrTransparencyLogNotConfigured, call)
			}
		})
	}
}

func serveTransparencyLogGRPC(t *testing.T, svc *pkgxkms.XKMSService, authorizer *auth.Authorizer) string {
	t.Helper()
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		return next(auth.WithIdentity(ctx, tlogtest.Caller()), req)
	}))
	pb.RegisterKeystoreServiceServer(srv, grpcapi.NewService(authorizer, nil, svc))
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		assert.NoError(t, <-served)
	})
	return lis.Addr().String()
}

func serveTransparencyLogREST(t *testing.T, svc *pkgxkms.XKMSService, _ *auth.Authorizer) string {
	t.Helper()
	h := restapi.NewTransparencyLogHandlers(svc)
	router := chi.NewRouter()
	router.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		_, err := w.Write([]byte(`{"status":"healthy"}`))
		assert.NoError(t, err)
	})
	router.Route("/api/v1/transparency-log/{log}", func(r chi.Router) {
		r.Post("/entries", h.AppendHandler)
		r.Get("/head", h.HeadHandler)
		r.Get("/inclusion-proof", h.InclusionProofHandler)
		r.Get("/consistency-proof", h.ConsistencyProofHandler)
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		router.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), tlogtest.Caller())))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// typedRefusalActions are the permissions checkTypedRefusals calls with.
var typedRefusalActions = []string{auth.ActionGet, auth.ActionAppendExternal, auth.ActionRevokeManifestHead}

// checkTypedRefusals asserts each refusal of c, a client of a service without
// any log, by its SDK name.
func checkTypedRefusals(ctx context.Context, t *testing.T, c xkms.TransparencyLogService) {
	t.Helper()
	_, err := c.TransparencyLogHead(ctx, &transport.TransparencyLogHeadRequest{Log: xkms.TransparencyLogExternal})
	refusedAs[*xkms.TransparencyLogNotFoundError](t, err)

	doc := transport.TransparencyLogAppendRequest{
		Kind: xkms.TransparencyLogKindExternal, Event: "deploy", SHA256: tlogtest.SHA256,
	}
	appended, err := c.TransparencyLogAppend(ctx, &doc)
	require.NoError(t, err)
	assert.Equal(t, xkms.TransparencyLogExternal, appended.Log)

	refuse := func(edit func(*transport.TransparencyLogAppendRequest)) error {
		req := doc
		edit(&req)
		_, err := c.TransparencyLogAppend(ctx, &req)
		return err
	}
	refusedAs[*xkms.TransparencyLogReservedKindError](t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.Kind = "cert-issued" }))
	refusedAs[*xkms.TransparencyLogUnknownKindError](t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.Kind = "other" }))
	refusedAs[*xkms.TransparencyLogOfKindError](t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.Log = xkms.TransparencyLogManifest }))
	refusedAs[*xkms.TransparencyLogTenantError](t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.TenantID = tlogtest.ForeignTenant }))

	err = refuse(func(r *transport.TransparencyLogAppendRequest) { r.SHA256 = "ab" })
	refusedAs[*xkms.TransparencyLogInvalidEntryError](t, err)
	assert.ErrorIs(t, err, xkms.ErrTransparencyLogDigest)
	assert.ErrorIs(t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.Event = "" }), xkms.ErrTransparencyLogEvent)
	assert.ErrorIs(t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.Reason = "x" }), xkms.ErrTransparencyLogField)
	assert.ErrorIs(t, refuse(func(r *transport.TransparencyLogAppendRequest) {
		r.Kind, r.Event = xkms.TransparencyLogKindManifestHeadRevoked, ""
	}), xkms.ErrTransparencyLogReason)

	_, err = c.TransparencyLogInclusionProof(ctx, &transport.TransparencyLogInclusionProofRequest{Log: xkms.TransparencyLogExternal, Index: 1, Size: 1})
	refusedAs[*xkms.TransparencyLogIndexOutOfRangeError](t, err)
	_, err = c.TransparencyLogConsistencyProof(ctx, &transport.TransparencyLogConsistencyProofRequest{Log: xkms.TransparencyLogExternal, Size1: 1, Size2: 9})
	refusedAs[*xkms.TransparencyLogSizeOutOfRangeError](t, err)
}
