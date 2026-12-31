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

package transport_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	grpcapi "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	restapi "github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	resttransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// tlogDomain is the ErrorInfo domain of the transparency log reasons.
const tlogDomain = "xkms.transparency-log"

// failingNode is a node whose logs answer every head with err.
type failingNode struct {
	qrdbtransport.VlogClient
	err error
}

func (n *failingNode) Vlog() qrdbtransport.VlogClient { return n }
func (n *failingNode) CallerScopedListing() bool      { return true }
func (n *failingNode) VlogHead(context.Context, *vlogwire.LogRequest) (*vlogwire.Head, error) {
	return nil, n.err
}

func dialGRPC(t *testing.T, service pb.KeystoreServiceServer) transport.TransparencyLogService {
	t.Helper()
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		return next(auth.WithIdentity(ctx, tlogtest.Caller()), req)
	}))
	pb.RegisterKeystoreServiceServer(srv, service)
	lis := bufconn.Listen(1 << 20)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		assert.NoError(t, <-served)
	})
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	return pbconv.TransparencyLogClient{Client: pb.NewKeystoreServiceClient(conn)}
}

func dialREST(ctx context.Context, t *testing.T, head http.HandlerFunc) transport.TransparencyLogService {
	t.Helper()
	router := chi.NewRouter()
	router.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		_, err := w.Write([]byte(`{"status":"healthy"}`))
		assert.NoError(t, err)
	})
	router.Get(wire.TransparencyLogPath+"/{log}/head", func(w http.ResponseWriter, r *http.Request) {
		head(w, r.WithContext(auth.WithIdentity(r.Context(), tlogtest.Caller())))
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	tr, err := resttransport.New(transport.WithAddress(srv.URL))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })
	require.NoError(t, tr.Connect(ctx))
	return tr
}

func headError(ctx context.Context, client transport.TransparencyLogService) error {
	_, err := client.TransparencyLogHead(ctx, &transport.TransparencyLogHeadRequest{Log: tlog.LogExternal})
	return err
}

// is asserts an error matches sentinel.
func is(sentinel error) func(*testing.T, error) {
	return func(t *testing.T, err error) {
		t.Helper()
		assert.ErrorIs(t, err, sentinel)
	}
}

// as asserts an error's chain holds want.
func as[T error](want T) func(*testing.T, error) {
	return func(t *testing.T, err error) {
		t.Helper()
		var got T
		require.ErrorAs(t, err, &got)
		assert.Equal(t, want, got)
	}
}

type tlogErrorCase struct {
	err    error
	code   codes.Code
	remote func(*testing.T, error)
}

func tlogErrorCases() map[string]tlogErrorCase {
	notFound := &tlog.LogNotFoundError{}
	notFound.ID.TenantID, notFound.ID.Database, notFound.ID.Log = tlogtest.Tenant, "db", "external"
	entry := func(cause error) *tlog.InvalidEntryError {
		return &tlog.InvalidEntryError{Kind: "external", Field: "sha256", Err: cause}
	}
	same := func(err error, code codes.Code, remote func(*testing.T, error)) tlogErrorCase {
		return tlogErrorCase{err: err, code: code, remote: remote}
	}
	index := &tlog.IndexOutOfRangeError{Index: math.MaxUint64, Size: 0}
	size := &tlog.SizeOutOfRangeError{Size: 9, Limit: 2}
	reserved := &tlog.ReservedKindError{Kind: "cert-issued"}
	unknown := &tlog.UnknownKindError{Kind: ""}
	ofKind := &xkms.LogOfKindError{Kind: "external", Log: "manifest", Want: "external"}
	name := &tlog.InvalidLogNameError{Field: "log", Name: "a \"b\"\n\u00e9"}
	key := &tlog.UnsupportedKeyError{CA: "issuing", Key: "RSA-2048", Requested: qrdbsdk.HeadSignatureECDSAP256SHA256}
	return map[string]tlogErrorCase{
		"tenant": same(&xkms.TenantBindingError{Op: "op", CallerTenantID: tlogtest.Tenant, TargetTenantID: tlogtest.ForeignTenant},
			codes.NotFound, func(t *testing.T, err error) {
				t.Helper()
				as(&xkms.TenantBindingError{})(t, err)
				is(qrdbsdk.ErrTenantMissing)(t, err)
			}),
		"not found":           same(notFound, codes.NotFound, as(notFound)),
		"reserved kind":       same(reserved, codes.InvalidArgument, as(reserved)),
		"unknown kind":        same(unknown, codes.InvalidArgument, as(unknown)),
		"of kind":             same(ofKind, codes.InvalidArgument, as(ofKind)),
		"invalid name":        same(name, codes.InvalidArgument, as(name)),
		"index out of range":  same(index, codes.InvalidArgument, as(index)),
		"size out of range":   same(size, codes.InvalidArgument, as(size)),
		"unsupported key":     same(key, codes.FailedPrecondition, as(key)),
		"entry digest":        same(entry(tlog.ErrDigestInvalid), codes.InvalidArgument, as(entry(tlog.ErrDigestInvalid))),
		"entry SPIFFE ID":     same(entry(tlog.ErrSPIFFEIDInvalid), codes.InvalidArgument, as(entry(tlog.ErrSPIFFEIDInvalid))),
		"entry event":         same(entry(tlog.ErrEventInvalid), codes.InvalidArgument, as(entry(tlog.ErrEventInvalid))),
		"entry reason":        same(entry(tlog.ErrReasonEmpty), codes.InvalidArgument, as(entry(tlog.ErrReasonEmpty))),
		"entry field of kind": same(entry(tlog.ErrFieldNotOfKind), codes.InvalidArgument, as(entry(tlog.ErrFieldNotOfKind))),
		"entry of an unnamed cause": same(entry(errors.New("other")), codes.InvalidArgument, func(t *testing.T, err error) {
			t.Helper()
			var got *tlog.InvalidEntryError
			require.ErrorAs(t, err, &got)
			assert.Equal(t, "external", got.Kind)
			assert.Equal(t, "sha256", got.Field)
			assert.Equal(t, err.Error(), got.Err.Error(), "the cause is the transport's error")
			assert.NotErrorIs(t, err, tlog.ErrDigestInvalid)
		}),
		"permission denied": same(&qrdbsdk.PermissionDeniedError{
			Resource: auth.ResourceTransparencyLog, Action: auth.ActionGet, Subject: "cert-7", Reason: tlogtest.DenialReason,
		}, codes.PermissionDenied, as(&qrdbsdk.PermissionDeniedError{Resource: auth.ResourceTransparencyLog, Action: auth.ActionGet})),
		"permission of the node denied": same(&qrdbsdk.PermissionDeniedError{Resource: "vlog", Action: "sign_head", Reason: tlogtest.DenialReason},
			codes.PermissionDenied, as(&qrdbsdk.PermissionDeniedError{})),
		"unauthenticated": same(auth.ErrUnauthenticated, codes.Unauthenticated, is(auth.ErrUnauthenticated)),
		"not configured":  same(xkms.ErrNotConfigured, codes.Unavailable, is(xkms.ErrNotConfigured)),
		"nil request":     same(xkms.ErrNilRequest, codes.InvalidArgument, is(xkms.ErrNilRequest)),
		"no delegation":   same(xkms.ErrNoDelegation, codes.PermissionDenied, is(xkms.ErrNoDelegation)),
	}
}

// TestTransparencyLogErrors_EveryClassHasACase keeps the cases below complete.
func TestTransparencyLogErrors_EveryClassHasACase(t *testing.T) {
	cases := tlogErrorCases()
	for i, class := range apierrors.TransparencyLogTypedClasses {
		matched := false
		for _, tc := range cases {
			matched = matched || class.Match(tc.err)
		}
		assert.True(t, matched, "typed class %d has no case", i)
	}
}

// TestTransparencyLogErrors_RemoteTypes proves a client of a server gets each
// error of the verbs as the type an embedded one gets, beside the transport's
// own error, and none of the text the server withholds.
func TestTransparencyLogErrors_RemoteTypes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for name, tc := range tlogErrorCases() {
		t.Run(name, func(t *testing.T) {
			svc, authorizer := tlogtest.NewService(t, auth.ActionGet)
			svc.SetTransparencyLog(&xkms.TransparencyLogConfig{Logs: &failingNode{err: tc.err}, Principal: "xkms"})

			err := headError(ctx, dialGRPC(t, grpcapi.NewService(authorizer, nil, svc)))
			tc.remote(t, err)
			assert.Equal(t, tc.code, status.Code(err))
			assert.NotContains(t, err.Error(), tlogtest.DenialReason)
			for _, detail := range status.Convert(err).Details() {
				info, ok := detail.(*errdetails.ErrorInfo)
				require.True(t, ok)
				assert.Equal(t, tlogDomain, info.GetDomain())
				for field, value := range info.GetMetadata() {
					assert.NotContains(t, []string{tlogtest.DenialReason, tlogtest.ForeignTenant, "cert-7", "sign_head", "other"}, value, field)
				}
			}

			err = headError(ctx, dialREST(ctx, t, restapi.NewTransparencyLogHandlers(svc).HeadHandler))
			tc.remote(t, err)
			assert.ErrorContains(t, err, "server error: ")
			assert.NotContains(t, err.Error(), tlogtest.DenialReason)
		})
	}
}

// TestTransparencyLogErrors_InternalHasNoReason proves an unclassified error
// stays the transport's error and keeps its text on the server.
func TestTransparencyLogErrors_InternalHasNoReason(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	svc, authorizer := tlogtest.NewService(t, auth.ActionGet)
	svc.SetTransparencyLog(&xkms.TransparencyLogConfig{Logs: &failingNode{err: errors.New("disk 7 failed")}, Principal: "xkms"})

	err := headError(ctx, dialGRPC(t, grpcapi.NewService(authorizer, nil, svc)))
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Empty(t, status.Convert(err).Details())
	assert.NotContains(t, err.Error(), "disk 7")

	err = headError(ctx, dialREST(ctx, t, restapi.NewTransparencyLogHandlers(svc).HeadHandler))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "disk 7")
}

// refusingServer answers a head with st.
type refusingServer struct {
	pb.UnimplementedKeystoreServiceServer
	st *status.Status
}

func (s *refusingServer) TransparencyLogHead(context.Context, *pb.TransparencyLogHeadRequest) (*pb.TransparencyLogHeadResponse, error) {
	return nil, s.st.Err()
}

// typedTlogError reports whether err holds any error of the verbs.
func typedTlogError(err error) bool {
	for _, class := range apierrors.TransparencyLogTypedClasses {
		if class.Match(err) {
			return true
		}
	}
	_, sentinel := apierrors.ClassOf(apierrors.TransparencyLogSentinelClasses, err)
	return sentinel || apierrors.As[*qrdbsdk.PermissionDeniedError](err)
}

// TestTransparencyLogErrors_UntrustedAnswer proves an unknown reason, and a
// known one whose fields are missing or malformed, leave the transport's
// error as it is.
func TestTransparencyLogErrors_UntrustedAnswer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	const index = "TRANSPARENCY_LOG_INDEX_OUT_OF_RANGE"
	for name, tc := range map[string]struct {
		reason string
		fields map[string]string
		json   string // the REST details, when fields cannot spell them
	}{
		"no reason":           {fields: map[string]string{"kind": "x"}},
		"unknown reason":      {reason: "TRANSPARENCY_LOG_OTHER", fields: map[string]string{"kind": "x"}},
		"no fields":           {reason: index},
		"a field missing":     {reason: index, fields: map[string]string{"index": "1"}},
		"no number":           {reason: index, fields: map[string]string{"index": "x", "size": "1"}},
		"a negative number":   {reason: index, fields: map[string]string{"index": "-1", "size": "1"}},
		"a number too large":  {reason: index, fields: map[string]string{"index": "18446744073709551616", "size": "1"}},
		"a number zero-led":   {reason: index, fields: map[string]string{"index": "01", "size": "1"}},
		"an unknown cause":    {reason: "TRANSPARENCY_LOG_INVALID_ENTRY", fields: map[string]string{"kind": "x", "field": "y", "cause": "z"}},
		"half a permission":   {reason: "TRANSPARENCY_LOG_PERMISSION_DENIED", fields: map[string]string{"action": "get"}},
		"details not strings": {reason: index, json: `{"index":1,"size":1}`},
		"a null field":        {reason: "TRANSPARENCY_LOG_UNKNOWN_KIND", json: `{"kind":null}`},
		"a null beside one":   {reason: "TRANSPARENCY_LOG_NOT_CONFIGURED", json: `{"kind":null,"log":"x"}`},
		"null details":        {reason: "TRANSPARENCY_LOG_NOT_CONFIGURED", json: `null`},
		"details no object":   {reason: "TRANSPARENCY_LOG_NOT_CONFIGURED", json: `[1]`},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.json == "" {
				st, err := status.New(codes.InvalidArgument, "refused").WithDetails(
					&errdetails.ErrorInfo{Reason: tc.reason, Domain: tlogDomain, Metadata: tc.fields})
				require.NoError(t, err)
				err = headError(ctx, dialGRPC(t, &refusingServer{st: st}))
				assert.False(t, typedTlogError(err), "%v", err)
				assert.Equal(t, codes.InvalidArgument, status.Code(err))
				assert.Equal(t, "refused", status.Convert(err).Message())
			}
			err := headError(ctx, dialREST(ctx, t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_, err := w.Write(restRefusal(t, tc.reason, tc.fields, tc.json))
				assert.NoError(t, err)
			}))
			assert.False(t, typedTlogError(err), "%v", err)
			assert.EqualError(t, err, "server error: refused")
		})
	}

	t.Run("another domain", func(t *testing.T) {
		st, err := status.New(codes.Unavailable, "refused").WithDetails(
			&errdetails.ErrorInfo{Reason: "TRANSPARENCY_LOG_NOT_CONFIGURED", Domain: "example.org"})
		require.NoError(t, err)
		err = headError(ctx, dialGRPC(t, &refusingServer{st: st}))
		assert.False(t, typedTlogError(err), "%v", err)
	})
}

func restRefusal(t *testing.T, reason string, fields map[string]string, details string) []byte {
	t.Helper()
	body := map[string]any{"error": "refused", "code": http.StatusBadRequest, "reason": reason, "details": fields}
	if details != "" {
		body["details"] = json.RawMessage(details)
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	return raw
}
