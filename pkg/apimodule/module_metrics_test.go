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

package apimodule

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/emptypb"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// requestSamples is what the request metrics of one transport hold, over all
// their label values.
type requestSamples struct {
	total     float64
	durations uint64
}

// readRequestSamples sums the request counter and the duration histogram of
// protocol. The metrics belong to the process, so a test compares two reads.
func readRequestSamples(t *testing.T, protocol string) requestSamples {
	t.Helper()
	vecs := map[string][2]prometheus.Collector{
		metrics.ProtocolHTTP: {metrics.HTTPRequestsTotal, metrics.HTTPRequestDuration},
		metrics.ProtocolGRPC: {metrics.GRPCRequestsTotal, metrics.GRPCRequestDuration},
	}[protocol]
	var got requestSamples
	for _, vec := range vecs {
		ch := make(chan prometheus.Metric)
		go func() {
			vec.Collect(ch)
			close(ch)
		}()
		for m := range ch {
			var out dto.Metric
			require.NoError(t, m.Write(&out))
			got.total += out.GetCounter().GetValue()
			got.durations += out.GetHistogram().GetSampleCount()
		}
	}
	return got
}

func activeConnections(protocol string) float64 {
	return testutil.ToFloat64(metrics.ActiveConnections.WithLabelValues(protocol))
}

// requireRequests runs call and requires it to add want requests to the
// counter and the duration histogram of protocol, and to leave the active
// connection count of protocol as it was.
func requireRequests(t *testing.T, protocol string, want uint64, call func()) {
	t.Helper()
	before, active := readRequestSamples(t, protocol), activeConnections(protocol)
	call()
	after := readRequestSamples(t, protocol)
	require.InDelta(t, float64(want), after.total-before.total, 0, "%s requests counted", protocol)
	require.Equal(t, before.durations+want, after.durations, "%s durations observed", protocol)
	require.InDelta(t, active, activeConnections(protocol), 0, "%s active connections after the call", protocol)
}

// newMeteredAdminModule builds an AdminModule with every surface it can mount.
// active is set to the active connection count of the transport while the
// admin router or the AdminService answers.
func newMeteredAdminModule(t *testing.T, active *float64) *AdminModule {
	t.Helper()
	m, err := NewAdminModule(func() http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			*active = activeConnections(metrics.ProtocolHTTP)
			w.WriteHeader(http.StatusAccepted)
		})
	}, []AdminRoute{{Method: http.MethodGet, Path: "/admin/accounts", Permission: "acme_accounts:list"}},
		WithAdminWebUI("/admin/ui", fstest.MapFS{"index.html": {Data: []byte("ui")}}, true),
		WithAdminGRPCService(func() adminv1.AdminServiceServer {
			*active = activeConnections(metrics.ProtocolGRPC)
			return adminv1.UnimplementedAdminServiceServer{}
		}))
	require.NoError(t, err)
	return m
}

// TestRegisterHTTP_CountsEveryRoute calls the handler of every route the two
// modules register: the REST table, the CORS preflights, the web UIs and the
// root redirects. Each request is counted once.
func TestRegisterHTTP_CountsEveryRoute(t *testing.T) {
	metrics.Enable()

	m, err := NewModule(func() *xkms.XKMSService { return nil },
		WithRESTServer(func() *rest.Server { return nil }),
		WithWebUI("/ui", true),
		WithCORS(&rest.CORSOptions{AllowedOrigins: []string{"https://app.example"}}))
	require.NoError(t, err)
	var active float64

	reg, recs := newCaptureRegistrar()
	m.RegisterHTTP(reg)
	newMeteredAdminModule(t, &active).RegisterHTTP(reg)
	require.NotEmpty(t, *recs)

	for _, rec := range *recs {
		t.Run(rec.method+" "+rec.pattern, func(t *testing.T) {
			requireRequests(t, metrics.ProtocolHTTP, 1, func() {
				rec.handler(httptest.NewRecorder(), httptest.NewRequest(rec.method, "/", nil))
			})
		})
	}
}

// TestRegisterHTTP_RecordsRequest holds a served request to its labels and to
// the active connection count while it runs.
func TestRegisterHTTP_RecordsRequest(t *testing.T) {
	metrics.Enable()

	var active float64
	srv := newModuleRESTServer(t)

	for _, tt := range []struct{ name, pattern, status string }{
		{"module", "/health/live", "200"},
		{"admin module", "/admin/accounts", "202"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := NewModule(func() *xkms.XKMSService { return nil },
				WithRESTServer(func() *rest.Server {
					active = activeConnections(metrics.ProtocolHTTP)
					return srv
				}))
			require.NoError(t, err)
			reg, recs := newCaptureRegistrar()
			m.RegisterHTTP(reg)
			newMeteredAdminModule(t, &active).RegisterHTTP(reg)
			var h http.HandlerFunc
			for _, rec := range *recs {
				if rec.method == http.MethodGet && rec.pattern == tt.pattern {
					h = rec.handler
				}
			}
			require.NotNil(t, h)

			idle := activeConnections(metrics.ProtocolHTTP)
			counter := metrics.HTTPRequestsTotal.WithLabelValues(http.MethodGet, tt.status)
			counted := testutil.ToFloat64(counter)
			requireRequests(t, metrics.ProtocolHTTP, 1, func() {
				h(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, tt.pattern, nil))
			})
			assert.InDelta(t, counted+1, testutil.ToFloat64(counter), 0, "GET %s", tt.status)
			assert.InDelta(t, idle+1, active, 0, "active connections while the request runs")
		})
	}
}

// serveModulesGRPC serves the two modules on listener as go-qrdb does, behind
// an interceptor of the server, and returns a connection to it.
func serveModulesGRPC(t *testing.T, listener net.Listener, m *Module, admin *AdminModule) *grpc.ClientConn {
	t.Helper()
	server := grpc.NewServer(grpc.UnaryInterceptor(
		func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
			return next(ctx, req)
		}))
	m.RegisterGRPC(server)
	admin.RegisterGRPC(server)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	target := listener.Addr().String()
	if listener.Addr().Network() == "unix" {
		target = "unix://" + target
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// TestRegisterGRPC_CountsByTransport calls a method of each module the three
// ways go-qrdb reaches it. A call on the network listener is counted once,
// also when the service behind it is not composed yet; a call on the unix
// listener, or of an MCP tool, is no network gRPC request.
func TestRegisterGRPC_CountsByTransport(t *testing.T) {
	metrics.Enable()

	var active float64
	m, err := NewModule(func() *xkms.XKMSService {
		active = activeConnections(metrics.ProtocolGRPC)
		return nil
	})
	require.NoError(t, err)
	admin := newMeteredAdminModule(t, &active)

	methods := []struct {
		name, fullMethod, status string
		call                     func(context.Context, grpc.ClientConnInterface) error
	}{
		{"module", "/xkms.v1.KeystoreService/Health", "Unavailable",
			func(ctx context.Context, conn grpc.ClientConnInterface) error {
				_, err := pb.NewKeystoreServiceClient(conn).Health(ctx, &pb.HealthRequest{})
				return err
			}},
		{"admin module", adminv1.AdminService_GetStatus_FullMethodName, "Unimplemented",
			func(ctx context.Context, conn grpc.ClientConnInterface) error {
				_, err := adminv1.NewAdminServiceClient(conn).GetStatus(ctx, &emptypb.Empty{})
				return err
			}},
	}

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	unix, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	require.NoError(t, err)
	for _, tr := range []struct {
		name string
		conn *grpc.ClientConn
		want uint64
	}{
		{"network", serveModulesGRPC(t, tcp, m, admin), 1},
		{"unix", serveModulesGRPC(t, unix, m, admin), 0},
	} {
		for _, method := range methods {
			t.Run(tr.name+"/"+method.name, func(t *testing.T) {
				idle := activeConnections(metrics.ProtocolGRPC)
				counter := metrics.GRPCRequestsTotal.WithLabelValues(method.fullMethod, method.status)
				counted := testutil.ToFloat64(counter)
				requireRequests(t, metrics.ProtocolGRPC, tr.want, func() {
					require.ErrorContains(t, method.call(t.Context(), tr.conn), method.status)
				})
				want := float64(tr.want)
				assert.InDelta(t, counted+want, testutil.ToFloat64(counter), 0, "%s %s", method.fullMethod, method.status)
				assert.InDelta(t, idle+want, active, 0, "active connections while the call runs")
			})
		}
	}

	t.Run("MCP tool", func(t *testing.T) {
		descs := &capturedServices{}
		m.RegisterGRPC(descs)
		admin.RegisterGRPC(descs)
		require.Len(t, *descs, 2)
		for _, desc := range *descs {
			require.Empty(t, desc.Streams, "%s: a streaming RPC is not counted yet", desc.ServiceName)
			requireRequests(t, metrics.ProtocolGRPC, 0, func() {
				_, err := desc.Methods[0].Handler(nil, t.Context(), func(any) error { return nil }, nil)
				require.Error(t, err)
			})
		}
	})
}

// capturedServices is a grpc.ServiceRegistrar that keeps the descriptors, as
// go-qrdb does to derive MCP tools from them.
type capturedServices []*grpc.ServiceDesc

// RegisterService implements grpc.ServiceRegistrar.
func (c *capturedServices) RegisterService(desc *grpc.ServiceDesc, _ any) { *c = append(*c, desc) }
