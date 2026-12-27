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

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	apitransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
)

// activeAdminService answers GetStatus with the number of active gRPC
// connections it sees while it runs.
type activeAdminService struct {
	adminv1.UnimplementedAdminServiceServer
	active *float64
}

func (s activeAdminService) GetStatus(context.Context, *emptypb.Empty) (*adminv1.CAStatus, error) {
	*s.active = testutil.ToFloat64(metrics.ActiveConnections.WithLabelValues(metrics.ProtocolGRPC))
	return &adminv1.CAStatus{Initialized: true}, nil
}

// durationSamples returns the number of durations observed for method.
func durationSamples(t *testing.T, vec *prometheus.HistogramVec, method string) uint64 {
	t.Helper()
	m, ok := vec.WithLabelValues(method).(prometheus.Metric)
	require.True(t, ok)
	var out dto.Metric
	require.NoError(t, m.Write(&out))
	return out.GetHistogram().GetSampleCount()
}

// TestUnifiedAPIServer_E2E_RequestMetrics sends requests to a real xkmsd
// server on every transport of the unified server. A REST request, over
// TCP or HTTP/3, and a network gRPC call each move the request counter,
// the duration histogram and the active connection count of their transport,
// once. A gRPC call over the unix socket and an MCP tool call move neither. A
// call the node refuses is counted on gRPC and not on REST.
func TestUnifiedAPIServer_E2E_RequestMetrics(t *testing.T) {
	var active float64
	adminModule, err := apimodule.NewAdminModule(func() http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			active = testutil.ToFloat64(metrics.ActiveConnections.WithLabelValues(metrics.ProtocolHTTP))
			w.WriteHeader(http.StatusOK)
		})
	}, []apimodule.AdminRoute{{Method: http.MethodGet, Path: "/admin/accounts", Permission: "acme_accounts:list"}},
		apimodule.WithAdminGRPCService(func() adminv1.AdminServiceServer {
			return activeAdminService{active: &active}
		}))
	require.NoError(t, err)

	server, cfg, caFile := startGateTestServer(t, WithExtraModules(adminModule))
	// The fixture configures no metrics, and the switch belongs to the process.
	metrics.Enable()
	session := mintTestSessionJWT(t, server)

	caPEM, err := os.ReadFile(caFile)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(caPEM))
	tlsConfig := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	base := fmt.Sprintf("https://localhost:%d", cfg.Server.RESTPort)
	transport := &http.Transport{TLSClientConfig: tlsConfig}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	quic := &http3.Transport{TLSClientConfig: tlsConfig.Clone()}
	t.Cleanup(func() { _ = quic.Close() })
	require.Eventually(t, func() bool {
		resp, err := client.Get(base + "/health")
		return err == nil && resp.Body.Close() == nil
	}, 10*time.Second, 100*time.Millisecond, "unified server never became reachable")

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	authed := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+session)
	dial := func(target string) *grpc.ClientConn {
		conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	network := dial(fmt.Sprintf("localhost:%d", cfg.Server.GRPCPort))
	unix := dial("unix://" + cfg.Unix.SocketPath)
	mcp := mcptool.NewClient(&apitransport.Config{
		Address:    fmt.Sprintf("localhost:%d", cfg.Server.MCPPort),
		TLSEnabled: true,
		TLSCAFile:  caFile,
		JWTToken:   session,
	})
	require.NoError(t, mcp.Connect(ctx))
	t.Cleanup(func() { _ = mcp.Close() })

	const listBackends = "/xkms.v1.KeystoreService/ListBackends"
	get := func(rt http.RoundTripper, path, token string, want int) func(*testing.T) {
		return func(t *testing.T) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := rt.RoundTrip(req)
			require.NoError(t, err)
			// The body ends when the handler has returned, so the request is
			// counted by then.
			_, err = io.Copy(io.Discard, resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			assert.Equal(t, want, resp.StatusCode)
		}
	}
	backends := func(ctx context.Context, conn *grpc.ClientConn, want codes.Code) func(*testing.T) {
		return func(t *testing.T) {
			_, err := pb.NewKeystoreServiceClient(conn).ListBackends(ctx, &pb.ListBackendsRequest{})
			require.Equal(t, want, status.Code(err), "%v", err)
		}
	}
	for _, tt := range []struct {
		name, protocol, method, code string
		want                         uint64
		// inFlight is set for a call that reports the active connections.
		inFlight bool
		call     func(*testing.T)
	}{
		{"REST module route", metrics.ProtocolHTTP, http.MethodGet, "200", 1, false, get(transport, "/api/v1/algorithms", session, http.StatusOK)},
		{"REST module route over HTTP/3", metrics.ProtocolHTTP, http.MethodGet, "200", 1, false, get(quic, "/api/v1/algorithms", session, http.StatusOK)},
		{"REST admin route", metrics.ProtocolHTTP, http.MethodGet, "200", 1, true, get(transport, "/admin/accounts", session, http.StatusOK)},
		{"REST request the node refuses", metrics.ProtocolHTTP, http.MethodGet, "401", 0, false, get(transport, "/admin/accounts", "refused", http.StatusUnauthorized)},
		{"REST route of the node", metrics.ProtocolHTTP, http.MethodGet, "200", 0, false, get(transport, "/health", session, http.StatusOK)},
		{"gRPC module call", metrics.ProtocolGRPC, listBackends, "OK", 1, false, backends(authed, network, codes.OK)},
		{"gRPC call the node refuses", metrics.ProtocolGRPC, listBackends, "Unauthenticated", 1, false, backends(ctx, network, codes.Unauthenticated)},
		{"gRPC admin call", metrics.ProtocolGRPC, adminv1.AdminService_GetStatus_FullMethodName, "OK", 1, true, func(t *testing.T) {
			_, err := adminv1.NewAdminServiceClient(network).GetStatus(authed, &emptypb.Empty{})
			require.NoError(t, err)
		}},
		{"unix socket call", metrics.ProtocolGRPC, listBackends, "OK", 0, false, backends(authed, unix, codes.OK)},
		{"MCP tool call", metrics.ProtocolGRPC, listBackends, "OK", 0, false, func(t *testing.T) {
			require.NoError(t, mcp.CallTool(ctx, "xkms_v1_KeystoreService_ListBackends", nil, nil))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			total, durations := metrics.HTTPRequestsTotal, metrics.HTTPRequestDuration
			if tt.protocol == metrics.ProtocolGRPC {
				total, durations = metrics.GRPCRequestsTotal, metrics.GRPCRequestDuration
			}
			gauge := metrics.ActiveConnections.WithLabelValues(tt.protocol)
			idle := testutil.ToFloat64(gauge)
			counted := testutil.ToFloat64(total.WithLabelValues(tt.method, tt.code))
			observed := durationSamples(t, durations, tt.method)

			tt.call(t)

			assert.InDelta(t, counted+float64(tt.want), testutil.ToFloat64(total.WithLabelValues(tt.method, tt.code)), 0, "requests counted")
			assert.Equal(t, observed+tt.want, durationSamples(t, durations, tt.method), "durations observed")
			if tt.inFlight {
				assert.InDelta(t, idle+1, active, 0, "active connections while the request runs")
			}
			assert.InDelta(t, idle, testutil.ToFloat64(gauge), 0, "active connections after the request")
		})
	}
}
