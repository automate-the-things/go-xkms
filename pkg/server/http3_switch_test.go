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

package server

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// http3SwitchRequestLimit ends a single request whose server never answers; it
// is no measure of speed, so it leaves a loaded machine ample time.
const http3SwitchRequestLimit = 30 * time.Second

// http3SwitchServer is a started unified API server with REST on, and the
// handles the rest.http3 tests (#2653) probe it with.
type http3SwitchServer struct {
	restPort int
	base     string
	pool     *x509.CertPool
	client   *http.Client
}

// startHTTP3SwitchServer starts a unified API server serving REST on a
// loopback port with rest.http3 set to http3 (nil leaves the key absent) and
// waits until REST answers over TCP.
func startHTTP3SwitchServer(t *testing.T, http3Enabled *bool) *http3SwitchServer {
	t.Helper()
	tempDir := t.TempDir()

	ports := reserveLoopbackPorts(t, 4)
	restPort := ports.port(0)
	certFile, keyFile, caFile := createTestTLSFiles(t)

	socketDir := t.TempDir()
	require.NoError(t, os.Chmod(socketDir, 0o700))

	cfg := &config.Config{
		Server: config.ServerConfig{
			Host:     "127.0.0.1",
			RESTPort: restPort,
			GRPCPort: ports.port(1),
			QUICPort: ports.port(2),
			MCPPort:  ports.port(3),
		},
		Protocols: config.ProtocolsConfig{REST: true},
		Unix:      config.UnixConfig{SocketPath: filepath.Join(socketDir, "xkms.sock")},
		REST:      config.RESTConfig{HTTP3: http3Enabled},
		Logging:   config.LoggingConfig{Level: "error", Format: "json"},
		TLS: config.TLSConfig{
			Enabled:  true,
			CertFile: certFile,
			KeyFile:  keyFile,
			CAFile:   caFile,
		},
		Auth:      testJWTAuthConfig(t),
		Datastore: config.DatastoreConfig{Path: tempDir},
		Default:   config.DefaultConfig("software"),
		Backends: config.BackendsConfig{
			Software: &config.SoftwareConfig{
				Enabled: true,
				Path:    filepath.Join(tempDir, "software"),
			},
		},
		CA: &ca.MultiIdentityCAConfig{
			DefaultValidityDays: 365,
			Identity: []ca.Identity{
				{
					IsRoot:  true,
					Valid:   1,
					Subject: ca.Subject{CommonName: "HTTP3 Switch Root CA", Organization: "Test Org", Country: "US"},
					Keys: []*types.KeyConfig{
						{KeyAlgorithm: types.AlgorithmECDSA, ECCConfig: &types.ECCConfig{Curve: types.CurveP256}},
					},
				},
			},
		},
	}

	ports.Release(t)
	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Shutdown() })

	caPEM, err := os.ReadFile(caFile)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(caPEM))

	s := &http3SwitchServer{
		restPort: restPort,
		base:     fmt.Sprintf("https://localhost:%d", restPort),
		pool:     pool,
		client: &http.Client{
			Timeout: http3SwitchRequestLimit,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			},
		},
	}
	// Four request limits: a request that runs into its own limit leaves room
	// for others.
	require.Eventually(t, func() bool {
		resp, derr := s.client.Get(s.base + "/health")
		if derr != nil {
			return false
		}
		_ = resp.Body.Close()
		return true
	}, 4*http3SwitchRequestLimit, 100*time.Millisecond, "unified server never became reachable on the REST port")
	return s
}

// get issues a GET over TCP and returns the status and the Alt-Svc header.
func (s *http3SwitchServer) get(t *testing.T, path string) (int, string) {
	t.Helper()
	resp, err := s.client.Get(s.base + path)
	require.NoError(t, err, "GET %s over TCP", path)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Alt-Svc")
}

// udpBindable reports whether this test can itself bind a UDP socket on the
// REST port's address, i.e. whether no HTTP/3 listener owns it.
func (s *http3SwitchServer) udpBindable(t *testing.T) bool {
	t.Helper()
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", s.restPort))
	if err != nil {
		return false
	}
	_ = pc.Close()
	return true
}

// http3Routes are the routes probed for Alt-Svc: a node route, a module
// route, and a route that refuses an anonymous caller.
var http3Routes = []string{"/health", "/api/v1/algorithms", "/api/v1/backends"}

func boolPtr(b bool) *bool { return &b }

// TestBuildXKMSQRDBConfig_HTTP3FollowsSwitch: the node config carries
// rest.http3. The sealed window is served from that config alone, so a value
// passed only as a node option would not reach it.
func TestBuildXKMSQRDBConfig_HTTP3FollowsSwitch(t *testing.T) {
	cases := []struct {
		name  string
		http3 *bool
		want  bool
	}{
		{name: "off", http3: boolPtr(false), want: false},
		{name: "on", http3: boolPtr(true), want: true},
		{name: "unset", http3: nil, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := createMinimalConfig(t)
			cfg.Protocols.REST = true
			cfg.REST.HTTP3 = tc.http3
			s := testSealedWindowServer(t, cfg)
			assert.Equal(t, tc.want, s.buildXKMSQRDBConfig().Protocols.HTTP3Enabled())
		})
	}
}

// TestServer_HTTP3OffOwnsNoUDPSocket: with rest.http3 false the REST port
// answers over TCP and no UDP socket is bound on it. The "on" half first
// proves the bind probe detects a listener.
func TestServer_HTTP3OffOwnsNoUDPSocket(t *testing.T) {
	t.Run("on: the probe detects the HTTP/3 listener", func(t *testing.T) {
		srv := startHTTP3SwitchServer(t, boolPtr(true))
		assert.False(t, srv.udpBindable(t),
			"with rest.http3 true the node must own a UDP socket on the REST port")
	})

	t.Run("off: TCP only", func(t *testing.T) {
		srv := startHTTP3SwitchServer(t, boolPtr(false))
		code, _ := srv.get(t, "/health")
		assert.Equal(t, http.StatusOK, code, "REST must answer over TCP with http3 off")
		assert.True(t, srv.udpBindable(t),
			"with rest.http3 false no UDP socket may be bound on the REST port")
	})
}

// TestServer_HTTP3OffSendsNoAltSvc: with rest.http3 false no response, on a
// node route, a module route or a refused route, advertises HTTP/3.
func TestServer_HTTP3OffSendsNoAltSvc(t *testing.T) {
	srv := startHTTP3SwitchServer(t, boolPtr(false))
	for _, path := range http3Routes {
		code, altSvc := srv.get(t, path)
		assert.NotZero(t, code, "%s must answer", path)
		assert.Empty(t, altSvc, "%s (status %d) must carry no Alt-Svc header with http3 off", path, code)
	}
	code, _ := srv.get(t, "/api/v1/backends")
	assert.GreaterOrEqual(t, code, http.StatusBadRequest, "the anonymous backends call must be refused")
}

// TestServer_HTTP3OnServesQUIC: with rest.http3 true and with the key absent
// an HTTP/3 client reaches the REST port and TCP answers carry Alt-Svc.
func TestServer_HTTP3OnServesQUIC(t *testing.T) {
	for name, value := range map[string]*bool{"key true": boolPtr(true), "key absent": nil} {
		t.Run(name, func(t *testing.T) {
			srv := startHTTP3SwitchServer(t, value)

			for _, path := range http3Routes {
				_, altSvc := srv.get(t, path)
				assert.Contains(t, altSvc, "h3", "%s must advertise HTTP/3 via Alt-Svc", path)
			}

			h3 := &http3.Transport{
				TLSClientConfig: &tls.Config{RootCAs: srv.pool, MinVersion: tls.VersionTLS13},
				// Unset, quic-go gives up a handshake after 5 seconds without a
				// packet. The keep-alive is the http3 default, which a config of
				// our own replaces.
				QUICConfig: &quic.Config{
					HandshakeIdleTimeout: http3SwitchRequestLimit,
					KeepAlivePeriod:      10 * time.Second,
				},
			}
			t.Cleanup(func() { _ = h3.Close() })
			h3Client := &http.Client{Timeout: http3SwitchRequestLimit, Transport: h3}
			resp, err := h3Client.Get(srv.base + "/api/v1/algorithms")
			require.NoError(t, err, "an HTTP/3 client must reach the REST port")
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, 3, resp.ProtoMajor, "the answer must come over HTTP/3")
		})
	}
}
