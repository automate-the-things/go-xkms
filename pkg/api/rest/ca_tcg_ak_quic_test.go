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

package rest

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestIssueAKCertificate_QUICAnsweredAsUnknown sends the path of the removed
// standalone AK certificate command over a real HTTP/3 connection to the
// server's own router, as a caller that holds certs:issue and with a CA that
// would issue. The answer is the one an unknown path gets (#3140, #3715). The
// EK route beside it still reaches the CA, so the listener does serve the TCG
// routes to this caller.
func TestIssueAKCertificate_QUICAnsweredAsUnknown(t *testing.T) {
	const tenantID = "tenant-a"
	mock := &mockTCGCAServicer{
		issueEKResp: &transport.IssueEKCertificateResponse{CertificatePEM: []byte("ek-cert"), SerialNumber: "100"},
		issueAKResp: &transport.IssueAKCertificateResponse{CertificatePEM: []byte("ak-cert"), SerialNumber: "200"},
	}
	rbac := &routeAuthzRecordingClient{allowResource: "certs", allowAction: "issue"}
	server := newGatedRouteServer(t, rbac, tenantScopedAuthenticator{tenantID: tenantID}, mock, tenantID)
	base, client := serveOverQUIC(t, server.server.Handler)

	post := func(path, body string) (int, string) {
		t.Helper()
		resp, err := client.Post(base+path, "application/json", strings.NewReader(body))
		require.NoError(t, err, "POST %s over HTTP/3", path)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, 3, resp.ProtoMajor, "the answer must come over HTTP/3")
		got, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(got)
	}

	const akBody = `{"common_name":"device1","public_key":"ZGF0YQ=="}`
	unknownCode, unknownBody := post("/api/v1/ca/tcg/no-such-verb", akBody)
	require.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, unknownCode)

	akCode, akAnswer := post("/api/v1/ca/tcg/ak", akBody)
	assert.Equal(t, unknownCode, akCode)
	assert.Equal(t, unknownBody, akAnswer)

	ekCode, _ := post("/api/v1/ca/tcg/ek", `{"common_name":"device1","ek_public_key":"ZGF0YQ=="}`)
	assert.Equal(t, http.StatusCreated, ekCode, "a registered TCG route must reach the CA")
}

// serveOverQUIC serves handler on an HTTP/3 listener on a loopback UDP port
// for the test's lifetime, and returns its base URL and a client that trusts
// its certificate.
func serveOverQUIC(t *testing.T, handler http.Handler) (string, *http.Client) {
	t.Helper()

	// httptest supplies a certificate valid for 127.0.0.1; its TCP server is
	// not used.
	tcp := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(tcp.Close)
	roots := x509.NewCertPool()
	roots.AddCert(tcp.Certificate())

	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http3.Server{
		Handler:   handler,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: tcp.TLS.Certificates},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(udp)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = udp.Close()
		<-done
	})

	rt := &http3.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	t.Cleanup(func() { _ = rt.Close() })
	return "https://" + udp.LocalAddr().String(), &http.Client{Timeout: 10 * time.Second, Transport: rt}
}
