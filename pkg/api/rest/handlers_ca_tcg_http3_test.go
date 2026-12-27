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

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// serveRouterHTTP3 serves handler on an HTTP/3 listener on a loopback UDP
// port for the test's lifetime, and returns its base URL and a client that
// speaks only HTTP/3 to it.
func serveRouterHTTP3(t *testing.T, handler http.Handler) (string, *http.Client) {
	t.Helper()

	// httptest supplies a loopback server certificate.
	certSource := httptest.NewTLSServer(http.NotFoundHandler())
	certs := certSource.TLS.Certificates
	roots := x509.NewCertPool()
	roots.AddCert(certSource.Certificate())
	certSource.Close()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	srv := &http3.Server{
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: certs},
		Handler:   handler,
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(conn)
	}()

	h3 := &http3.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	t.Cleanup(func() {
		_ = h3.Close()
		_ = srv.Close()
		_ = conn.Close()
		<-served
	})
	return "https://" + conn.LocalAddr().String(), &http.Client{Timeout: 10 * time.Second, Transport: h3}
}

// TestIssueAKCertificate_HTTP3AnsweredAsUnknownPath sends the disabled
// POST /api/v1/ca/tcg/ak through a QUIC (HTTP/3) listener over the REST
// router, with a CA that would issue and a caller that may: the answer is the
// one an unregistered sibling path gets, and carries no certificate. The
// registered EK route shows that the caller reaches the CA on this listener.
func TestIssueAKCertificate_HTTP3AnsweredAsUnknownPath(t *testing.T) {
	const tenantID = "tenant-a"
	ca := &mockTCGCAServicer{
		issueEKResp: &transport.IssueEKCertificateResponse{SerialNumber: "100"},
		issueAKResp: &transport.IssueAKCertificateResponse{
			CertificateDER: []byte("ak-cert"),
			CertificatePEM: []byte("ak-cert"),
			SerialNumber:   "200",
		},
	}
	rbac := &routeAuthzRecordingClient{allowResource: "certs", allowAction: "issue"}
	server := newGatedRouteServer(t, rbac, tenantScopedAuthenticator{tenantID: tenantID}, ca, tenantID)
	base, client := serveRouterHTTP3(t, server.server.Handler)

	post := func(path, body string) (int, string) {
		resp, err := client.Post(base+path, "application/json", strings.NewReader(body))
		require.NoError(t, err, "POST %s over HTTP/3", path)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, 3, resp.ProtoMajor, "the answer must come over HTTP/3")
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(data)
	}

	ekCode, ekBody := post("/api/v1/ca/tcg/ek", `{"common_name":"device1","ek_public_key":"ZGF0YQ=="}`)
	require.Less(t, ekCode, http.StatusMultipleChoices, "the registered sibling must be served: %s", ekBody)

	const akBody = `{"common_name":"device1","public_key":"ZGF0YQ=="}`
	absentCode, absentBody := post("/api/v1/ca/tcg/no-such-verb", akBody)
	code, body := post("/api/v1/ca/tcg/ak", akBody)

	assert.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, code)
	assert.Equal(t, absentCode, code)
	assert.Equal(t, absentBody, body)
	assert.NotContains(t, body, "certificate")
}
