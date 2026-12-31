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

package cloudidentity

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// connectProxy is a CONNECT proxy on a loopback address, the host name of the
// test providers too.
type connectProxy struct {
	url       *url.URL
	tunnels   atomic.Int32 // CONNECT requests served
	presented atomic.Int32 // of these, on a connection with a client certificate
}

// startProxy runs a proxy, over TLS with cfg or, if that is nil, over HTTP.
func startProxy(t *testing.T, cfg *tls.Config) *connectProxy {
	t.Helper()
	p := new(connectProxy)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(p.serve))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	if cfg == nil {
		srv.Start()
	} else {
		srv.TLS = cfg
		srv.StartTLS()
	}
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	p.url = u
	return p
}

func (p *connectProxy) serve(w http.ResponseWriter, r *http.Request) {
	p.tunnels.Add(1)
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		p.presented.Add(1)
	}
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	up, err := net.Dial("tcp", r.Host)
	if err != nil {
		http.Error(w, "no connection", http.StatusBadGateway)
		return
	}
	defer func() { _ = up.Close() }()
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(up, conn)
		closeWrite(up)
	}()
	_, _ = io.Copy(conn, up)
	closeWrite(conn)
	<-done
}

func closeWrite(conn net.Conn) {
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
	}
}

// proxiedSource returns a source that reaches its provider through proxy.
func proxiedSource(t *testing.T, cfg FederationConfig, proxy *connectProxy) Source {
	t.Helper()
	src, err := newFederationSource(cfg)
	if err != nil {
		t.Fatal(err)
	}
	src.proxy = func(*http.Request) (*url.URL, error) { return proxy.url, nil }
	return src
}

var tlsVersions = map[string]uint16{"TLS 1.2": tls.VersionTLS12, "TLS 1.3": tls.VersionTLS13}

func TestFederation_Proxy_CertificateReachesTheProviderOnly(t *testing.T) {
	ca := newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	configs := map[string]*tls.Config{"http": nil}
	for name, version := range tlsVersions {
		configs["https, "+name] = &tls.Config{
			MinVersion: version, MaxVersion: version, ClientAuth: tls.RequestClientCert,
		}
	}
	for name, cfg := range configs {
		for _, p := range federated {
			t.Run(name+"/"+string(p), func(t *testing.T) {
				var served atomic.Int32
				srv := startProvider(t, ca, func(w http.ResponseWriter, r *http.Request) {
					served.Add(1)
					if !slices.Equal(r.TLS.PeerCertificates[0].Raw, cert.Certificate[0]) {
						t.Error("the provider did not get the account's certificate")
					}
					if p == ProviderAWS {
						answer(w, http.StatusCreated, awsAnswer(time.Now().Add(time.Hour)))
						return
					}
					answer(w, http.StatusOK, bearerOK)
				})
				proxy := startProxy(t, cfg)
				cred, err := proxiedSource(t, federationConfig(t, p, srv, cert), proxy).Credential(t.Context(), testScope)
				if err != nil {
					t.Fatal(err)
				}
				cred.Zero()
				if served.Load() != 1 || proxy.tunnels.Load() != 1 {
					t.Errorf("%d requests to the provider and %d to the proxy, want 1 and 1", served.Load(), proxy.tunnels.Load())
				}
				if proxy.presented.Load() != 0 {
					t.Error("the proxy got a client certificate")
				}
			})
		}
	}
}

// A proxy's refusal says nothing about the cloud account.
func TestFederation_ProxyRequiresCertificate_NoAuthError(t *testing.T) {
	ca, other := newTenantCA(t), newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	srv := startProvider(t, ca, func(http.ResponseWriter, *http.Request) { t.Error("the provider was asked") })
	for name, version := range tlsVersions {
		t.Run(name, func(t *testing.T) {
			proxy := startProxy(t, &tls.Config{
				MinVersion: version, MaxVersion: version,
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: other.roots,
			})
			src := proxiedSource(t, federationConfig(t, ProviderGCP, srv, cert), proxy)
			for range 20 { // the alert races with the CONNECT request
				cred, err := src.Credential(t.Context(), testScope)
				if cred != nil || err == nil || errors.Is(err, ErrAuthentication) {
					t.Fatalf("Credential = %v, %v; want an error that is no AuthError", cred, err)
				}
			}
			if proxy.tunnels.Load() != 0 {
				t.Error("the proxy served the request")
			}
		})
	}
}

func TestFederation_ProviderBehindProxyRefusesCertificate_AuthError(t *testing.T) {
	ca, other := newTenantCA(t), newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	for scheme, cfg := range map[string]*tls.Config{
		"http":  nil,
		"https": {MinVersion: tls.VersionTLS12, ClientAuth: tls.RequestClientCert},
	} {
		proxy := startProxy(t, cfg)
		for name, version := range tlsVersions {
			t.Run(scheme+"/"+name, func(t *testing.T) {
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Error("the request was served")
				}))
				srv.TLS = &tls.Config{
					MinVersion: version, MaxVersion: version,
					ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: other.roots,
				}
				srv.Config.ErrorLog = log.New(io.Discard, "", 0)
				srv.StartTLS()
				t.Cleanup(srv.Close)
				src := proxiedSource(t, federationConfig(t, ProviderGCP, srv, cert), proxy)
				for range 20 { // the alert races with the request
					_, err := src.Credential(t.Context(), testScope)
					var auth *AuthError
					if !errors.As(err, &auth) {
						t.Fatalf("error = %v, want an AuthError", err)
					}
					if auth.Provider != ProviderGCP || auth.Account != testAccount {
						t.Fatalf("AuthError = %+v", auth)
					}
				}
			})
		}
		if proxy.presented.Load() != 0 {
			t.Errorf("%s: the proxy got a client certificate", scheme)
		}
	}
}
