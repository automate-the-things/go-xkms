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
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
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

// alertingProxy is a connectProxy for one connection, over TLS 1.3, that can
// end that connection with an alert of its choice while the tunnel is open.
// crypto/tls cannot, so the record is made here.
type alertingProxy struct {
	*connectProxy
	conn *recordConn

	mu     sync.Mutex
	suite  uint16
	secret []byte // the proxy's application traffic secret
}

// recordConn counts the TLS records written to it, one in each Write.
type recordConn struct {
	net.Conn
	mu      sync.Mutex
	written uint64
}

func (c *recordConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.written++
	return c.Conn.Write(b)
}

type recordListener struct {
	net.Listener
	conn *recordConn
}

func (l recordListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.conn.Conn = conn
	return l.conn, nil
}

func startAlertingProxy(t *testing.T) *alertingProxy {
	t.Helper()
	p := &alertingProxy{connectProxy: new(connectProxy), conn: new(recordConn)}
	var keyLog bytes.Buffer // written in the handshake, before the request is served
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The records of the handshake had other keys, and numbers of their own.
		p.conn.mu.Lock()
		p.conn.written = 0
		p.conn.mu.Unlock()
		p.mu.Lock()
		p.suite = r.TLS.CipherSuite
		for line := range strings.Lines(keyLog.String()) {
			if fields := strings.Fields(line); len(fields) == 3 && fields[0] == "SERVER_TRAFFIC_SECRET_0" {
				p.secret, _ = hex.DecodeString(fields[2])
			}
		}
		p.mu.Unlock()
		p.serve(w, r)
	}))
	srv.Listener = recordListener{Listener: srv.Listener, conn: p.conn}
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, KeyLogWriter: &keyLog}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	p.url = u
	return p
}

// alert sends a fatal alert on the connection with the client, as RFC 9846,
// sections 5.2 and 7.3, protects it.
func (p *alertingProxy) alert(code byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	expand := func(label string, n int) ([]byte, error) {
		info := append([]byte{0, byte(n), byte(len("tls13 ") + len(label))}, "tls13 "+label...)
		return hkdf.Expand(sha256.New, p.secret, string(append(info, 0)), n)
	}
	var (
		keyLen  int
		newAEAD func(key []byte) (cipher.AEAD, error)
	)
	switch p.suite {
	case tls.TLS_AES_128_GCM_SHA256:
		keyLen, newAEAD = 16, func(key []byte) (cipher.AEAD, error) {
			block, err := aes.NewCipher(key)
			if err != nil {
				return nil, err
			}
			return cipher.NewGCM(block)
		}
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		keyLen, newAEAD = chacha20poly1305.KeySize, chacha20poly1305.New
	default:
		return fmt.Errorf("the proxy's connection has the cipher suite %s", tls.CipherSuiteName(p.suite))
	}
	key, err := expand("key", keyLen)
	if err != nil {
		return err
	}
	nonce, err := expand("iv", 12)
	if err != nil {
		return err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return err
	}

	p.conn.mu.Lock()
	number := binary.BigEndian.AppendUint64(make([]byte, 4, 12), p.conn.written)
	p.conn.mu.Unlock()
	for i := range nonce {
		nonce[i] ^= number[i]
	}
	plain := []byte{2, code, 21} // fatal, the alert, the content type
	header := []byte{23, 3, 3, 0, byte(len(plain) + aead.Overhead())}
	_, err = p.conn.Write(append(header, aead.Seal(nil, nonce, plain, header)...))
	return err
}

// The provider has asked for the certificate, and then an alert that speaks
// about a certificate ends the exchange. Only the provider's is a refusal.
func TestFederation_AlertBehindHTTPSProxy_OnlyTheProvidersRefuses(t *testing.T) {
	const badCertificate = 42
	ca := newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	for name, version := range tlsVersions {
		for sender, refused := range map[string]bool{"the provider": true, "the proxy": false} {
			t.Run(name+"/"+sender, func(t *testing.T) {
				proxy := startAlertingProxy(t)
				over := make(chan struct{}) // closed once the client has its error
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
				srv.Config.ErrorLog = log.New(io.Discard, "", 0)
				srv.TLS = &tls.Config{
					MinVersion: version, MaxVersion: version, ClientAuth: tls.RequireAnyClientCert,
					VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
						if refused {
							return errors.New("refused") // crypto/tls sends bad_certificate
						}
						if err := proxy.alert(badCertificate); err != nil {
							t.Errorf("the proxy's alert: %v", err)
						}
						<-over
						return nil
					},
				}
				srv.StartTLS()
				t.Cleanup(srv.Close)

				cred, err := proxiedSource(t, federationConfig(t, ProviderGCP, srv, cert), proxy.connectProxy).
					Credential(t.Context(), testScope)
				close(over)
				if cred != nil || err == nil {
					t.Fatalf("Credential = %v, %v; want an error", cred, err)
				}
				var op *net.OpError
				if cause := errors.Unwrap(err); !errors.As(err, &op) || !strings.Contains(cause.Error(), "remote error: tls: bad certificate") {
					t.Errorf("cause = %v, want the alert", cause)
				}
				if got := errors.Is(err, ErrAuthentication); got != refused {
					t.Errorf("error = %v, an AuthError: %v, want %v", err, got, refused)
				}
				if proxy.tunnels.Load() != 1 {
					t.Errorf("%d tunnels, want 1", proxy.tunnels.Load())
				}
			})
		}
	}
}

// net/http is told of a plain proxy in the place of an https one. The address
// keeps the port of https and the proxy's login.
func TestFederation_ProxyAddress(t *testing.T) {
	for given, want := range map[string]string{
		"https://user:pass@proxy.example": "http://user:pass@proxy.example:443",
		"https://proxy.example:8443":      "http://proxy.example:8443",
		"https://[2001:db8::1]":           "http://[2001:db8::1]:443",
		"http://proxy.example":            "http://proxy.example",
		"socks5://proxy.example":          "socks5://proxy.example",
	} {
		t.Run(given, func(t *testing.T) {
			proxy, err := url.Parse(given)
			if err != nil {
				t.Fatal(err)
			}
			src := &federationSource{proxy: func(*http.Request) (*url.URL, error) { return proxy, nil }}
			transport, ok := src.client(nil, new(atomic.Bool)).Transport.(*http.Transport)
			if !ok {
				t.Fatal("the client has no http.Transport")
			}
			got, err := transport.Proxy(httptest.NewRequest(http.MethodPost, "https://provider.example/", nil))
			if err != nil || got.String() != want {
				t.Errorf("proxy = %v, %v; want %s", got, err, want)
			}
			if proxy.String() != given {
				t.Errorf("the configured address became %s", proxy)
			}
		})
	}
}
