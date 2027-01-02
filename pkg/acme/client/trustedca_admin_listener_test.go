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

package client

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/auth"
	"github.com/jeremyhahn/go-xkms/test/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// testAuthority is a certificate authority that signs the tests' client
// certificates.
type testAuthority struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// testRoot is the root the mock CAs report as their own.
var testRoot = sync.OnceValue(func() *testAuthority {
	return newTestAuthority("test root", nil)
})

// newTestAuthority creates an authority signed by parent, or a root when
// parent is nil. It panics on failure: a sync.OnceValue calls it.
func newTestAuthority(name string, parent *testAuthority) *testAuthority {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if parent == nil {
		parent = &testAuthority{cert: template, key: key}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, key.Public(), parent.key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &testAuthority{cert: cert, key: key}
}

// serveAdmin runs a TrustedCA whose CA hands out caTLS, with the admin
// listener enabled, until the test ends, and returns the admin address.
func serveAdmin(t *testing.T, caTLS *tls.Config, opts ...Option) string {
	t.Helper()
	acmePort, adminPort := getTwoDifferentPorts(t)
	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)

	tca, err := New(append([]Option{
		WithCA(newMockCAWithTLSConfig(caTLS)),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	}, opts...)...)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tca.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		assert.NoError(t, <-done)
	})
	waitForListener(t, cfg.Admin.HTTPSAddr)
	return cfg.Admin.HTTPSAddr
}

// requestAdmin sends one GET /admin/audit to addr, presenting certs whatever
// the server asks for, and returns the status or the connection's error.
func requestAdmin(t *testing.T, addr, bearer string, certs ...tls.Certificate) (int, error) {
	t.Helper()
	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				RootCAs:    adminServerRoots(t),
				ServerName: "localhost",
				MinVersion: tls.VersionTLS13,
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					if len(certs) == 0 {
						return &tls.Certificate{}, nil
					}
					return &certs[0], nil
				},
			},
		},
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/admin/audit", nil)
	require.NoError(t, err)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	require.NoError(t, resp.Body.Close())
	return resp.StatusCode, nil
}

// adminServerCert is the certificate the admin listeners of these tests
// present.
var adminServerCert = sync.OnceValues(generateSelfSignedCert)

// adminServerRoots trusts adminServerCert.
func adminServerRoots(t *testing.T) *x509.CertPool {
	t.Helper()
	cert, err := adminServerCert()
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return roots
}

// adminServerTLS is a CA's TLS configuration presenting adminServerCert and
// treating client certificates as clientAuth says.
func adminServerTLS(t *testing.T, clientAuth tls.ClientAuthType) *tls.Config {
	t.Helper()
	cert, err := adminServerCert()
	require.NoError(t, err)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   clientAuth,
	}
}

// TestAdminListener_VerifiesTheClientChain proves that without a token client
// the admin listener completes a handshake only with a client whose
// certificate the CA's own root verifies. The refusals below name the system
// tenant, or present nothing, and end in the handshake: no HTTP answer
// arrives. That holds whatever the CA's TLS configuration asks of clients.
func TestAdminListener_VerifiesTheClientChain(t *testing.T) {
	otherRoot := newTestAuthority("other root", nil)
	intermediate := newTestAuthority("test intermediate", testRoot())
	viaIntermediate := generateSystemTenantClientCert(t, intermediate)
	withChain := viaIntermediate
	withChain.Certificate = [][]byte{viaIntermediate.Certificate[0], intermediate.cert.Raw}

	perConnection := adminServerTLS(t, tls.NoClientCert)
	perConnection.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return adminServerTLS(t, tls.RequireAnyClientCert), nil
	}
	otherPool := adminServerTLS(t, tls.VerifyClientCertIfGiven)
	otherPool.ClientCAs = x509.NewCertPool()
	otherPool.ClientCAs.AddCert(otherRoot.cert)

	for _, ca := range []struct {
		name string
		cfg  *tls.Config
	}{
		{"CA asks for no certificate", adminServerTLS(t, tls.NoClientCert)},
		{"CA accepts any certificate", adminServerTLS(t, tls.RequireAnyClientCert)},
		{"CA verifies against another root", otherPool},
		{"CA configures each connection", perConnection},
	} {
		t.Run(ca.name, func(t *testing.T) {
			addr := serveAdmin(t, ca.cfg)

			for _, client := range []struct {
				name  string
				certs []tls.Certificate
			}{
				{"no certificate", nil},
				{"self-signed", []tls.Certificate{generateSystemTenantClientCert(t, nil)}},
				{"issued by another root", []tls.Certificate{generateSystemTenantClientCert(t, otherRoot)}},
				{"intermediate not sent", []tls.Certificate{viaIntermediate}},
			} {
				status, err := requestAdmin(t, addr, "", client.certs...)
				assert.Error(t, err, "%s: answered with status %d", client.name, status)
			}

			for name, cert := range map[string]tls.Certificate{
				"issued by the root":      generateSystemTenantClientCert(t, testRoot()),
				"issued through the root": withChain,
			} {
				// 501: past authentication, with the audit trail disabled.
				status, err := requestAdmin(t, addr, "", cert)
				require.NoError(t, err, name)
				assert.Equal(t, http.StatusNotImplemented, status, name)
			}
		})
	}
}

// TestAdminListener_TokenClientNeedsNoCertificate proves that with a token
// client the CA's TLS configuration stays as it is: a client without a
// certificate completes the handshake, is answered 401 without a token, and
// has its token validated by the token client.
func TestAdminListener_TokenClientNeedsNoCertificate(t *testing.T) {
	tokens := &recordingAuthClient{tokens: make(chan string, 1)}
	addr := serveAdmin(t, adminServerTLS(t, tls.NoClientCert), WithAuthClient(tokens))

	status, err := requestAdmin(t, addr, "")
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Empty(t, tokens.tokens)

	_, err = requestAdmin(t, addr, "admin-token")
	require.NoError(t, err)
	require.Len(t, tokens.tokens, 1, "the token client was not asked")
	assert.Equal(t, "admin-token", <-tokens.tokens)
}

// recordingAuthClient is a token client that records each token it validates.
type recordingAuthClient struct {
	fakeAuthClient
	tokens chan string
}

func (c *recordingAuthClient) ValidateToken(ctx context.Context, token string) (*auth.TokenClaims, error) {
	c.tokens <- token
	return c.fakeAuthClient.ValidateToken(ctx, token)
}

// TestAdminListener_NeedsTheRoot proves Serve starts no listener when the CA
// has no root to verify admin clients with.
func TestAdminListener_NeedsTheRoot(t *testing.T) {
	rootErr := errors.New("root unavailable")
	for name, tt := range map[string]struct {
		err  error
		want string
	}{
		"error":   {rootErr, rootErr.Error()},
		"no root": {nil, "no root"},
	} {
		t.Run(name, func(t *testing.T) {
			ca := &mocks.MockCertificateAuthority{}
			ca.On("Identity").Return("test-ca").Maybe()
			ca.On("IsInitialized").Return(true).Maybe()
			holdListenerCert(ca)
			ca.On("TLSConfig", mock.Anything).Return(adminServerTLS(t, tls.NoClientCert), nil)
			ca.On("TrustedRoot").Return(nil, tt.err)

			cfg := validConfig()
			cfg.Admin.Enabled = true
			tca, err := New(WithCA(ca), WithStorageFactory(newMockStorageFactory()), WithConfig(cfg))
			require.NoError(t, err)

			require.ErrorContains(t, tca.Serve(context.Background()), tt.want)
			assert.Nil(t, tca.acmeServer)
			assert.Nil(t, tca.adminServer)
		})
	}
}

// TestAdminListener_AuthenticatesEveryConnection proves a client that kept
// its TLS session is authenticated again on its next connection, also when
// the CA configures each connection. Without that, a certificate that ended
// or lost its trust would keep its access for the life of the session.
func TestAdminListener_AuthenticatesEveryConnection(t *testing.T) {
	// A CA whose session keys outlive one connection's configuration.
	withKeys := func() *tls.Config {
		cfg := adminServerTLS(t, tls.RequireAnyClientCert)
		cfg.SetSessionTicketKeys([][32]byte{{1}})
		return cfg
	}
	perConnection := withKeys()
	perConnection.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return withKeys(), nil
	}

	for name, caTLS := range map[string]*tls.Config{
		"shared configuration":         withKeys(),
		"configuration per connection": perConnection,
	} {
		t.Run(name, func(t *testing.T) {
			addr := serveAdmin(t, caTLS)
			cert := generateSystemTenantClientCert(t, testRoot())
			asked := 0
			httpClient := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					DisableKeepAlives: true,
					TLSClientConfig: &tls.Config{
						RootCAs:            adminServerRoots(t),
						ServerName:         "localhost",
						MinVersion:         tls.VersionTLS13,
						ClientSessionCache: tls.NewLRUClientSessionCache(1),
						GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
							asked++
							return &cert, nil
						},
					},
				},
			}
			for connection := 1; connection <= 2; connection++ {
				resp, err := httpClient.Get("https://" + addr + "/admin/audit")
				require.NoError(t, err)
				// Reading to the end also takes in any session ticket.
				_, err = io.Copy(io.Discard, resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				assert.Equal(t, http.StatusNotImplemented, resp.StatusCode)
				assert.False(t, resp.TLS.DidResume, "connection %d resumed a session", connection)
				assert.Equal(t, connection, asked, "connection %d presented no certificate", connection)
			}
		})
	}
}
