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

//go:build gcpkms || azurekv

package embeddednode

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
)

// loopbackProviders answers for the token endpoints and key services of Google and
// Azure on the loopback interface, and keeps the credential of every request a
// key service got one with.
type loopbackProviders struct {
	mu     sync.Mutex
	bearer []string
}

// taken returns the credentials kept since the last call.
func (p *loopbackProviders) taken() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	bearer := p.bearer
	p.bearer = nil
	return bearer
}

func (p *loopbackProviders) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Host {
	case "oauth2.googleapis.com", "login.microsoftonline.com":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"preseal-token","token_type":"Bearer","expires_in":3600}`)
		return
	}
	authorization := r.Header.Get("Authorization")
	if authorization != "" {
		p.mu.Lock()
		p.bearer = append(p.bearer, authorization)
		p.mu.Unlock()
	}
	switch {
	case r.Header.Get("Content-Type") == "application/grpc":
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "7")
		w.Header().Set("Grpc-Message", "refused by the stub")
	case authorization == "":
		w.Header().Set("WWW-Authenticate",
			`Bearer authorization="https://login.microsoftonline.com/tenant", resource="https://vault.azure.net"`)
		w.WriteHeader(http.StatusUnauthorized)
	default:
		w.WriteHeader(http.StatusForbidden)
	}
}

// inOwnProcess reports whether this is the child process a test runs its body
// in. In the test process it starts that child and fails the test when the
// child fails. The trusted roots and the proxy a provider client uses are
// settings of the whole process, so they are replaced in a child only.
func inOwnProcess(t *testing.T) bool {
	t.Helper()
	const marker = "XKMS_TEST_LOOPBACK_PROVIDERS"
	if os.Getenv(marker) != "" {
		return true
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), marker+"=1",
		"GODEBUG="+strings.TrimPrefix(os.Getenv("GODEBUG")+",x509usefallbackroots=1", ","))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	require.Contains(t, string(out), "--- PASS: "+t.Name()+" ")
	return false
}

// startLoopbackProviders sends every HTTPS connection of this process to a
// loopbackProviders, through a proxy, so the production clients run unchanged and
// nothing leaves the machine. Only a child process may call it (inOwnProcess).
func startLoopbackProviders(t *testing.T) *loopbackProviders {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames: []string{
			"cloudkms.googleapis.com", "oauth2.googleapis.com",
			"unit.vault.azure.net", "login.microsoftonline.com",
		},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	x509.SetFallbackRoots(roots)

	providers := &loopbackProviders{}
	stub := httptest.NewUnstartedServer(providers)
	stub.EnableHTTP2 = true
	stub.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
	stub.StartTLS()
	t.Cleanup(stub.Close)

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		upstream, err := net.Dial("tcp", stub.Listener.Addr().String())
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = upstream.Close() }()
		client, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = client.Close() }()
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() {
			_, _ = io.Copy(upstream, client)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(client, upstream)
	}))
	t.Cleanup(proxy.Close)
	for _, name := range []string{"HTTPS_PROXY", "https_proxy"} {
		t.Setenv(name, proxy.URL)
	}
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		t.Setenv(name, "")
	}
	return providers
}

// failingSource is a credential source that has no credential.
type failingSource struct{ err error }

func (s *failingSource) Credential(context.Context, string) (*cloudidentity.Credential, error) {
	return nil, s.err
}

// TestCloudNodeSeal_RequestCarriesTheSourceToken resolves the node seal over
// the production Google and Azure clients. It proves the requests to the key
// service carry the token of the source credential_source names and no other,
// and that a source without a credential stops the start before any request
// carries one.
func TestCloudNodeSeal_RequestCarriesTheSourceToken(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	providers := startLoopbackProviders(t)
	documents := presealedCredentials(t)
	noIdentity := errors.New("the machine has no identity")

	for id, tc := range cloudSealCredentialCases {
		if tc.provider == cloudidentity.ProviderAWS {
			continue // signs its requests, and sends no bearer token
		}
		for _, setting := range []string{"instance", "preseal"} {
			resolve := func(t *testing.T) error {
				cfg := cloudNodeSealConfig(t, id)
				cfg.Datastore.Mode = "standalone"
				tc.configure(cfg, setting)
				res, err := ResolveNodeSeal(cfg, testLogger())
				assert.False(t, res.Enabled)
				return err
			}
			t.Run(string(id)+"/"+setting, func(t *testing.T) {
				withInstanceSource(t)
				withPresealed(t, documents)
				require.Error(t, resolve(t), "the stub refuses every request")
				bearer := providers.taken()
				require.NotEmpty(t, bearer, "no request reached the key service with a credential")
				for _, got := range bearer {
					assert.Equal(t, "Bearer "+setting+"-token", got)
				}
			})
			t.Run(string(id)+"/"+setting+"/without a credential", func(t *testing.T) {
				withInstanceSource(t)
				newCloudSealInstance = func(cloudidentity.Provider, string) (cloudidentity.Source, error) {
					return &failingSource{err: noIdentity}, nil
				}
				withPresealed(t, nil)
				want := noIdentity.Error()
				if setting == "preseal" {
					want = "platform/" + string(id) + "-credential"
				}
				var nodeErr *NodeSealError
				require.ErrorAs(t, resolve(t), &nodeErr)
				assert.ErrorContains(t, nodeErr.Err, want)
				assert.Empty(t, providers.taken())
			})
		}
	}
}
