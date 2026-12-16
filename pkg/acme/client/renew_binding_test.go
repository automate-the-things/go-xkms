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

package client

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// renewTestCert issues a self-signed certificate for the DNS names over key.
func renewTestCert(t *testing.T, key *ecdsa.PrivateKey, names ...string) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// renewTestCSR returns a DER CSR for the DNS names signed by key.
func renewTestCSR(t *testing.T, key crypto.Signer, names ...string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: names[0]},
		DNSNames: names,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func renewTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// renewTestClient returns a client whose server fails every request and
// counts how many reached it.
func renewTestClient(t *testing.T) (*Client, *int64) {
	t.Helper()
	var hits int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	accountKey := renewTestKey(t)
	httpClient := server.Client()
	return &Client{
		accountSigner: accountKey,
		client:        &acme.Client{DirectoryURL: server.URL + "/directory", Key: accountKey, HTTPClient: httpClient},
		httpClient:    httpClient,
		config:        DefaultConfig(),
		logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, &hits
}

// TestClient_RenewCertificate_RefusesAnotherIdentity: a renewal is bound to
// the certificate it renews. A request or CSR naming another identifier, a
// CSR over another public key, or no old certificate at all is refused
// before any request reaches the server.
func TestClient_RenewCertificate_RefusesAnotherIdentity(t *testing.T) {
	certKey := renewTestKey(t)
	oldCert := renewTestCert(t, certKey, "a.example")

	cases := []struct {
		name    string
		oldCert *x509.Certificate
		req     *CertificateRequest
	}{
		{"csr for another domain", oldCert, &CertificateRequest{
			AuthzType: "dns", AuthzValue: "b.example", ChallengeType: "http-01",
			CSR: renewTestCSR(t, certKey, "b.example"),
		}},
		{"csr adds a domain", oldCert, &CertificateRequest{
			AuthzType: "dns", AuthzValue: "a.example", ChallengeType: "http-01",
			CSR: renewTestCSR(t, certKey, "a.example", "b.example"),
		}},
		{"identifier is another domain", oldCert, &CertificateRequest{
			AuthzType: "dns", AuthzValue: "b.example", ChallengeType: "http-01",
			CSR: renewTestCSR(t, certKey, "a.example"),
		}},
		{"csr over another key", oldCert, &CertificateRequest{
			AuthzType: "dns", AuthzValue: "a.example", ChallengeType: "http-01",
			CSR: renewTestCSR(t, renewTestKey(t), "a.example"),
		}},
		{"no old certificate", nil, &CertificateRequest{
			AuthzType: "dns", AuthzValue: "a.example", ChallengeType: "http-01",
			CSR: renewTestCSR(t, certKey, "a.example"),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, hits := renewTestClient(t)
			_, err := client.RenewCertificate(context.Background(), tc.oldCert, tc.req)
			if err == nil {
				t.Fatal("renewal succeeded")
			}
			if !errors.Is(err, ErrRenewalMismatch) {
				t.Fatalf("error %v is not ErrRenewalMismatch", err)
			}
			if n := atomic.LoadInt64(hits); n != 0 {
				t.Fatalf("%d requests reached the server for a refused renewal", n)
			}
		})
	}
}

// TestClient_RenewCertificate_SameIdentityReachesServer: a CSR for the old
// certificate's names over its key passes the binding check and goes on to
// the server.
func TestClient_RenewCertificate_SameIdentityReachesServer(t *testing.T) {
	certKey := renewTestKey(t)
	oldCert := renewTestCert(t, certKey, "a.example", "www.a.example")
	client, hits := renewTestClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := client.RenewCertificate(ctx, oldCert, &CertificateRequest{
		AuthzType: "dns", AuthzValue: "www.a.example", ChallengeType: "http-01",
		CSR: renewTestCSR(t, certKey, "a.example", "www.a.example"),
	})
	if errors.Is(err, ErrRenewalMismatch) {
		t.Fatalf("matching renewal refused: %v", err)
	}
	if atomic.LoadInt64(hits) == 0 {
		t.Fatal("matching renewal never reached the server")
	}
}
