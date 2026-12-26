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

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/acme"

	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// ordersTestNonce is a jose.NonceSource that answers one nonce.
type ordersTestNonce string

func (n ordersTestNonce) Nonce() (string, error) { return string(n), nil }

// postAsGet sends an RFC 8555 section 6.3 POST-as-GET to url, signed by the
// account key under kid, and returns the status and the body.
func postAsGet(ctx context.Context, t *testing.T, client *http.Client, nonceURL string, key *ecdsa.PrivateKey, kid, url string) (int, []byte) {
	t.Helper()
	send := func(method, target, body string) (*http.Response, []byte) {
		req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/jose+json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		raw, err := io.ReadAll(resp.Body)
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Fatalf("close response body: %v", closeErr)
		}
		if err != nil {
			t.Fatalf("read %s: %v", target, err)
		}
		return resp, raw
	}

	nonceResp, _ := send(http.MethodHead, nonceURL, "")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, &jose.SignerOptions{
		NonceSource:  ordersTestNonce(nonceResp.Header.Get("Replay-Nonce")),
		ExtraHeaders: map[jose.HeaderKey]any{"url": url, "kid": kid},
	})
	if err != nil {
		t.Fatalf("JWS signer: %v", err)
	}
	// Empty, not nil: go-jose leaves a nil payload out of the JWS.
	jws, err := signer.Sign([]byte{})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	resp, raw := send(http.MethodPost, url, jws.FullSerialize())
	return resp.StatusCode, raw
}

// TestStartACMEServer_AccountOrdersURLIsServed follows the orders URL of a
// new account's object (RFC 8555 section 7.1.2.1) through the listener xkmsd
// serves: it must reach the orders list and answer that account's orders,
// not another account's (#3938).
func TestStartACMEServer_AccountOrdersURLIsServed(t *testing.T) {
	srv, _ := newEmbeddedQRDBServerWithCA(t)
	acmeCfg := acmeSuccessConfig(t)
	// The board's policy admits lab names, so no order here needs a real domain.
	acmeCfg.Policy = boardACMESection(t).Policy
	port := strconv.Itoa(freeLoopbackPort(t))
	acmeCfg.HTTPSAddr = "127.0.0.1:" + port
	acmeCfg.ExternalURL = "https://acme.example.com:" + port

	as, err := startACMEServer(srv, &config.Config{ACME: acmeCfg}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("startACMEServer: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = as.Shutdown(ctx)
	})

	certPEM, err := os.ReadFile(acmeCfg.TLS.CertFile)
	if err != nil {
		t.Fatalf("read ACME cert: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("ACME cert PEM did not parse")
	}
	listen := as.listener.Addr().String()
	httpClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			// The external URL names acme.example.com; it is this listener.
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, listen)
			},
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}
	t.Cleanup(httpClient.CloseIdleConnections)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	for _, name := range []string{"first.lab.internal", "second.lab.internal"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("account key: %v", err)
		}
		client := &acme.Client{
			Key:          key,
			HTTPClient:   httpClient,
			DirectoryURL: acmeCfg.ExternalURL + "/acme/directory",
		}
		account, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS)
		if err != nil {
			t.Fatalf("new-account: %v", err)
		}
		order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(name))
		if err != nil {
			t.Fatalf("new-order %s: %v", name, err)
		}

		status, body := postAsGet(ctx, t, httpClient, acmeCfg.ExternalURL+"/acme/new-nonce", key, account.URI, account.OrdersURL)
		if status != http.StatusOK {
			t.Fatalf("POST-as-GET of the account's orders URL %s: HTTP %d: %s", account.OrdersURL, status, body)
		}
		var list struct {
			Orders []string `json:"orders"`
		}
		if err := json.Unmarshal(body, &list); err != nil {
			t.Fatalf("decode orders list: %v", err)
		}
		if len(list.Orders) != 1 || list.Orders[0] != order.URI {
			t.Fatalf("orders of the account = %v, want only %s", list.Orders, order.URI)
		}
	}
}
