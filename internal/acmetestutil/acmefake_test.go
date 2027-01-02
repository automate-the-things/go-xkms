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

package testutil

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/acme"
)

// fakeTestKey is a fresh P-256 key.
func fakeTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// selfSignedDER is a self-signed certificate for dnsName, generated at test
// time.
func selfSignedDER(t *testing.T, dnsName string) []byte {
	t.Helper()
	k := fakeTestKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// csrFor is a PKCS #10 request for the DNS names dnsNames.
func csrFor(t *testing.T, dnsNames ...string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: dnsNames[0]},
		DNSNames: dnsNames,
	}, fakeTestKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// The fake answers with the DNS identifier the client ordered: the order
// and its authorization name it, and finalize refuses a CSR whose DNS names
// differ from it, as a real server does (RFC 8555 §7.4).
func TestFakeACMEDirectory_BindsOrderToTheOrderedIdentifier(t *testing.T) {
	d := NewFakeACMEDirectory(t, []string{"http-01"}, [][]byte{selfSignedDER(t, "a.example")})
	ctx := context.Background()
	c := &acme.Client{Key: fakeTestKey(t), DirectoryURL: d.DirectoryURL()}
	if _, err := c.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil {
		t.Fatalf("register: %v", err)
	}
	want := acme.AuthzID{Type: "dns", Value: "a.example"}
	order, err := c.AuthorizeOrder(ctx, []acme.AuthzID{want})
	if err != nil {
		t.Fatalf("new order: %v", err)
	}
	if len(order.Identifiers) != 1 || order.Identifiers[0] != want {
		t.Errorf("order identifiers %v, want [%v]", order.Identifiers, want)
	}
	authz, err := c.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil {
		t.Fatalf("authorization: %v", err)
	}
	if authz.Identifier != want {
		t.Errorf("authorization identifier %v, want %v", authz.Identifier, want)
	}
	if _, err := c.Accept(ctx, authz.Challenges[0]); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if _, err := c.WaitOrder(ctx, order.URI); err != nil {
		t.Fatalf("wait order: %v", err)
	}
	if _, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csrFor(t, "b.example"), true); err == nil {
		t.Error("finalize issued a CSR for b.example on an order for a.example")
	}
	if _, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csrFor(t, "a.example"), true); err != nil {
		t.Errorf("finalize with the ordered name: %v", err)
	}
}

// A DNS order names DNS identifiers only: finalize refuses a CSR for the
// ordered name that also carries an IP address, email address or URI SAN.
func TestFakeACMEDirectory_RejectsNonDNSNamesOnADNSOrder(t *testing.T) {
	d := NewFakeACMEDirectory(t, []string{"http-01"}, [][]byte{selfSignedDER(t, "a.example")})
	ctx := context.Background()
	c := &acme.Client{Key: fakeTestKey(t), DirectoryURL: d.DirectoryURL()}
	if _, err := c.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil {
		t.Fatalf("register: %v", err)
	}
	order, err := c.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "dns", Value: "a.example"}})
	if err != nil {
		t.Fatalf("new order: %v", err)
	}
	authz, err := c.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil {
		t.Fatalf("authorization: %v", err)
	}
	if _, err := c.Accept(ctx, authz.Challenges[0]); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if _, err := c.WaitOrder(ctx, order.URI); err != nil {
		t.Fatalf("wait order: %v", err)
	}
	uri, err := url.Parse("spiffe://example/a")
	if err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string]x509.CertificateRequest{
		"IP address":    {IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}},
		"email address": {EmailAddresses: []string{"a@a.example"}},
		"URI":           {URIs: []*url.URL{uri}},
	} {
		t.Run(name, func(t *testing.T) {
			tmpl := extra
			tmpl.Subject = pkix.Name{CommonName: "a.example"}
			tmpl.DNSNames = []string{"a.example"}
			csr, err := x509.CreateCertificateRequest(rand.Reader, &tmpl, fakeTestKey(t))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csr, true); err == nil {
				t.Errorf("finalize issued a CSR with an extra %s SAN on a DNS order", name)
			}
		})
	}
	if _, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csrFor(t, "a.example"), true); err != nil {
		t.Errorf("finalize with the ordered name alone: %v", err)
	}
}

// registered is a client whose account key d has registered.
func registered(t *testing.T, d *FakeACMEDirectory) *acme.Client {
	t.Helper()
	c := &acme.Client{Key: fakeTestKey(t), DirectoryURL: d.DirectoryURL()}
	if _, err := c.Register(context.Background(), &acme.Account{}, acme.AcceptTOS); err != nil {
		t.Fatalf("register: %v", err)
	}
	return c
}

// newOrder orders a certificate for a.example and returns the order and its
// authorization.
func newOrder(t *testing.T, c *acme.Client) (*acme.Order, *acme.Authorization) {
	t.Helper()
	ctx := context.Background()
	order, err := c.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "dns", Value: "a.example"}})
	if err != nil {
		t.Fatalf("new order: %v", err)
	}
	authz, err := c.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil {
		t.Fatalf("authorization: %v", err)
	}
	return order, authz
}

// wantProblem checks that err is the ACME problem errType with status.
func wantProblem(t *testing.T, err error, status int, errType string) {
	t.Helper()
	var problem *acme.Error
	if !errors.As(err, &problem) {
		t.Fatalf("got %v, want the ACME problem %s", err, errType)
	}
	if want := "urn:ietf:params:acme:error:" + errType; problem.StatusCode != status || problem.ProblemType != want {
		t.Errorf("got %d %s, want %d %s", problem.StatusCode, problem.ProblemType, status, want)
	}
}

// send sends one request to a directory's URL.
func send(t *testing.T, method, url, contentType, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// freshNonce takes a nonce from d.
func freshNonce(t *testing.T, d *FakeACMEDirectory) string {
	t.Helper()
	resp := send(t, http.MethodHead, d.URL+"/new-nonce", "", "")
	_ = resp.Body.Close()
	return resp.Header.Get("Replay-Nonce")
}

// sign is payload as a flattened JWS signed by key with the given header.
func sign(t *testing.T, key *ecdsa.PrivateKey, header map[jose.HeaderKey]interface{}, payload string) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, &jose.SignerOptions{ExtraHeaders: header})
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	return jws.FullSerialize()
}

// post sends body to url and returns the answer's status and problem type.
func post(t *testing.T, url, contentType, body string) (int, string) {
	t.Helper()
	resp := send(t, http.MethodPost, url, contentType, body)
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var problem struct {
		Type string `json:"type"`
	}
	if resp.StatusCode >= 400 {
		if err := json.Unmarshal(data, &problem); err != nil {
			t.Fatalf("answer %d is no problem document: %v", resp.StatusCode, err)
		}
	}
	return resp.StatusCode, strings.TrimPrefix(problem.Type, "urn:ietf:params:acme:error:")
}

const joseJSON = "application/jose+json"

// An order is finalized only when it is ready: not while its authorization
// is pending, and not again once it is valid (RFC 8555 §7.4). Before it is
// valid it has no certificate.
func TestFakeACMEDirectory_FinalizeBeforeReadyRefused(t *testing.T) {
	d := NewFakeACMEDirectory(t, []string{"http-01"}, [][]byte{selfSignedDER(t, "a.example")})
	ctx := context.Background()
	c := registered(t, d)
	order, authz := newOrder(t, c)

	_, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csrFor(t, "a.example"), true)
	wantProblem(t, err, http.StatusForbidden, "orderNotReady")
	if got, err := c.GetOrder(ctx, order.URI); err != nil || got.Status != acme.StatusPending {
		t.Fatalf("order after the refused finalize: %+v, %v, want pending", got, err)
	}
	_, err = c.FetchCert(ctx, d.URL+"/cert/1", true)
	wantProblem(t, err, http.StatusNotFound, "malformed")

	if _, err := c.Accept(ctx, authz.Challenges[0]); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if _, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csrFor(t, "a.example"), true); err != nil {
		t.Fatalf("finalize a ready order: %v", err)
	}
	// A challenge answered again does not take the order back to ready.
	if _, err := c.Accept(ctx, authz.Challenges[0]); err != nil {
		t.Fatalf("accept again: %v", err)
	}
	_, _, err = c.CreateOrderCert(ctx, order.FinalizeURL, csrFor(t, "a.example"), true)
	wantProblem(t, err, http.StatusForbidden, "orderNotReady")
}

// A device configuration is asked for only once the order is ready.
func TestFakeACMEDirectory_DeviceConfigurationBeforeReadyRefused(t *testing.T) {
	d := NewFakeACMEDirectory(t, []string{"enroll-01"}, nil)
	const mac = "02:00:5e:10:00:01"
	if err := d.SetDeviceConfiguration(mac, []byte("template")); err != nil {
		t.Fatal(err)
	}
	c := registered(t, d)
	_, authz := newOrder(t, c)
	ask := func() (int, string) {
		url := d.URL + "/order/1/device-configuration"
		return post(t, url, joseJSON, sign(t, c.Key.(*ecdsa.PrivateKey), map[jose.HeaderKey]interface{}{
			"kid": string(c.KID), "nonce": freshNonce(t, d), "url": url,
		}, `{"mac":"`+mac+`"}`))
	}
	if status, problem := ask(); status != http.StatusForbidden || problem != "orderNotReady" {
		t.Errorf("pending order: got %d %s, want 403 orderNotReady", status, problem)
	}
	if _, err := c.Accept(context.Background(), authz.Challenges[0]); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if status, problem := ask(); status != http.StatusNoContent {
		t.Errorf("ready order: got %d %s, want 204", status, problem)
	}
}

// A challenge the directory never offered is not found, and answering it
// leaves the order as it was.
func TestFakeACMEDirectory_UnknownChallengeNotFound(t *testing.T) {
	d := NewFakeACMEDirectory(t, []string{"http-01"}, nil)
	ctx := context.Background()
	c := registered(t, d)
	order, _ := newOrder(t, c)
	for _, index := range []string{"0", "2", "x"} {
		_, err := c.Accept(ctx, &acme.Challenge{Type: "http-01", URI: d.URL + "/challenge/" + index})
		wantProblem(t, err, http.StatusNotFound, "malformed")
	}
	if got, err := c.GetOrder(ctx, order.URI); err != nil || got.Status != acme.StatusPending {
		t.Errorf("order after unknown challenges: %+v, %v, want pending", got, err)
	}
}

// Reading a challenge does not attempt it (RFC 8555 §7.5.1).
func TestFakeACMEDirectory_ReadingAChallengeDoesNotAttemptIt(t *testing.T) {
	d := NewFakeACMEDirectory(t, []string{"http-01"}, nil)
	ctx := context.Background()
	c := registered(t, d)
	order, authz := newOrder(t, c)
	if got, err := c.GetChallenge(ctx, authz.Challenges[0].URI); err != nil || got.Status != acme.StatusPending {
		t.Fatalf("challenge: %+v, %v, want pending", got, err)
	}
	if got, err := c.GetOrder(ctx, order.URI); err != nil || got.Status != acme.StatusPending {
		t.Errorf("order: %+v, %v, want pending", got, err)
	}
}

// Every request but those for the directory and a nonce carries a JWS by the
// key it names, for the URL it is sent to; a request for an account's
// resources names the account's key identifier (RFC 8555 §6.2 to §6.4).
func TestFakeACMEDirectory_UnsignedRequestRefused(t *testing.T) {
	d := NewFakeACMEDirectory(t, []string{"http-01"}, nil)
	c := registered(t, d)
	other := registered(t, d)
	order, _ := newOrder(t, c)
	key := c.Key.(*ecdsa.PrivateKey)
	stranger := fakeTestKey(t)
	kid := string(c.KID)
	jwk := jose.JSONWebKey{Key: &key.PublicKey}

	type header = map[jose.HeaderKey]interface{}
	head := func(set header) header {
		h := header{"nonce": freshNonce(t, d), "url": order.URI}
		for k, v := range set {
			h[k] = v
		}
		return h
	}
	// edit changes the members of a good request's envelope.
	edit := func(change func(map[string]interface{})) string {
		var envelope map[string]interface{}
		if err := json.Unmarshal([]byte(sign(t, key, head(header{"kid": kid}), "")), &envelope); err != nil {
			t.Fatal(err)
		}
		change(envelope)
		out, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}

	for _, tt := range []struct {
		name, contentType, body string
		status                  int
		problem                 string
	}{
		{"signed by the account", joseJSON, sign(t, key, head(header{"kid": kid}), ""), http.StatusOK, ""},
		{"no JWS", joseJSON, `{}`, http.StatusBadRequest, "malformed"},
		{"empty signature", joseJSON, edit(func(e map[string]interface{}) { e["signature"] = "" }), http.StatusBadRequest, "malformed"},
		{"no signature", joseJSON, edit(func(e map[string]interface{}) { delete(e, "signature") }), http.StatusBadRequest, "malformed"},
		{"another payload", joseJSON, edit(func(e map[string]interface{}) {
			e["payload"] = base64.RawURLEncoding.EncodeToString([]byte("{}"))
		}), http.StatusBadRequest, "malformed"},
		{"unprotected header", joseJSON, edit(func(e map[string]interface{}) { e["header"] = header{"x": "y"} }), http.StatusBadRequest, "malformed"},
		{"another key under the account's kid", joseJSON, sign(t, stranger, head(header{"kid": kid}), ""), http.StatusBadRequest, "malformed"},
		{"unknown kid", joseJSON, sign(t, key, head(header{"kid": kid + "9"}), ""), http.StatusBadRequest, "accountDoesNotExist"},
		{"no key named", joseJSON, sign(t, key, head(nil), ""), http.StatusBadRequest, "malformed"},
		{"jwk for kid", joseJSON, sign(t, key, head(header{"jwk": jwk}), ""), http.StatusBadRequest, "malformed"},
		{"jwk and kid", joseJSON, sign(t, key, head(header{"jwk": jwk, "kid": kid}), ""), http.StatusBadRequest, "malformed"},
		{"another URL", joseJSON, sign(t, key, head(header{"kid": kid, "url": d.URL + "/authz/1"}), ""), http.StatusForbidden, "unauthorized"},
		{"another account's order", joseJSON, sign(t, other.Key.(*ecdsa.PrivateKey), head(header{"kid": string(other.KID)}), ""), http.StatusNotFound, "malformed"},
		{"POST-as-GET with a payload", joseJSON, sign(t, key, head(header{"kid": kid}), "{}"), http.StatusBadRequest, "malformed"},
		{"another content type", "application/json", sign(t, key, head(header{"kid": kid}), ""), http.StatusUnsupportedMediaType, "malformed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if status, problem := post(t, order.URI, tt.contentType, tt.body); status != tt.status || problem != tt.problem {
				t.Errorf("got %d %q, want %d %q", status, problem, tt.status, tt.problem)
			}
		})
	}

	t.Run("GET", func(t *testing.T) {
		resp := send(t, http.MethodGet, order.URI, "", "")
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("got %d, want 405", resp.StatusCode)
		}
	})
	for _, path := range []string{"/new-account", "/new-order", "/authz/1", "/challenge/1", "/finalize/1", "/cert/1", "/revoke-cert", "/order/1/device-configuration"} {
		t.Run(path, func(t *testing.T) {
			if status, problem := post(t, d.URL+path, joseJSON, `{"payload":"e30"}`); status != http.StatusBadRequest || problem != "malformed" {
				t.Errorf("unsigned request: got %d %q, want 400 malformed", status, problem)
			}
		})
	}
	t.Run("newAccount under a kid", func(t *testing.T) {
		target := d.URL + "/new-account"
		body := sign(t, key, head(header{"kid": kid, "url": target}), "{}")
		if status, problem := post(t, target, joseJSON, body); status != http.StatusBadRequest || problem != "malformed" {
			t.Errorf("got %d %q, want 400 malformed", status, problem)
		}
	})
}

// A certificate is revoked by an account or by the certificate's own key,
// and by no other key (RFC 8555 §7.6).
func TestFakeACMEDirectory_RevokeByAnotherKeyRefused(t *testing.T) {
	d := NewFakeACMEDirectory(t, nil, nil)
	key := fakeTestKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c := registered(t, d)
	wantProblem(t, c.RevokeCert(ctx, fakeTestKey(t), der, acme.CRLReasonUnspecified), http.StatusForbidden, "unauthorized")
	if err := c.RevokeCert(ctx, key, der, acme.CRLReasonUnspecified); err != nil {
		t.Errorf("revoke with the certificate's key: %v", err)
	}
	if err := c.RevokeCert(ctx, nil, der, acme.CRLReasonUnspecified); err != nil {
		t.Errorf("revoke with the account's key: %v", err)
	}
}

// A nonce is good for one request, and only one the directory handed out is
// good at all; the refusal carries a fresh one (RFC 8555 §6.5).
func TestFakeACMEDirectory_UsedNonceRefused(t *testing.T) {
	d := NewFakeACMEDirectory(t, []string{"http-01"}, nil)
	c := registered(t, d)
	order, _ := newOrder(t, c)
	request := func(nonce string) string {
		return sign(t, c.Key.(*ecdsa.PrivateKey), map[jose.HeaderKey]interface{}{
			"kid": string(c.KID), "nonce": nonce, "url": order.URI,
		}, "")
	}

	nonce := freshNonce(t, d)
	if status, problem := post(t, order.URI, joseJSON, request(nonce)); status != http.StatusOK {
		t.Fatalf("fresh nonce: got %d %s", status, problem)
	}
	for name, bad := range map[string]string{
		"used":    nonce,
		"unknown": base64.RawURLEncoding.EncodeToString([]byte("not from here")),
		"empty":   "",
	} {
		t.Run(name, func(t *testing.T) {
			if status, problem := post(t, order.URI, joseJSON, request(bad)); status != http.StatusBadRequest || problem != "badNonce" {
				t.Errorf("got %d %q, want 400 badNonce", status, problem)
			}
		})
	}

	resp := send(t, http.MethodPost, order.URI, joseJSON, request(nonce))
	_ = resp.Body.Close()
	if status, problem := post(t, order.URI, joseJSON, request(resp.Header.Get("Replay-Nonce"))); status != http.StatusOK {
		t.Errorf("the nonce of the refusal: got %d %s, want 200", status, problem)
	}
}

// An http-01 validation that fails leaves the challenge invalid with the
// reason, and the authorization and the order invalid (RFC 8555 §7.1.6): the
// order cannot be finalized, and a second response does not revive it.
func TestFakeACMEDirectory_HTTP01Failure(t *testing.T) {
	d := NewFakeACMEDirectory(t, []string{"http-01"}, [][]byte{selfSignedDER(t, "a.example")})
	ctx := context.Background()
	c := registered(t, d)
	order, authz := newOrder(t, c)

	calls := 0
	d.SetHTTP01Validator(func(identifier, token, keyAuth string) error {
		calls++
		want, err := c.HTTP01ChallengeResponse(authz.Challenges[0].Token)
		if err != nil || identifier != "a.example" || token != authz.Challenges[0].Token || keyAuth != want {
			t.Errorf("validator got %q %q %q, want a.example %q %q (%v)", identifier, token, keyAuth, authz.Challenges[0].Token, want, err)
		}
		return errors.New("nothing listens there")
	})
	for range 2 {
		challenge, err := c.Accept(ctx, authz.Challenges[0])
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
		if challenge.Status != acme.StatusInvalid {
			t.Errorf("challenge is %s, want invalid", challenge.Status)
		}
		wantProblem(t, challenge.Error, http.StatusForbidden, "incorrectResponse")
		if challenge.Error != nil && !strings.Contains(challenge.Error.Error(), "nothing listens there") {
			t.Errorf("challenge error %v does not name the reason", challenge.Error)
		}
	}
	if calls != 1 {
		t.Errorf("the validator ran %d times, want 1", calls)
	}

	if got, err := c.GetAuthorization(ctx, order.AuthzURLs[0]); err != nil || got.Status != acme.StatusInvalid {
		t.Errorf("authorization: %+v, %v, want invalid", got, err)
	}
	if got, err := c.GetOrder(ctx, order.URI); err != nil || got.Status != acme.StatusInvalid {
		t.Errorf("order: %+v, %v, want invalid", got, err)
	}
	_, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csrFor(t, "a.example"), true)
	wantProblem(t, err, http.StatusForbidden, "orderNotReady")
}

// A download that runs beside finalize gets the whole chain or no
// certificate at all, never one half stored; -race holds the storage.
func TestFakeACMEDirectory_FinalizeAndDownloadTogether(t *testing.T) {
	d := NewFakeACMEDirectory(t, []string{"http-01"}, nil)
	leaf := selfSignedDER(t, "a.example")
	issuing := make(chan struct{})
	refused := make(chan struct{})
	d.SetCertsFromCSR(func([]byte) ([][]byte, error) {
		close(issuing)
		<-refused
		return [][]byte{leaf}, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := registered(t, d)
	order, authz := newOrder(t, c)
	if _, err := c.Accept(ctx, authz.Challenges[0]); err != nil {
		t.Fatalf("accept: %v", err)
	}
	csr := csrFor(t, "a.example")

	downloaded := make(chan error, 1)
	go func() {
		<-issuing
		// The order is processing: no certificate yet.
		_, err := c.FetchCert(ctx, d.URL+"/cert/1", true)
		close(refused)
		var problem *acme.Error
		if !errors.As(err, &problem) || problem.StatusCode != http.StatusNotFound {
			downloaded <- errors.New("a processing order served a certificate")
			return
		}
		for {
			chain, err := c.FetchCert(ctx, d.URL+"/cert/1", true)
			if errors.As(err, &problem) && problem.StatusCode == http.StatusNotFound {
				continue
			}
			if err == nil && (len(chain) != 1 || !bytes.Equal(chain[0], leaf)) {
				err = errors.New("the download is not the issued chain")
			}
			downloaded <- err
			return
		}
	}()
	if _, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csr, true); err != nil {
		t.Errorf("finalize: %v", err)
	}
	if err := <-downloaded; err != nil {
		t.Errorf("download: %v", err)
	}
}
