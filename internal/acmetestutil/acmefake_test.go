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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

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
