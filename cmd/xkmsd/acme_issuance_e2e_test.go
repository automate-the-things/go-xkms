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

// Row enrolment-imx95-e2e (#2258): the ACME server the board mounts
// (startACMEServer, the same construction path as xkmsd's main), configured
// with the board's acme: section (test/e2e/imx95-acme.yaml), issues a
// certificate to an independent RFC 8555 client (golang.org/x/crypto/acme)
// over http-01: account, order, authorization, challenge, finalize,
// certificate. The board run differs only in its listener, its files and
// its network.
//
// The http-01 verifier always dials port 80 of the identifier
// (pkg/acme/server/handlers/challenge.go), so the test binds :80 and skips
// when the host refuses it. The identifier is a lab name under the board's
// policy (default blocklist, public-suffix rule on): an in-test DNS server
// answers its A query with 127.0.0.1 and every CAA query with no records,
// as net.DefaultResolver (the verifier's) and as caa_dns_server, so the run
// never leaves the host.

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
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/acme"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// boardACMESection reads the acme: section the board operator appends
// (test/e2e/imx95-acme.yaml).
func boardACMESection(t *testing.T) *config.ACMEConfig {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test", "e2e", "imx95-acme.yaml"))
	if err != nil {
		t.Fatalf("read board ACME section: %v", err)
	}
	var doc struct {
		ACME config.ACMEConfig `yaml:"acme"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse board ACME section: %v", err)
	}
	if !doc.ACME.Enabled || !doc.ACME.Challenges.HTTP01 {
		t.Fatalf("board ACME section: enabled=%v http01=%v, want both", doc.ACME.Enabled, doc.ACME.Challenges.HTTP01)
	}
	return &doc.ACME
}

// labDNS serves DNS on a loopback UDP port: an A query for name answers
// 127.0.0.1, every other question NOERROR with no records (no CAA record
// anywhere in the tree). It returns the server's host:port.
func labDNS(t *testing.T, name string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen DNS: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		for _, q := range r.Question {
			if q.Qtype == dns.TypeA && q.Name == dns.Fqdn(name) {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(127, 0, 0, 1),
				})
			}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// http01Responder binds :80 on every address and serves one key authorization at its well-known path.
func http01Responder(t *testing.T, path, body string) {
	t.Helper()
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		t.Skipf("http-01 needs port 80 (the verifier dials it): %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	})
	hs := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close() })
}

func TestStartACMEServer_IssuesCertificateOverHTTP01(t *testing.T) {
	const name = "node.lab.internal"

	srv, _ := newEmbeddedQRDBServerWithCA(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// The board's section supplies everything but its listener, files and
	// resolver: challenges, identifier policy, lint, CAA identities, keystore.
	board := boardACMESection(t)
	acmeCfg := acmeSuccessConfig(t)
	acmeCfg.KeystoreBackend = board.KeystoreBackend
	acmeCfg.CAAIdentities = board.CAAIdentities
	acmeCfg.Challenges = board.Challenges
	acmeCfg.Policy = board.Policy
	acmeCfg.Lint = board.Lint
	port := strconv.Itoa(freeLoopbackPort(t))
	acmeCfg.HTTPSAddr = "127.0.0.1:" + port
	acmeCfg.ExternalURL = "https://acme.example.com:" + port
	dnsAddr := labDNS(t, name)
	acmeCfg.CAADNSServer = dnsAddr
	// The http-01 verifier resolves through net.DefaultResolver.
	savedPreferGo, savedDial := net.DefaultResolver.PreferGo, net.DefaultResolver.Dial
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", dnsAddr)
	}
	t.Cleanup(func() { net.DefaultResolver.PreferGo, net.DefaultResolver.Dial = savedPreferGo, savedDial })
	cfg := &config.Config{ACME: acmeCfg}

	as, err := startACMEServer(srv, cfg, logger)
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

	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("account key: %v", err)
	}
	client := &acme.Client{
		Key:          accountKey,
		HTTPClient:   httpClient,
		DirectoryURL: acmeCfg.ExternalURL + "/acme/directory",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if _, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil {
		t.Fatalf("new-account: %v", err)
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(name))
	if err != nil {
		t.Fatalf("new-order %s: %v", name, err)
	}
	if len(order.AuthzURLs) != 1 {
		t.Fatalf("order authorizations = %d, want 1", len(order.AuthzURLs))
	}
	authz, err := client.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil {
		t.Fatalf("authorization: %v", err)
	}
	var chal *acme.Challenge
	for _, c := range authz.Challenges {
		if c.Type == "http-01" {
			chal = c
		}
	}
	if chal == nil {
		t.Fatalf("authorization offers no http-01 challenge: %+v", authz.Challenges)
	}
	keyAuth, err := client.HTTP01ChallengeResponse(chal.Token)
	if err != nil {
		t.Fatalf("key authorization: %v", err)
	}
	http01Responder(t, client.HTTP01ChallengePath(chal.Token), keyAuth)

	if _, err := client.Accept(ctx, chal); err != nil {
		t.Fatalf("challenge: %v", err)
	}
	if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
		t.Fatalf("authorization never valid: %v", err)
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		t.Fatalf("order never ready: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: name},
		DNSNames: []string{name},
	}, crypto.Signer(leafKey))
	if err != nil {
		t.Fatalf("CSR: %v", err)
	}
	der, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		var ae *acme.Error
		if errors.As(err, &ae) {
			t.Fatalf("finalize: %s %s", ae.ProblemType, ae.Detail)
		}
		t.Fatalf("finalize: %v", err)
	}
	if len(der) < 2 {
		t.Fatalf("certificate chain has %d certificates, want the leaf and its issuer", len(der))
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	issuer, err := x509.ParseCertificate(der[1])
	if err != nil {
		t.Fatalf("parse issuer: %v", err)
	}
	if err := leaf.CheckSignatureFrom(issuer); err != nil {
		t.Fatalf("leaf not signed by the chain's issuer: %v", err)
	}
	if err := leaf.VerifyHostname(name); err != nil {
		t.Fatalf("leaf does not cover %s: %v", name, err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&leafKey.PublicKey) {
		t.Fatal("leaf does not carry the CSR's public key")
	}
}
