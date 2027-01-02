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
// The http-01 verifier dials port 80 of the identifier
// (pkg/acme/server/handlers/challenge.go); the test redirects that dial to
// an ephemeral loopback listener (http01DialPort), so it needs no port 80
// and never skips. The identifier is a lab name under the board's
// policy (default blocklist, public-suffix rule on): an in-test DNS server
// answers its A query with 127.0.0.1 and its CAA query with no records or,
// for the restrictive case, an issue record for another CA, as
// net.DefaultResolver (the verifier's) and as caa_dns_server (the lab
// resolver the board's section names), so the run never leaves the host.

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
// labDNS serves the lab's private zone on a loopback UDP port: an A query
// for name answers 127.0.0.1; a CAA query for name answers one issue record
// for caaIssuer when it is set (a restrictive record only this resolver
// knows); every other question NOERROR with no records. It returns the
// server's host:port.
func labDNS(t *testing.T, name, caaIssuer string) string {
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
			if q.Name != dns.Fqdn(name) {
				continue
			}
			hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 60}
			switch {
			case q.Qtype == dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: net.IPv4(127, 0, 0, 1)})
			case q.Qtype == dns.TypeCAA && caaIssuer != "":
				m.Answer = append(m.Answer, &dns.CAA{Hdr: hdr, Tag: "issue", Value: caaIssuer})
			}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// http01Responder serves one key authorization at its well-known path on
// an ephemeral loopback port and points the board's http-01 verifier at it,
// so the test never needs port 80 and never skips.
func http01Responder(t *testing.T, path, body string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http-01 responder: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	})
	hs := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close() })
	setHTTP01DialPort(t, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
}

// setHTTP01DialPort points the board's http-01 verifier at port for the
// length of the test.
func setHTTP01DialPort(t *testing.T, port string) {
	t.Helper()
	saved := http01DialPort
	http01DialPort = port
	t.Cleanup(func() { http01DialPort = saved })
}

func TestStartACMEServer_IssuesCertificateOverHTTP01(t *testing.T) {
	const name = "node.lab.internal"
	der, leafKey, root, err := boardOrderOverHTTP01(t, name, "")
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
	// The board's own CA is the only trust anchor: the certificates the
	// server returned after the leaf only build the path to it.
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	for i, raw := range der[1:] {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatalf("parse chain certificate %d: %v", i+1, err)
		}
		intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       name,
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("leaf does not chain to the board CA for %s: %v", name, err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&leafKey.PublicKey) {
		t.Fatal("leaf does not carry the CSR's public key")
	}
}

// A restrictive CAA record in the lab's private zone, which only the lab
// resolver (the board's caa_dns_server) serves, refuses the order at
// finalize: the board's CAA check reads the private zone.
func TestStartACMEServer_PrivateZoneRestrictiveCAARefusesIssuance(t *testing.T) {
	const name = "node.lab.internal"
	der, _, _, err := boardOrderOverHTTP01(t, name, "other-ca.example")
	if err == nil {
		t.Fatalf("finalize issued %d certificate(s) despite the private zone's CAA record naming another CA", len(der))
	}
	var ae *acme.Error
	if !errors.As(err, &ae) || ae.ProblemType != "urn:ietf:params:acme:error:caa" {
		t.Fatalf("finalize error = %v, want an RFC 8555 caa problem", err)
	}
}

// newACMEClient returns an RFC 8555 client with a new account key that reaches
// as, started from acmeCfg, at its external URL.
func newACMEClient(t *testing.T, as *acmeServer, acmeCfg *config.ACMEConfig) *acme.Client {
	t.Helper()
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
	return &acme.Client{
		Key:          accountKey,
		HTTPClient:   httpClient,
		DirectoryURL: acmeCfg.ExternalURL + "/acme/directory",
	}
}

// boardOrderOverHTTP01 starts the board's ACME server (startACMEServer with
// the board's acme: section) with the lab resolver as caa_dns_server: the
// section names one (test/e2e/imx95-acme.yaml), and the test puts its
// in-test lab DNS (labDNS, with caaIssuer) in its place. An independent RFC
// 8555 client registers, orders name, answers http-01 and finalizes a CSR
// for name; it returns the finalize result and the CSR's key.
func boardOrderOverHTTP01(t *testing.T, name, caaIssuer string) ([][]byte, *ecdsa.PrivateKey, *x509.Certificate, error) {
	t.Helper()

	srv, _ := newEmbeddedQRDBServerWithCA(t)
	root, err := srv.CA().CACertificate()
	if err != nil {
		t.Fatalf("board CA certificate: %v", err)
	}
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
	if board.CAADNSServer == "" {
		t.Fatal("the board section sets no caa_dns_server: CAA queries would go to a public resolver")
	}
	dnsAddr := labDNS(t, name, caaIssuer)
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

	client := newACMEClient(t, as, acmeCfg)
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
	return der, leafKey, root, err
}
