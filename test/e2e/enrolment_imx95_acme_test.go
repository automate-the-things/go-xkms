package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// acmeBoardMode selects what the stub client's cert request does.
type acmeBoardMode int

const (
	// acmeIssues deploys a board-CA certificate with a tenant OU.
	acmeIssues acmeBoardMode = iota
	// acmeNoOU deploys a board-CA certificate without an OU.
	acmeNoOU
	// acmeRogueIssuer deploys a certificate from a CA the board does not serve.
	acmeRogueIssuer
	// acmeWrongKey deploys a certificate for a key other than the deployed one.
	acmeWrongKey
	// acmeAuthzFails fails the order at the http-01 authorization.
	acmeAuthzFails
	// acmeOrderRejected fails the order at new-order: the board rejects the
	// identifier, so no authorization exists.
	acmeOrderRejected
	// acmeTenantNotFirst deploys a certificate whose first OU is another
	// tenant and whose second is the expected one.
	acmeTenantNotFirst
	// acmeNoSAN deploys a certificate without ACME_IDENTIFIER as a DNS SAN.
	acmeNoSAN
	// acmeMixedRDN deploys a certificate whose one subject RDN holds a
	// common name first and the tenant OU after it.
	acmeMixedRDN
	// acmeMixedRDNOtherTenant deploys a certificate whose one subject RDN
	// holds a common name that spells the expected tenant first and another
	// tenant's OU after it.
	acmeMixedRDNOtherTenant
	// acmeURISAN deploys a certificate whose only DNS SAN is another name
	// and whose URI SAN carries ",DNS:<ACME_IDENTIFIER>" as text.
	acmeURISAN
	// acmeControlOU deploys a certificate whose only OU is the expected
	// tenant, a newline, then text shaped like an openssl asn1parse line
	// whose value is a shell command substitution inside an array index:
	// the command touches the file PWN_MARKER names.
	acmeControlOU
	// acmeControlSAN deploys a certificate whose only DNS SAN is another
	// name, a newline, then ACME_IDENTIFIER.
	acmeControlSAN
	// acmeDeployFails fails cert request after issuance: the client cannot
	// write the deployed key.
	acmeDeployFails
	// acmeOtherTenant deploys a certificate whose first OU names a tenant
	// other than system, though the scripted account has no binding.
	acmeOtherTenant
)

// stubClient is the headless acme-client stand-in: account show succeeds;
// cert request checks the script wrote the e2e spec for STUB_IDENT, with it
// as a DNS SAN, and http-01 on STUB_PORT, sleeps STUB_SLEEP seconds when
// set, then deploys STUB_CERT/STUB_KEY beside the config or,
// with STUB_FAIL, prints it as its last log line and exits 1.
const stubClient = `#!/usr/bin/env bash
cfg=""
while [[ $# -gt 0 ]]; do
	case "$1" in
	-c) cfg=$2; shift 2 ;;
	--log-format) shift 2 ;;
	*) break ;;
	esac
done
case "$1 $2" in
"account show") echo "account e2e"; exit 0 ;;
"cert request")
	conf=$(<"$cfg")
	for want in "cn: $STUB_IDENT" "challenge: http-01" "port: \"$STUB_PORT\"" "cert_path:"; do
		if [[ "$conf" != *"$want"* ]]; then echo "config lacks $want" >&2; exit 2; fi
	done
	if [[ "$conf" != *$'sans:\n      dns:\n        - '"$STUB_IDENT"* ]]; then echo "config lacks the dns san" >&2; exit 2; fi
	if [[ -n "${STUB_SLEEP:-}" ]]; then sleep "$STUB_SLEEP"; fi
	if [[ -n "${STUB_FAIL:-}" ]]; then echo "$STUB_FAIL" >&2; exit 1; fi
	dir=$(dirname "$cfg")
	cp "$STUB_CERT" "$dir/e2e.crt"
	cp "$STUB_KEY" "$dir/e2e.key"
	exit 0 ;;
esac
echo "unexpected: $*" >&2
exit 2
`

// fakeACMEBoard serves a board whose TLS chain carries its CA, whose ACME
// directory and new-nonce answer, and whose SignCSR refuses a caller without
// credentials. It returns the board address and the environment that runs
// the script with the stub client acting as mode says.
// mixedRDN is a DER subject of one multi-valued RDN: the common name cn
// and the OU ou, in that encoded order (cn is the shorter DER element, so
// the SET OF sort keeps it first).
func mixedRDN(t *testing.T, cn, ou string) []byte {
	t.Helper()
	raw, err := asn1.Marshal(pkix.RDNSequence{{
		{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: cn},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: ou},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fakeACMEBoard(t *testing.T, mode acmeBoardMode) (string, []string) {
	t.Helper()
	boardCA := newTestCA(t, "xkms Root CA (fake imx95)")
	leafKey := newKey(t)
	leafDER := boardCA.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "imx95"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &leafKey.PublicKey)

	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/acme/directory", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"newNonce":"` + srv.URL + `/acme/new-nonce","newAccount":"` +
			srv.URL + `/acme/new-account","newOrder":"` + srv.URL + `/acme/new-order"}`))
	})
	mux.HandleFunc("/acme/new-nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "n1")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/v1/ca/sign-csr", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"no client certificate provided"}`, http.StatusUnauthorized)
	})
	srv = httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, boardCA.cert.Raw},
			PrivateKey:  leafKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	issuer, subject := boardCA, pkix.Name{CommonName: "e2e.example", OrganizationalUnit: []string{"system"}}
	dnsNames := []string{"e2e.example"}
	var extraEnv []string
	var rawSubject []byte
	var uris []*url.URL
	switch mode {
	case acmeNoOU:
		subject.OrganizationalUnit = nil
	case acmeRogueIssuer:
		// The rogue CA is also OpenSSL's default trust: step 6 must trust
		// the board CA alone.
		issuer = newTestCA(t, "rogue CA")
		extraEnv = defaultCAEnv(t, issuer)
	case acmeTenantNotFirst:
		// One multi-valued RDN, DER-sorted: alpha1 (as long as system,
		// lower) is OU[0].
		subject.OrganizationalUnit = []string{"alpha1", "system"}
	case acmeNoSAN:
		dnsNames = []string{"other.example"}
	case acmeMixedRDN:
		rawSubject = mixedRDN(t, "e2e", "system")
	case acmeMixedRDNOtherTenant:
		rawSubject = mixedRDN(t, "system", "tenant-bb")
	case acmeURISAN:
		dnsNames = []string{"other.example"}
		u, err := url.Parse("https://other.example/a,DNS:e2e.example")
		if err != nil {
			t.Fatal(err)
		}
		uris = []*url.URL{u}
	case acmeControlOU:
		marker := filepath.Join(t.TempDir(), "pwn")
		subject.OrganizationalUnit = []string{"system\n    0:d=0  hl=2 l=   1 prim: INTEGER           :a[$(touch " + marker + ")]"}
		extraEnv = append(extraEnv, "PWN_MARKER="+marker)
	case acmeControlSAN:
		dnsNames = []string{"other.example\ne2e.example"}
	case acmeOtherTenant:
		subject.OrganizationalUnit = []string{"tenant-a"}
	}
	key := newKey(t)
	certKey := key
	if mode == acmeWrongKey {
		certKey = newKey(t)
	}
	der := issuer.issue(t, &x509.Certificate{
		Subject:     subject,
		RawSubject:  rawSubject,
		DNSNames:    dnsNames,
		URIs:        uris,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &certKey.PublicKey)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	dir := t.TempDir()
	certFile, keyFile, client := filepath.Join(dir, "e2e.crt"), filepath.Join(dir, "e2e.key"), filepath.Join(dir, "acme-client")
	for path, data := range map[string][]byte{
		certFile: pemCert(der),
		keyFile:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(client, []byte(stubClient), 0o700); err != nil { //nolint:gosec // test stub must be executable
		t.Fatal(err)
	}
	env := []string{
		"ACME_CLIENT=" + client, "ACME_IDENTIFIER=e2e.example", "HTTP01_PORT=18080",
		"STUB_IDENT=e2e.example", "STUB_PORT=18080", "STUB_CERT=" + certFile, "STUB_KEY=" + keyFile, "STUB_FAIL=",
		"BOARD_CA=" + writeCA(t, boardCA),
	}
	env = append(env, extraEnv...)
	switch mode {
	case acmeAuthzFails:
		env = append(env, `STUB_FAIL=level=ERROR msg="certificate request failed" error="failed to wait for authorization: acme: authorization error for e2e.example: connection refused"`)
	case acmeOrderRejected:
		// The underlying error names an authorization and a finalize: only
		// the client's operation prefix tells the step.
		env = append(env, `STUB_FAIL=level=ERROR msg="certificate request failed" error="failed to authorize order: acme: urn:ietf:params:acme:error:rejectedIdentifier: e2e.example is blocked: no authorization created, nothing to finalize"`)
	case acmeDeployFails:
		// cmd/acme-client prints the service's ErrDeployFailed this way;
		// the path's own error names a new order and a finalize.
		env = append(env, `STUB_FAIL=error: acme-client-service: certificate deployment failed for /run/e2e.key: write /run/e2e.key: failed to finalize order: read-only file system`)
	}
	return strings.TrimPrefix(srv.URL, "https://"), env
}

// With ACME_CLIENT and ACME_IDENTIFIER the ACME path reaches the issued
// certificate: steps 3 to 6 work and the run names the tenant OU.
func TestEnrolmentScript_ACMEPathIssuesCertificate(t *testing.T) {
	board, env := fakeACMEBoard(t, acmeIssues)
	out, code := runScript(t, board, env...)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"OK step 2", "OK step 3", "OK step 4", "OK step 5", "tenant OU: system", "OK step 6", "BOUNDARY ca:"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
	for _, bad := range []string{"FAIL ", "STOP ", "NOT REACHED step 3", "config lacks"} {
		if strings.Contains(out, bad) {
			t.Errorf("issuing run reports %q\n%s", bad, out)
		}
	}
}

// A plain-HTTP ACME_DIR is refused at step 1: no ACME request goes out
// without the board's TLS.
func TestEnrolmentScript_ACMEPathRefusesPlainHTTPDirectory(t *testing.T) {
	board, env := fakeACMEBoard(t, acmeIssues)
	out, code := runScript(t, board, append(env, "ACME_DIR=http://"+board+"/acme/directory")...)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	if want := "STOP step 1: ACME_DIR http://" + board + "/acme/directory is not an https URL"; !strings.Contains(out, want) {
		t.Errorf("output lacks %q\n%s", want, out)
	}
	for _, bad := range []string{"OK step 1", "OK step 3"} {
		if strings.Contains(out, bad) {
			t.Errorf("a plain-HTTP directory run reports %q\n%s", bad, out)
		}
	}
}

// Without ACME_IDENTIFIER there is no name to validate: the order is not
// reached and the run says why.
func TestEnrolmentScript_ACMEPathWithoutIdentifierNotReached(t *testing.T) {
	board, env := fakeACMEBoard(t, acmeIssues)
	out, code := runScript(t, board, append(env, "ACME_IDENTIFIER=")...)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"OK step 2", "NOT REACHED step 3: ACME_IDENTIFIER unset", "NOT REACHED step 6"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
}

// An order that fails at the http-01 authorization stops at step 4 with the
// client's error, after step 3 worked.
func TestEnrolmentScript_ACMEPathAuthorizationFailureStopsAtStep4(t *testing.T) {
	board, env := fakeACMEBoard(t, acmeAuthzFails)
	out, code := runScript(t, board, env...)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"OK step 3", "STOP step 4: acme-client cert request e2e -> ", "failed to wait for authorization", "NOT REACHED step 5", "NOT REACHED step 6"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
}

// An order that does not finish within ORDER_TIMEOUT seconds stops at step 3
// with the deadline, and the certificate-authority path runs next.
func TestEnrolmentScript_ACMEPathOrderTimeoutStops(t *testing.T) {
	board, env := fakeACMEBoard(t, acmeIssues)
	start := time.Now()
	out, code := runScript(t, board, append(env, "ORDER_TIMEOUT=1", "STUB_SLEEP=60")...)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	if elapsed := time.Since(start); elapsed > 30*time.Second {
		t.Errorf("the run took %s: the order was not bounded", elapsed)
	}
	for _, want := range []string{
		"STOP step 3: acme-client cert request e2e did not finish within 1 s",
		"NOT REACHED step 4", "NOT REACHED step 6", "== CA path", "BOUNDARY ca:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "OK step 3") {
		t.Errorf("a timed-out order reports step 3 OK\n%s", out)
	}
}

// Step 6 fails a certificate whose first OU is not system (or that has
// none), that does not name ACME_IDENTIFIER as a DNS SAN, that does not
// chain to the board CA alone or that certifies another key; without an
// authenticated board CA it reports no issuance.
func TestEnrolmentScript_ACMEPathBadCertificate(t *testing.T) {
	for name, tc := range map[string]struct {
		mode  acmeBoardMode
		extra []string
		code  int
		want  string
	}{
		"no OU": {acmeNoOU, nil, 1, "FAIL step 6: the ACME certificate's subject carries no OU: no tenant, want system"},
		"other tenant than system": {acmeOtherTenant, nil, 1,
			"FAIL step 6: the ACME certificate's first OU is tenant-a, want tenant system"},
		"other tenant than system with ACME_TENANT naming it": {acmeOtherTenant, []string{"ACME_TENANT=tenant-a"}, 1,
			"FAIL step 6: the ACME certificate's first OU is tenant-a, want tenant system"},
		"expected tenant not the first OU": {acmeTenantNotFirst, nil, 1,
			"FAIL step 6: the ACME certificate's first OU is alpha1, want tenant system"},
		"identifier not a DNS SAN": {acmeNoSAN, nil, 1,
			"FAIL step 6: the ACME certificate does not name e2e.example among its DNS SANs (DNS:other.example)"},
		"identifier only as text inside a URI SAN": {acmeURISAN, nil, 1,
			"FAIL step 6: the ACME certificate does not name e2e.example among its DNS SANs (DNS:other.example)"},
		"common name before another tenant's OU in one RDN": {acmeMixedRDNOtherTenant, nil, 1,
			"FAIL step 6: the ACME certificate's first OU is tenant-bb, want tenant system"},
		"newline and an arithmetic payload in the OU": {acmeControlOU, nil, 1,
			"FAIL step 6: the ACME certificate's subject does not decode to an OU of printable ASCII, want tenant system"},
		"newline before the identifier in a DNS SAN": {acmeControlSAN, nil, 1,
			"FAIL step 6: the ACME certificate's subjectAltName does not decode to DNS names of printable ASCII"},
		"rogue issuer in the default CA store": {acmeRogueIssuer, nil, 1, "FAIL step 6: the ACME certificate does not chain to the board CA"},
		"wrong key":                            {acmeWrongKey, nil, 1, "FAIL step 6: the ACME certificate does not certify the deployed key"},
		"board CA not authenticated": {acmeIssues, []string{"BOARD_CA="}, 0,
			"STOP step 6: the board CA is not authenticated (BOARD_CA or BOARD_CA_SHA256 unset)"},
	} {
		t.Run(name, func(t *testing.T) {
			board, env := fakeACMEBoard(t, tc.mode)
			out, code := runScript(t, board, append(env, tc.extra...)...)
			if code != tc.code {
				t.Fatalf("exit %d, want %d\n%s", code, tc.code, out)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("output lacks %q\n%s", tc.want, out)
			}
			if strings.Contains(out, "OK step 6") {
				t.Errorf("a bad certificate is reported OK\n%s", out)
			}
			for _, kv := range env {
				if marker, ok := strings.CutPrefix(kv, "PWN_MARKER="); ok {
					if _, err := os.Stat(marker); err == nil {
						t.Errorf("certificate text ran as a command: %s exists", marker)
					}
				}
			}
		})
	}
}

// The tenant is the first attribute with the OU type in the subject's
// encoded order, also inside a multi-valued RDN that starts with another
// attribute: a common name before the OU is not the tenant.
func TestEnrolmentScript_ACMEPathTenantInMixedRDN(t *testing.T) {
	board, env := fakeACMEBoard(t, acmeMixedRDN)
	out, code := runScript(t, board, env...)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"tenant OU: system", "OK step 6"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
}

// An order the board rejects at new-order stops at step 3: the client's
// "failed to authorize order" prefix names registration and new-order, even
// when the underlying error mentions an authorization or a finalize.
func TestEnrolmentScript_ACMEPathRejectedNewOrderStopsAtStep3(t *testing.T) {
	board, env := fakeACMEBoard(t, acmeOrderRejected)
	out, code := runScript(t, board, env...)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"OK step 2", "STOP step 3: acme-client cert request e2e -> ", "rejectedIdentifier", "NOT REACHED step 4", "NOT REACHED step 6"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "OK step 3") {
		t.Errorf("a rejected new-order is reported as step 3 OK\n%s", out)
	}
}

// A deployment that fails after the board issued the certificate stops at
// step 6, after steps 3 to 5 worked: a local write failure is not reported
// as a rejected order.
func TestEnrolmentScript_ACMEPathDeployFailureStopsAtStep6(t *testing.T) {
	board, env := fakeACMEBoard(t, acmeDeployFails)
	out, code := runScript(t, board, env...)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"OK step 3", "OK step 4", "OK step 5",
		"STOP step 6: the board issued the certificate but the client could not deploy it: ", "certificate deployment failed for /run/e2e.key"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
	for _, bad := range []string{"STOP step 3", "STOP step 5", "NOT REACHED step 4", "NOT REACHED step 6", "OK step 6"} {
		if strings.Contains(out, bad) {
			t.Errorf("a deployment failure reports %q\n%s", bad, out)
		}
	}
}
