package e2e

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	testutil "github.com/jeremyhahn/go-xkms/internal/acmetestutil"
)

// buildACMEClient builds the headless trusted-acme-client the way the
// script's header asks for it and returns its path.
func buildACMEClient(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds cmd/acme-client")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed")
	}
	bin := filepath.Join(t.TempDir(), "trusted-acme-client")
	cmd := exec.Command(goBin, "build", "-tags", "codec_cbor codec_json codec_msgpack", "-o", bin, "../../cmd/acme-client")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/acme-client: %v\n%s", err, out)
	}
	return bin
}

// realClientBoard serves a board (health, SignCSR refused without
// credentials) and, apart from it, an ACME directory, both under leaves of
// one board CA. Finalize issues the CSR's key from the board CA with
// OU=system (the tenant of an account without an external account binding),
// and an accepted http-01 challenge is valid only when this
// host answers GET http://127.0.0.1:<port>/.well-known/acme-challenge/<token>
// with the complete key authorization of the account the client registered.
// It returns the board address, the board CA's PEM file, the directory URL,
// the http-01 port and the count of successful validation fetches.
func realClientBoard(t *testing.T) (board, caFile, directory, port string, fetched *atomic.Int32) {
	t.Helper()
	return realClientBoardIssuing(t, false, "system")
}

// realClientBoardIssuing is realClientBoard; with viaIntermediate the board
// CA is a root and finalize issues from an intermediate under it, returning
// the leaf and the intermediate as RFC 8555 §7.4.2 lets a server do. The
// leaf names tenant as its OU.
func realClientBoardIssuing(t *testing.T, viaIntermediate bool, tenant string) (board, caFile, directory, port string, fetched *atomic.Int32) {
	t.Helper()
	boardCA := newTestCA(t, "xkms Root CA (fake imx95)")
	issuer := boardCA
	if viaIntermediate {
		issuer = intermediateCA(t, boardCA, "xkms Issuing CA (fake imx95)")
	}
	tlsFor := func(cn string) *tls.Config {
		key := newKey(t)
		der := boardCA.issue(t, &x509.Certificate{
			Subject:     pkix.Name{CommonName: cn},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, &key.PublicKey)
		return &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der, boardCA.cert.Raw}, PrivateKey: key}},
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/api/v1/ca/sign-csr", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"no client certificate provided"}`, http.StatusUnauthorized)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = tlsFor("imx95")
	srv.StartTLS()
	t.Cleanup(srv.Close)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ = net.SplitHostPort(l.Addr().String())
	_ = l.Close()

	fetched = new(atomic.Int32)
	acme := testutil.NewFakeACMEDirectoryTLS(t, []string{"http-01"}, nil, tlsFor("imx95-acme"))
	acme.SetCertsFromCSR(func(der []byte) ([][]byte, error) {
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			return nil, err
		}
		leaf := issuer.issue(t, &x509.Certificate{
			Subject: pkix.Name{CommonName: csr.Subject.CommonName, OrganizationalUnit: []string{tenant}},
			// Like the board CA, the leaf carries the CSR's SANs only.
			DNSNames:    csr.DNSNames,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, csr.PublicKey)
		return [][]byte{leaf, issuer.cert.Raw}, nil
	})
	acme.SetHTTP01Validator(func(identifier, token, keyAuth string) error {
		// Resolve only the name the client was told to enrol, as DNS would.
		if identifier != "e2e.example" {
			return fmt.Errorf("identifier %q does not resolve to the client", identifier)
		}
		url := "http://" + net.JoinHostPort("127.0.0.1", port) + "/.well-known/acme-challenge/" + token
		c := &http.Client{Timeout: 5 * time.Second}
		resp, err := c.Get(url) //nolint:noctx // loopback test fetch
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != keyAuth {
			return fmt.Errorf("GET %s: HTTP %d %q", url, resp.StatusCode, body)
		}
		fetched.Add(1)
		return nil
	})
	return strings.TrimPrefix(srv.URL, "https://"), writeCA(t, boardCA), acme.DirectoryURL(), port, fetched
}

// The script, run with the real headless client, reaches an issued
// certificate through the ACME path: the client accepts the configuration
// the script writes, registers with the first order, answers the http-01
// fetch on HTTP01_PORT, finalizes, and deploys a certificate that step 6
// checks against the board CA: the fake issues the CSR's DNS SANs, so the
// certificate names ACME_IDENTIFIER only when the script's CSR carries it.
func TestEnrolmentScript_ACMEPathWithRealClientIssuesCertificate(t *testing.T) {
	client := buildACMEClient(t)
	board, caFile, directory, port, fetched := realClientBoard(t)
	out, code := runScript(t, board, "ACME_CLIENT="+client, "ACME_DIR="+directory, "BOARD_CA="+caFile,
		"ACME_IDENTIFIER=e2e.example", "HTTP01_HOST=127.0.0.1", "HTTP01_PORT="+port)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"OK step 1", "OK step 2", "OK step 3", "OK step 4", "OK step 5", "tenant OU: system", "OK step 6"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
	for _, bad := range []string{"FAIL ", "STOP ", "NOT REACHED step 3", "NOT REACHED step 6"} {
		if strings.Contains(out, bad) {
			t.Errorf("issuing run reports %q\n%s", bad, out)
		}
	}
	if fetched.Load() == 0 {
		t.Errorf("the http-01 key authorization was never fetched from the client\n%s", out)
	}
}

// intermediateCA issues a CA certificate for a new key from root.
func intermediateCA(t *testing.T, root *testCA, cn string) *testCA {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.cert, &key.PublicKey, root.key)
	if err != nil {
		t.Fatalf("create intermediate CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse intermediate CA: %v", err)
	}
	return &testCA{cert: cert, key: key}
}

// A board that issues from an intermediate returns the leaf and the
// intermediate; the client deploys both, and step 6 verifies the leaf
// against the board's root CA through the deployed intermediate.
func TestEnrolmentScript_ACMEPathWithRealClientAcceptsIntermediateChain(t *testing.T) {
	client := buildACMEClient(t)
	board, caFile, directory, port, _ := realClientBoardIssuing(t, true, "system")
	out, code := runScript(t, board, "ACME_CLIENT="+client, "ACME_DIR="+directory, "BOARD_CA="+caFile,
		"ACME_IDENTIFIER=e2e.example", "HTTP01_HOST=127.0.0.1", "HTTP01_PORT="+port)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"tenant OU: system", "OK step 6"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
}

// The scripted account has no external account binding, so the board must
// issue for the system tenant: a certificate naming another tenant fails
// step 6, and ACME_TENANT in the environment cannot make it pass.
func TestEnrolmentScript_ACMEPathWithRealClientRefusesOtherTenant(t *testing.T) {
	client := buildACMEClient(t)
	board, caFile, directory, port, _ := realClientBoardIssuing(t, false, "tenant-a")
	out, code := runScript(t, board, "ACME_CLIENT="+client, "ACME_DIR="+directory, "BOARD_CA="+caFile,
		"ACME_TENANT=tenant-a", "ACME_IDENTIFIER=e2e.example", "HTTP01_HOST=127.0.0.1", "HTTP01_PORT="+port)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	if want := "FAIL step 6: the ACME certificate's first OU is tenant-a, want tenant system"; !strings.Contains(out, want) {
		t.Errorf("output lacks %q\n%s", want, out)
	}
	if strings.Contains(out, "OK step 6") {
		t.Errorf("a certificate for another tenant is reported OK\n%s", out)
	}
}
