package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/acmetestutil"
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
// OU=tenant-a, and an accepted http-01 challenge is valid only when this
// host answers GET http://127.0.0.1:<port>/.well-known/acme-challenge/<token>
// with the complete key authorization of the account the client registered.
// It returns the board address, the board CA's PEM file, the directory URL,
// the http-01 port and the count of successful validation fetches.
func realClientBoard(t *testing.T) (board, caFile, directory, port string, fetched *atomic.Int32) {
	t.Helper()
	boardCA := newTestCA(t, "xkms Root CA (fake imx95)")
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
		leaf := boardCA.issue(t, &x509.Certificate{
			Subject: pkix.Name{CommonName: csr.Subject.CommonName, OrganizationalUnit: []string{"tenant-a"}},
			// Like the board CA, the leaf carries the CSR's SANs only.
			DNSNames:    csr.DNSNames,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, csr.PublicKey)
		return [][]byte{leaf, boardCA.cert.Raw}, nil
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
		"ACME_TENANT=tenant-a", "ACME_IDENTIFIER=e2e.example", "HTTP01_HOST=127.0.0.1", "HTTP01_PORT="+port)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"OK step 1", "OK step 2", "OK step 3", "OK step 4", "OK step 5", "tenant OU: tenant-a", "OK step 6"} {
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
