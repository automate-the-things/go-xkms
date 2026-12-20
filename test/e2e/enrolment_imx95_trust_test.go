package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// impostorBoard serves a board whose TLS chain comes from issuer, not from
// the board CA: /health answers, the ACME directory refuses and SignCSR
// counts every request that presents a client certificate. It returns the
// address and that count.
func impostorBoard(t *testing.T, issuer *testCA) (string, *atomic.Int32) {
	t.Helper()
	seen := new(atomic.Int32)
	leafKey := newKey(t)
	leafDER := issuer.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "imx95"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &leafKey.PublicKey)
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/acme/directory", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	})
	mux.HandleFunc("/api/v1/ca/sign-csr", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			seen.Add(1)
		}
		http.Error(w, `{"error":"no client certificate provided"}`, http.StatusUnauthorized)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, issuer.cert.Raw}, PrivateKey: leafKey}},
		ClientAuth:   tls.RequestClientCert,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://"), seen
}

// adminFiles writes an admin client certificate the board CA issued and its
// key, and returns the ADMIN_CERT and ADMIN_KEY environment.
func adminFiles(t *testing.T, ca *testCA) []string {
	t.Helper()
	key := newKey(t)
	der := ca.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "admin"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &key.PublicKey)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "admin.pem"), filepath.Join(dir, "admin.key")
	if err := os.WriteFile(certFile, pemCert(der), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pemKey(keyDER), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"ADMIN_CERT=" + certFile, "ADMIN_KEY=" + keyFile}
}

// curlHome writes a curl startup configuration with line and returns the
// CURL_HOME environment that makes curl read it.
func curlHome(t *testing.T, line string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".curlrc"), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return "CURL_HOME=" + dir
}

// pemKey PEM-encodes a PKCS #8 private key.
func pemKey(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// The board is authenticated by the board CA alone: neither a curl startup
// configuration that turns verification off nor a CA directory that trusts
// the impostor's issuer lets an impostor pass step 0 or see the admin
// client certificate.
func TestEnrolmentScript_BoardCAIsTheOnlyTrustForCurl(t *testing.T) {
	requireJQ(t)
	boardCA := newTestCA(t, "xkms Root CA (fake imx95)")
	rogue := newTestCA(t, "rogue CA")
	rogueDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rogueDir, "rogue.pem"), pemCert(rogue.cert.Raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("openssl", "rehash", rogueDir).CombinedOutput(); err != nil {
		t.Fatalf("openssl rehash: %v\n%s", err, out)
	}
	for name, rc := range map[string]string{
		"startup configuration turns verification off": "insecure",
		"CA directory trusts the impostor's issuer":    `capath = "` + rogueDir + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			board, seen := impostorBoard(t, rogue)
			env := append(adminFiles(t, boardCA), "BOARD_CA="+writeCA(t, boardCA), curlHome(t, rc))
			out, code := runScript(t, board, env...)
			if code != 1 {
				t.Fatalf("exit %d, want 1\n%s", code, out)
			}
			if want := "FAIL step 0: the board's TLS certificate does not verify against the board CA"; !strings.Contains(out, want) {
				t.Errorf("output lacks %q\n%s", want, out)
			}
			if n := seen.Load(); n != 0 {
				t.Errorf("the admin client certificate went to an impostor %d time(s)\n%s", n, out)
			}
		})
	}
}

// A caller-supplied WORK holds the operator's files: the run writes into a
// fresh private subdirectory, so the board CA provisioned there is read as
// provisioned (an impostor's served chain cannot replace it) and no file of
// the operator's is truncated or removed.
func TestEnrolmentScript_WorkDirKeepsOperatorFiles(t *testing.T) {
	boardCA := newTestCA(t, "xkms Root CA (fake imx95)")
	board, seen := impostorBoard(t, newTestCA(t, "rogue CA"))
	work := t.TempDir()
	files := map[string][]byte{
		"chain-2.pem":    pemCert(boardCA.cert.Raw),
		"chain-9.pem":    []byte("operator notes\n"),
		"board-ca.pem":   []byte("operator copy\n"),
		"client/e2e.crt": []byte("operator certificate\n"),
	}
	for name, data := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(work, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, code := runScript(t, board, append(adminFiles(t, boardCA), "WORK="+work, "BOARD_CA="+filepath.Join(work, "chain-2.pem"))...)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	if want := "FAIL step 0: the board's TLS certificate does not verify against the board CA"; !strings.Contains(out, want) {
		t.Errorf("output lacks %q\n%s", want, out)
	}
	for name, data := range files {
		got, err := os.ReadFile(filepath.Join(work, name))
		if err != nil || string(got) != string(data) {
			t.Errorf("operator file %s changed or removed (err %v)\n%s", name, err, out)
		}
	}
	if n := seen.Load(); n != 0 {
		t.Errorf("the admin client certificate went to an impostor %d time(s)\n%s", n, out)
	}
}
