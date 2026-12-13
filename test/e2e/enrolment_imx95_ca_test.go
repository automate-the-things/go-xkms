package e2e

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// caBoardMode selects how the fake board answers SignCSR from the admin.
type caBoardMode int

const (
	// caIssues issues the CSR's key from the board CA.
	caIssues caBoardMode = iota
	// caRogueIssuer issues from a CA the board does not serve.
	caRogueIssuer
	// caWrongKey certifies a key other than the CSR's.
	caWrongKey
	// caRefusesAdmin answers 403 to the admin client certificate.
	caRefusesAdmin
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	return &testCA{cert: cert, key: key}
}

// issue signs pub for tmpl with the CA and returns the DER certificate.
func (ca *testCA) issue(t *testing.T, tmpl *x509.Certificate, pub crypto.PublicKey) []byte {
	t.Helper()
	sn, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl.SerialNumber = sn
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(time.Hour)
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	return der
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// fakeCABoard serves a board whose TLS chain carries its CA and whose
// SignCSR refuses a caller without a client certificate (401) and answers
// the admin, whose client certificate the board CA issued, as mode says. It
// returns the board address and the admin's certificate and key files.
func fakeCABoard(t *testing.T, mode caBoardMode) (board, adminCert, adminKey string) {
	t.Helper()
	boardCA := newTestCA(t, "xkms Root CA (fake imx95)")
	rogueCA := newTestCA(t, "rogue CA")

	leafKey := newKey(t)
	leafDER := boardCA.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "imx95"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:    []string{"localhost"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &leafKey.PublicKey)

	adminPriv := newKey(t)
	adminDER := boardCA.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "admin"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &adminPriv.PublicKey)
	adminKeyDER, err := x509.MarshalPKCS8PrivateKey(adminPriv)
	if err != nil {
		t.Fatalf("marshal admin key: %v", err)
	}
	dir := t.TempDir()
	adminCert = filepath.Join(dir, "admin.pem")
	adminKey = filepath.Join(dir, "admin.key")
	if err := os.WriteFile(adminCert, pemCert(adminDER), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(adminKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: adminKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/acme/directory", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	})
	mux.HandleFunc("/api/v1/ca/sign-csr", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, `{"error":"no client certificate provided"}`, http.StatusUnauthorized)
			return
		}
		if mode == caRefusesAdmin {
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
			return
		}
		var req transport.SignCSRRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.CSRPEM) == 0 {
			http.Error(w, `{"error":"invalid request"}`, http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode(req.CSRPEM)
		if block == nil {
			http.Error(w, `{"error":"invalid csr"}`, http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			http.Error(w, `{"error":"invalid csr"}`, http.StatusBadRequest)
			return
		}
		issuer, pub := boardCA, csr.PublicKey
		switch mode {
		case caRogueIssuer:
			issuer = rogueCA
		case caWrongKey:
			pub = &newKey(t).PublicKey
		}
		der := issuer.issue(t, &x509.Certificate{
			Subject:     csr.Subject,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, pub)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(transport.SignCSRResponse{
			CertificatePEM: pemCert(der),
			ChainPEM:       pemCert(issuer.cert.Raw),
			SerialNumber:   "1",
		})
	})

	pool := x509.NewCertPool()
	pool.AddCert(boardCA.cert)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, boardCA.cert.Raw},
			PrivateKey:  leafKey,
		}},
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  pool,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://"), adminCert, adminKey
}

func requireJQ(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq not installed")
	}
}

// With the admin client certificate the CA path reaches an issued
// certificate: the board refuses SignCSR without credentials, issues the
// CSR's key for the admin, and the certificate chains to the board CA the
// script saved from the served chain.
func TestEnrolmentScript_CAPathIssuesCertificateWithAdminCert(t *testing.T) {
	requireJQ(t)
	board, cert, key := fakeCABoard(t, caIssues)
	out, code := runScript(t, board, "ADMIN_CERT="+cert, "ADMIN_KEY="+key)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"board CA saved", "BOUNDARY ca:", "OK step ca:", "last working step: ca"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "FAIL ") {
		t.Errorf("issuing run reports a FAIL\n%s", out)
	}
}

// Without the admin credentials the CA path ends at the boundary and says
// the issuance was not reached.
func TestEnrolmentScript_CAPathWithoutAdminCertNotReached(t *testing.T) {
	board, _, _ := fakeCABoard(t, caIssues)
	out, code := runScript(t, board)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"BOUNDARY ca:", "NOT REACHED step ca:", "last working step: 0"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
}

// A board that refuses the admin stops the CA path there, without a FAIL.
func TestEnrolmentScript_CAPathAdminRefusedStops(t *testing.T) {
	requireJQ(t)
	board, cert, key := fakeCABoard(t, caRefusesAdmin)
	out, code := runScript(t, board, "ADMIN_CERT="+cert, "ADMIN_KEY="+key)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"STOP step ca: POST /api/v1/ca/sign-csr with ADMIN_CERT -> HTTP 403", "last working step: 0"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
}

// A certificate that does not chain to the board CA, or that certifies
// another key, is a defect: the run fails.
func TestEnrolmentScript_CAPathBadIssuedCertificateFails(t *testing.T) {
	requireJQ(t)
	for name, tc := range map[string]struct {
		mode caBoardMode
		want string
	}{
		"rogue issuer": {caRogueIssuer, "FAIL step ca: the issued certificate does not chain to the board CA"},
		"wrong key":    {caWrongKey, "FAIL step ca: the issued certificate does not certify the CSR's key"},
	} {
		t.Run(name, func(t *testing.T) {
			board, cert, key := fakeCABoard(t, tc.mode)
			out, code := runScript(t, board, "ADMIN_CERT="+cert, "ADMIN_KEY="+key)
			if code != 1 {
				t.Fatalf("exit %d, want 1\n%s", code, out)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("output lacks %q\n%s", tc.want, out)
			}
			if strings.Contains(out, "OK step ca") {
				t.Errorf("a bad certificate is reported OK\n%s", out)
			}
		})
	}
}
