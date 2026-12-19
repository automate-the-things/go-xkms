package e2e

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// caBoardMode selects how the fake board answers SignCSR from the admin.
type caBoardMode int

const (
	// caIssues issues the CSR's key from the board CA, with the admin's
	// tenant (its client certificate's first OU) as the first subject OU,
	// as xkmsd stamps the authenticated caller's tenant.
	caIssues caBoardMode = iota
	// caRogueIssuer issues from a CA the board does not serve.
	caRogueIssuer
	// caWrongKey certifies a key other than the CSR's.
	caWrongKey
	// caRefusesAdmin answers 403 to the admin client certificate.
	caRefusesAdmin
	// caCopiesCSRSubject issues with the CSR's subject as is: its first OU
	// is the tenant the CSR asks for, not the admin's.
	caCopiesCSRSubject
	// caCertTrailingGarbage answers a certificate_pem whose base64 holds
	// the complete PEM followed by characters outside the alphabet.
	caCertTrailingGarbage
	// caChainBadBase64 answers a good certificate_pem and a chain_pem that
	// is not base64.
	caChainBadBase64
	// caTrailingJSON answers a good SignCSRResponse followed by more JSON.
	caTrailingJSON
	// caNoChain answers a good certificate_pem and no chain_pem.
	caNoChain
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

// caBoard is a fake board for the CA path.
type caBoard struct {
	// addr is the board's host:port.
	addr string
	// env runs the script with the admin certificate and key and with the
	// board CA provisioned as BOARD_CA; for caRogueIssuer it also installs
	// the rogue CA in OpenSSL's default CA file and directory.
	env []string
	// caFile is the board CA's PEM file and caPin its SHA-256 fingerprint.
	caFile, caPin string
	// adminSeen counts SignCSR requests that presented a client certificate.
	adminSeen *atomic.Int32
}

// writeCA writes ca's certificate as PEM into a new temporary file.
func writeCA(t *testing.T, ca *testCA) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pemCert(ca.cert.Raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// defaultCAEnv installs ca as the test process's default OpenSSL trust (the
// SSL_CERT_FILE and the hashed SSL_CERT_DIR the openssl CLI consults unless
// told not to) and checks that a plain openssl verify then trusts a leaf it
// issued, so a check that must ignore the default trust is really tested.
func defaultCAEnv(t *testing.T, ca *testCA) []string {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "rogue.pem")
	if err := os.WriteFile(file, pemCert(ca.cert.Raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("openssl", "rehash", dir).CombinedOutput(); err != nil {
		t.Fatalf("openssl rehash: %v\n%s", err, out)
	}
	env := []string{"SSL_CERT_DIR=" + dir, "SSL_CERT_FILE=" + file}
	leaf := filepath.Join(t.TempDir(), "leaf.pem")
	der := ca.issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "probe"}}, &newKey(t).PublicKey)
	if err := os.WriteFile(leaf, pemCert(der), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := exec.Command("openssl", "verify", leaf)
	probe.Env = append(os.Environ(), env...)
	if out, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("openssl does not trust the CA installed as its default: %v\n%s", err, out)
	}
	return env
}

// caFingerprint is the SHA-256 fingerprint of ca's certificate in the
// colon-separated form openssl x509 -fingerprint prints.
func caFingerprint(ca *testCA) string {
	sum := sha256.Sum256(ca.cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// fakeCABoard serves a board whose TLS chain carries its CA and whose
// SignCSR refuses a caller without a client certificate (401) and answers
// the admin, whose client certificate the board CA issued for tenant-a, as
// mode says.
func fakeCABoard(t *testing.T, mode caBoardMode) caBoard {
	t.Helper()
	return fakeCABoardForTenant(t, mode, "tenant-a")
}

// fakeCABoardForTenant is fakeCABoard with the admin's client certificate
// issued for adminTenant (system: the default first-boot admin).
func fakeCABoardForTenant(t *testing.T, mode caBoardMode, adminTenant string) caBoard {
	t.Helper()
	boardCA := newTestCA(t, "xkms Root CA (fake imx95)")
	rogueCA := newTestCA(t, "rogue CA")
	adminSeen := new(atomic.Int32)

	leafKey := newKey(t)
	leafDER := boardCA.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "imx95"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:    []string{"localhost"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &leafKey.PublicKey)

	adminPriv := newKey(t)
	adminDER := boardCA.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "admin", OrganizationalUnit: []string{adminTenant}},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &adminPriv.PublicKey)
	adminKeyDER, err := x509.MarshalPKCS8PrivateKey(adminPriv)
	if err != nil {
		t.Fatalf("marshal admin key: %v", err)
	}
	dir := t.TempDir()
	adminCert := filepath.Join(dir, "admin.pem")
	adminKey := filepath.Join(dir, "admin.key")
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
		adminSeen.Add(1)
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
		issuer, pub, subject := boardCA, csr.PublicKey, csr.Subject
		if mode != caCopiesCSRSubject {
			subject.OrganizationalUnit = []string{r.TLS.PeerCertificates[0].Subject.OrganizationalUnit[0]}
		}
		switch mode {
		case caRogueIssuer:
			issuer = rogueCA
		case caWrongKey:
			pub = &newKey(t).PublicKey
		}
		der := issuer.issue(t, &x509.Certificate{
			Subject:     subject,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, pub)
		w.Header().Set("Content-Type", "application/json")
		certB64 := base64.StdEncoding.EncodeToString(pemCert(der))
		chainB64 := base64.StdEncoding.EncodeToString(pemCert(issuer.cert.Raw))
		switch mode {
		case caCertTrailingGarbage:
			_, _ = fmt.Fprintf(w, `{"certificate_pem":%q,"chain_pem":%q,"serial_number":"1"}`, certB64+"!!!!", chainB64)
			return
		case caChainBadBase64:
			_, _ = fmt.Fprintf(w, `{"certificate_pem":%q,"chain_pem":%q,"serial_number":"1"}`, certB64, "not*base64")
			return
		case caTrailingJSON:
			_, _ = fmt.Fprintf(w, `{"certificate_pem":%q,"serial_number":"1"}{"x":1}`, certB64)
			return
		case caNoChain:
			_, _ = fmt.Fprintf(w, `{"certificate_pem":%q,"serial_number":"1"}`, certB64)
			return
		}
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
	b := caBoard{
		addr:      strings.TrimPrefix(srv.URL, "https://"),
		caFile:    writeCA(t, boardCA),
		caPin:     caFingerprint(boardCA),
		adminSeen: adminSeen,
	}
	b.env = []string{"ADMIN_CERT=" + adminCert, "ADMIN_KEY=" + adminKey, "BOARD_CA=" + b.caFile}
	if mode == caRogueIssuer {
		b.env = append(b.env, defaultCAEnv(t, rogueCA)...)
	}
	return b
}

func requireJQ(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq not installed")
	}
}

// With the admin client certificate the CA path reaches an issued
// certificate: the board refuses SignCSR without credentials, issues the
// CSR's key for the admin, and the certificate chains to the board CA,
// provisioned as BOARD_CA or pinned by BOARD_CA_SHA256.
func TestEnrolmentScript_CAPathIssuesCertificateWithAdminCert(t *testing.T) {
	requireJQ(t)
	board := fakeCABoard(t, caIssues)
	for name, trust := range map[string]string{
		"provisioned CA": "BOARD_CA=" + board.caFile,
		"pinned CA":      "BOARD_CA_SHA256=" + board.caPin,
	} {
		t.Run(name, func(t *testing.T) {
			out, code := runScript(t, board.addr, append(board.env, "BOARD_CA=", trust)...)
			if code != 0 {
				t.Fatalf("exit %d, want 0\n%s", code, out)
			}
			for _, want := range []string{"BOUNDARY ca:", "issued tenant OU: tenant-a", "OK step ca:", "last working step: ca"} {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q\n%s", want, out)
				}
			}
			if strings.Contains(out, "FAIL ") {
				t.Errorf("issuing run reports a FAIL\n%s", out)
			}
		})
	}
}

// The default first-boot admin belongs to the system tenant: the board
// stamps system, not the CSR's OU, and the CA path reaches an issued
// certificate for it.
func TestEnrolmentScript_CAPathIssuesCertificateForSystemAdmin(t *testing.T) {
	requireJQ(t)
	board := fakeCABoardForTenant(t, caIssues, "system")
	out, code := runScript(t, board.addr, board.env...)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"issued tenant OU: system", "OK step ca:"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
}

// chain_pem is optional: an answer without it still reaches an issued
// certificate when the board CA issued the leaf directly.
func TestEnrolmentScript_CAPathAnswerWithoutChain(t *testing.T) {
	requireJQ(t)
	board := fakeCABoard(t, caNoChain)
	out, code := runScript(t, board.addr, board.env...)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "OK step ca:") {
		t.Errorf("output lacks OK step ca\n%s", out)
	}
}

// Without the admin credentials the CA path ends at the boundary and says
// the issuance was not reached.
func TestEnrolmentScript_CAPathWithoutAdminCertNotReached(t *testing.T) {
	board := fakeCABoard(t, caIssues)
	out, code := runScript(t, board.addr, "BOARD_CA="+board.caFile)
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
	board := fakeCABoard(t, caRefusesAdmin)
	out, code := runScript(t, board.addr, board.env...)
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
		mode   caBoardMode
		want   string
		tenant string
	}{
		// The rogue CA is also OpenSSL's default trust here: the check must
		// trust the board CA alone.
		"rogue issuer in the default CA store": {caRogueIssuer, "FAIL step ca: the issued certificate does not chain to the board CA", ""},
		"wrong key":                            {caWrongKey, "FAIL step ca: the issued certificate does not certify the CSR's key", ""},
		// The CSR asks for an OU that is no tenant: a board that copies it
		// issues for a tenant other than the admin's, whichever tenant the
		// admin belongs to.
		"CSR subject copied": {caCopiesCSRSubject, "FAIL step ca: the issued certificate's first OU is e2e-csr-not-a-tenant, want the admin's tenant tenant-a", ""},
		"CSR subject copied for the system admin": {caCopiesCSRSubject,
			"FAIL step ca: the issued certificate's first OU is e2e-csr-not-a-tenant, want the admin's tenant system", "system"},
		// A Go client decoding transport.SignCSRResponse refuses each of
		// these answers: the script must not report them OK.
		"valid PEM then invalid base64 in certificate_pem": {caCertTrailingGarbage,
			"FAIL step ca: SignCSR -> HTTP 200 with certificate_pem that is not valid base64", ""},
		"chain_pem not base64": {caChainBadBase64,
			"FAIL step ca: SignCSR -> HTTP 200 with chain_pem that is not valid base64", ""},
		"trailing JSON after the answer": {caTrailingJSON,
			"FAIL step ca: SignCSR -> HTTP 200 with an answer that is not one JSON object", ""},
	} {
		t.Run(name, func(t *testing.T) {
			tenant := tc.tenant
			if tenant == "" {
				tenant = "tenant-a"
			}
			board := fakeCABoardForTenant(t, tc.mode, tenant)
			out, code := runScript(t, board.addr, board.env...)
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

// The admin client certificate goes only to a board authenticated against
// a provisioned CA or a pin: with neither the CA path stops before
// presenting it; a board whose TLS does not verify against BOARD_CA, or
// whose chain lacks the pinned CA, is not the board and fails step 0.
func TestEnrolmentScript_CAPathAdminCertOnlyToAuthenticatedBoard(t *testing.T) {
	requireJQ(t)
	impostor := writeCA(t, newTestCA(t, "xkms Root CA (fake imx95)"))
	for name, tc := range map[string]struct {
		trust []string
		code  int
		want  string
	}{
		"unauthenticated": {[]string{"BOARD_CA="}, 0,
			"STOP step ca: the board CA is not authenticated (BOARD_CA or BOARD_CA_SHA256 unset): the admin client certificate is not presented"},
		"other provisioned CA": {[]string{"BOARD_CA=" + impostor}, 1,
			"FAIL step 0: the board's TLS certificate does not verify against the board CA"},
		"pin mismatch": {[]string{"BOARD_CA=", "BOARD_CA_SHA256=" + strings.Repeat("AB:", 31) + "AB"}, 1,
			"FAIL step 0: no certificate the board serves matches BOARD_CA_SHA256"},
	} {
		t.Run(name, func(t *testing.T) {
			board := fakeCABoard(t, caIssues)
			out, code := runScript(t, board.addr, append(board.env, tc.trust...)...)
			if code != tc.code {
				t.Fatalf("exit %d, want %d\n%s", code, tc.code, out)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("output lacks %q\n%s", tc.want, out)
			}
			if n := board.adminSeen.Load(); n != 0 {
				t.Errorf("the admin client certificate was presented %d time(s) to an unauthenticated board\n%s", n, out)
			}
			if strings.Contains(out, "OK step ca") {
				t.Errorf("an unauthenticated board's issuance is reported OK\n%s", out)
			}
		})
	}
}
