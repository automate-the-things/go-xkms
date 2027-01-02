package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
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

// standInEnv names the directory of the stand-in programs. A test binary
// started with it set is the program the script calls, not a test run.
const standInEnv = "E2E_STAND_IN_DIR"

// standInTPM is the TPM the stand-in program holds the keys of.
const standInTPM = "127.0.0.1:2321"

// standInRequest starts each endorsement request of standInTPM; a nonce
// follows, so no two are the same.
const standInRequest = "XKE1:stand-in-request-"

// The files of the stand-in directory that hold what the board knows: the
// request it approved and has not issued for yet, the account key the binding
// was used with, and, while there, that the next endorse-01 order fails or
// waits: it renames standInHold to standInHeld and goes on once that is gone.
// While standInLost is there, the answer to the next approval is lost.
const (
	standInApproved = "approved-request"
	standInAccount  = "account"
	standInOutage   = "outage"
	standInHold     = "hold"
	standInHeld     = "held"
	standInLost     = "lost"
)

func TestMain(m *testing.M) {
	if dir := os.Getenv(standInEnv); dir != "" {
		os.Exit(standIn(dir, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// standIn is ACME_CLIENT (stubClient) when it is called with -c, and
// ATTESTED_ENROL otherwise.
func standIn(dir string, args []string) int {
	if len(args) > 0 && args[0] == "-c" {
		cmd := exec.Command("bash", append([]string{"-c", stubClient, "acme-client"}, args...)...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		err := cmd.Run()
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if err := standInEnrol(dir, args); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "attestedenrol:", err)
		return 1
	}
	return 0
}

// standInEnrol takes the flags of test/e2e/attestedenrol and, for each step,
// copies the files of dir/STEP into the work directory. Its endorse step is
// refused as the board refuses it: see standInEndorse.
func standInEnrol(dir string, args []string) error {
	fs := flag.NewFlagSet("attestedenrol", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	tpm := fs.String("tpm", "", "")
	work := fs.String("work", "", "")
	directory := fs.String("directory", "", "")
	ca := fs.String("ca", "", "")
	identifier := fs.String("identifier", "", "")
	kid := fs.String("eab-kid", "", "")
	keyFile := fs.String("eab-key-file", "", "")
	for _, name := range []string{"listen", "port", "timeout"} {
		fs.String(name, "", "")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tpm != standInTPM {
		return fmt.Errorf("no TPM at %q", *tpm)
	}
	if !strings.HasPrefix(*directory, "https://") || *identifier != "e2e.example" ||
		!strings.HasSuffix(*kid, "kid-1") || *keyFile != "eab.key" {
		return fmt.Errorf("unexpected arguments: %q", args)
	}
	if _, err := os.Stat(*ca); err != nil {
		return err
	}
	fmt.Printf("TPM: tcp %s, stand-in\n", *tpm)
	for _, step := range fs.Args() {
		if step == "enroll" {
			if _, err := os.Stat(filepath.Join(*work, "ek.crt")); err != nil {
				return fmt.Errorf("enroll: no endorsement key certificate: %w", err)
			}
		}
		if step == "endorse" {
			if err := standInEndorse(dir, *work); err != nil {
				return fmt.Errorf("endorse: %w", err)
			}
		}
		files, err := os.ReadDir(filepath.Join(dir, step))
		if err != nil {
			return err
		}
		for _, f := range files {
			data, err := os.ReadFile(filepath.Join(dir, step, f.Name()))
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(*work, f.Name()), data, 0o600); err != nil {
				return err
			}
		}
		if step == "request" {
			request := standInRequest + rand.Text() + "\n"
			if err := os.WriteFile(filepath.Join(*work, "endorsement-request.txt"), []byte(request), 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

// standInEndorse is the board's answer to an endorse-01 order: the binding
// belongs to the account key that used it first, and the approval is of one
// request and good for one certificate.
func standInEndorse(dir, work string) error {
	keyFile := filepath.Join(work, "account.key")
	key, err := os.ReadFile(keyFile)
	if errors.Is(err, os.ErrNotExist) {
		key = []byte(rand.Text())
		err = os.WriteFile(keyFile, key, 0o600)
	}
	if err != nil {
		return err
	}
	account, err := os.ReadFile(filepath.Join(dir, standInAccount))
	if errors.Is(err, os.ErrNotExist) {
		account = key
		err = os.WriteFile(filepath.Join(dir, standInAccount), key, 0o600)
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(account, key) {
		return errors.New("the binding was used by another account")
	}
	if err := os.Rename(filepath.Join(dir, standInHold), filepath.Join(dir, standInHeld)); err == nil {
		if err := waitFor(func() bool { return !exists(filepath.Join(dir, standInHeld)) }); err != nil {
			return err
		}
	}
	if err := os.Remove(filepath.Join(dir, standInOutage)); err == nil {
		return errors.New("the board went away")
	}
	request, err := os.ReadFile(filepath.Join(work, "endorsement-request.txt"))
	if err != nil {
		return err
	}
	approved, err := os.ReadFile(filepath.Join(dir, standInApproved))
	if err != nil || string(approved) != strings.TrimSpace(string(request)) {
		return errors.New("no admin has approved this endorsement request")
	}
	return os.Remove(filepath.Join(dir, standInApproved))
}

// exists reports whether there is a file at path.
func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// waitFor returns once done does, or an error after a minute.
func waitFor(done func() bool) error {
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if done() {
			return nil
		}
	}
	return errors.New("no end within a minute")
}

// attestedFault is what the fake board of the attested steps does wrong.
type attestedFault struct {
	// refuse answers 403 to the approval of the endorsement request.
	refuse bool
	// otherCA and otherKey name the certificate (ek, iak or idevid) that
	// another CA signed, or that certifies a key the TPM does not hold. The
	// other CA is OpenSSL's default trust, and its certificate is in the
	// chain the board sends.
	otherCA, otherKey string
	// outage fails the first endorse-01 order, after its approval.
	outage bool
	// kid is the key ID of the external account binding, and tenant the one
	// the board has it in (default: kid-1 in system).
	kid, tenant string
}

// attestedBoard is a fake board for the attested steps.
type attestedBoard struct {
	addr string
	// dir is the directory of the stand-ins.
	dir string
	// env runs the script with every path configured: the stand-ins, the
	// admin certificate and the board CA.
	env []string
	// approvals counts the requests the admin's approval route got, and
	// stored the approvals the board stored for them.
	approvals, stored *atomic.Int32
}

// fakeAttestedBoard serves a board that takes the admin's approval of the
// stand-in TPM's endorsement request and whose http-01 order and SignCSR
// work, so the attested steps alone decide how a run ends.
func fakeAttestedBoard(t *testing.T, fault attestedFault) attestedBoard {
	t.Helper()
	requireJQ(t)
	if fault.kid == "" {
		fault.kid, fault.tenant = "kid-1", "system"
	}
	boardCA := newTestCA(t, "xkms Root CA (fake imx95)")
	otherCA := newTestCA(t, "other CA")
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	keyPEM := func(key *ecdsa.PrivateKey) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}

	// The keys of the TPM and the certificates of the board for them.
	certs := map[string][]byte{}
	for name, step := range map[string]string{"ek": "request", "iak": "enroll", "idevid": "enroll"} {
		key := newKey(t)
		pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(step, name+".pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
		issuer, certified := boardCA, key
		if fault.otherCA == name {
			issuer = otherCA
		}
		if fault.otherKey == name {
			certified = newKey(t)
		}
		certs[name] = pemCert(issuer.issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}}, &certified.PublicKey))
	}
	chain := append(pemCert(boardCA.cert.Raw), pemCert(otherCA.cert.Raw)...)
	write("endorse/ek.crt", certs["ek"])
	write("endorse/ek-chain.pem", chain)
	if fault.outage {
		write(standInOutage, nil)
	}
	write("enroll/iak.crt", certs["iak"])
	write("enroll/idevid.crt", certs["idevid"])
	write("enroll/enroll-chain.pem", chain)

	adminPriv, orderKey, leafKey := newKey(t), newKey(t), newKey(t)
	adminCert := write("admin.pem", pemCert(boardCA.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "admin", OrganizationalUnit: []string{"system"}},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &adminPriv.PublicKey)))
	orderCert := write("order.crt", pemCert(boardCA.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "e2e.example", OrganizationalUnit: []string{"system"}},
		DNSNames:    []string{"e2e.example"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &orderKey.PublicKey)))
	leafDER := boardCA.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "imx95"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &leafKey.PublicKey)

	approvals, stored := new(atomic.Int32), new(atomic.Int32)
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/acme/directory", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"newNonce":"%[1]s/acme/new-nonce","newAccount":"%[1]s/acme/new-account","newOrder":"%[1]s/acme/new-order"}`, srv.URL)
	})
	mux.HandleFunc("/acme/new-nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "n1")
	})
	mux.HandleFunc("POST /api/v1/tenants/"+fault.tenant+"/endorsements", func(w http.ResponseWriter, r *http.Request) {
		approvals.Add(1)
		var req struct {
			Request string `json:"request"`
		}
		switch err := json.NewDecoder(r.Body).Decode(&req); {
		case len(r.TLS.PeerCertificates) == 0:
			http.Error(w, `{"error":"no client certificate provided"}`, http.StatusUnauthorized)
		case fault.refuse:
			http.Error(w, `{"error":"endorsement refused"}`, http.StatusForbidden)
		case err != nil || !strings.HasPrefix(req.Request, standInRequest):
			http.Error(w, `{"error":"invalid request"}`, http.StatusBadRequest)
		default:
			approved := filepath.Join(dir, standInApproved)
			if _, err := os.Stat(approved); err == nil {
				http.Error(w, `{"error":"this EK already has an approval"}`, http.StatusConflict)
				return
			}
			if err := os.WriteFile(approved, []byte(req.Request), 0o600); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			stored.Add(1)
			if err := os.Remove(filepath.Join(dir, standInLost)); err == nil {
				http.Error(w, `{"error":"gateway"}`, http.StatusBadGateway)
				return
			}
			w.WriteHeader(http.StatusCreated)
		}
	})
	mux.HandleFunc("/api/v1/ca/sign-csr", func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, `{"error":"no client certificate provided"}`, http.StatusUnauthorized)
			return
		}
		var req transport.SignCSRRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode(req.CSRPEM)
		if block == nil {
			http.Error(w, `{"error":"invalid csr"}`, http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		subject := csr.Subject
		subject.OrganizationalUnit = []string{"system"}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(transport.SignCSRResponse{
			CertificatePEM: pemCert(boardCA.issue(t, &x509.Certificate{
				Subject:     subject,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}, csr.PublicKey)),
			ChainPEM:     pemCert(boardCA.cert.Raw),
			SerialNumber: "1",
		})
	})
	pool := x509.NewCertPool()
	pool.AddCert(boardCA.cert)
	srv = httptest.NewUnstartedServer(mux)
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

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return attestedBoard{
		addr:      strings.TrimPrefix(srv.URL, "https://"),
		approvals: approvals,
		stored:    stored,
		dir:       dir,
		env: append(defaultCAEnv(t, otherCA),
			standInEnv+"="+dir,
			"BOARD_CA="+writeCA(t, boardCA), "ADMIN_CERT="+adminCert, "ADMIN_KEY="+write("admin.key", keyPEM(adminPriv)),
			"ACME_CLIENT="+self, "ACME_IDENTIFIER=e2e.example", "HTTP01_PORT=18080",
			"STUB_IDENT=e2e.example", "STUB_PORT=18080", "STUB_FAIL=",
			"STUB_CERT="+orderCert, "STUB_KEY="+write("order.key", keyPEM(orderKey)),
			"ATTESTED_ENROL="+self, "ATTESTED_TPM="+standInTPM, "ATTESTED_IDENTIFIER=",
			"ENDORSE01_EAB_KID="+fault.kid, "ENDORSE01_EAB_KEY_FILE=eab.key"),
	}
}

// checkAttestedOutput fails for each text of want that out lacks and each of
// bad that it has.
func checkAttestedOutput(t *testing.T, out string, want, bad []string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q\n%s", w, out)
		}
	}
	for _, b := range bad {
		if strings.Contains(out, b) {
			t.Errorf("output has %q\n%s", b, out)
		}
	}
}

// The admin approves the TPM's endorsement request, then endorse-01 and
// enroll-01 work: both steps are OK in this order, the output names the TPM,
// and STRICT=1 agrees. A certificate of another CA, or for a key the TPM does
// not hold, gives its step no OK and the run exit 1.
func TestEnrolmentScript_AttestedPathEndorsesThenEnrols(t *testing.T) {
	t.Run("both steps work", func(t *testing.T) {
		board := fakeAttestedBoard(t, attestedFault{})
		out, code := runScript(t, board.addr, append(board.env, "STRICT=1")...)
		if code != 0 {
			t.Fatalf("exit %d, want 0\n%s", code, out)
		}
		checkAttestedOutput(t, out,
			[]string{"OK step 6", "TPM: tcp " + standInTPM, "OK step endorse", "OK step enroll", "OK step ca", "last working step: ca"},
			[]string{"FAIL ", "STOP ", "NOT REACHED "})
		if strings.Index(out, "OK step endorse") > strings.Index(out, "OK step enroll") {
			t.Errorf("enroll came before endorse\n%s", out)
		}
		if n := board.approvals.Load(); n != 1 {
			t.Errorf("the board got %d approvals, want 1", n)
		}
	})
	for _, tc := range []struct {
		name  string
		fault attestedFault
		want  []string
		bad   []string
	}{
		{"endorsement certificate of another CA", attestedFault{otherCA: "ek"},
			[]string{"FAIL step endorse: the EK certificate does not chain to the board CA", "NOT REACHED step enroll"},
			[]string{"OK step endorse", "OK step enroll"}},
		{"endorsement certificate for another key", attestedFault{otherKey: "ek"},
			[]string{"FAIL step endorse: the EK certificate does not certify the TPM's EK key", "NOT REACHED step enroll"},
			[]string{"OK step endorse", "OK step enroll"}},
		{"IAK certificate of another CA", attestedFault{otherCA: "iak"},
			[]string{"OK step endorse", "FAIL step enroll: the IAK certificate does not chain to the board CA"},
			[]string{"OK step enroll"}},
		{"IAK certificate for another key", attestedFault{otherKey: "iak"},
			[]string{"OK step endorse", "FAIL step enroll: the IAK certificate does not certify the TPM's IAK key"},
			[]string{"OK step enroll"}},
		{"IDevID certificate of another CA", attestedFault{otherCA: "idevid"},
			[]string{"OK step endorse", "FAIL step enroll: the IDevID certificate does not chain to the board CA"},
			[]string{"OK step enroll"}},
		{"IDevID certificate for another key", attestedFault{otherKey: "idevid"},
			[]string{"OK step endorse", "FAIL step enroll: the IDevID certificate does not certify the TPM's IDevID key"},
			[]string{"OK step enroll"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			board := fakeAttestedBoard(t, tc.fault)
			out, code := runScript(t, board.addr, board.env...)
			if code != 1 {
				t.Errorf("exit %d, want 1\n%s", code, out)
			}
			checkAttestedOutput(t, out, tc.want, tc.bad)
		})
	}
}

// The admin approves the endorsement in the tenant that issued the binding of
// the attested account, which its key ID names. A name that would make another
// route of it is refused before anything is approved.
func TestEnrolmentScript_AttestedPathApprovesInTheBindingsTenant(t *testing.T) {
	board := fakeAttestedBoard(t, attestedFault{kid: "lab:kid-1", tenant: "lab"})
	out, code := runScript(t, board.addr, append(board.env, "STRICT=1")...)
	if code != 0 {
		t.Errorf("exit %d, want 0\n%s", code, out)
	}
	checkAttestedOutput(t, out,
		[]string{"POST /api/v1/tenants/lab/endorsements with", "OK step endorse", "OK step enroll"},
		[]string{"tenants/system/endorsements", "FAIL "})

	for _, kid := range []string{":kid-1", "..:kid-1", "lab/../system:kid-1"} {
		board := fakeAttestedBoard(t, attestedFault{kid: kid, tenant: "system"})
		out, _ := runScript(t, board.addr, board.env...)
		checkAttestedOutput(t, out,
			[]string{"STOP step endorse: ENDORSE01_EAB_KID names no usable tenant", "NOT REACHED step enroll"},
			[]string{"OK step endorse"})
		if n := board.approvals.Load(); n != 0 {
			t.Errorf("kid %q: the board got %d approvals, want none", kid, n)
		}
	}
}

// A run that fails after the approval is repeated with the same WORK: the
// board holds one approval, of the first run's request, and has the binding
// with the first run's account, so the repeat works with both. The next run
// needs an approval of its own, as the certificate used the first one up.
func TestEnrolmentScript_AttestedPathRepeatsAfterApproval(t *testing.T) {
	board := fakeAttestedBoard(t, attestedFault{outage: true})
	work := t.TempDir()
	env := append(board.env, "STRICT=1", "WORK="+work)
	out, code := runScript(t, board.addr, env...)
	if code != 1 {
		t.Errorf("exit %d, want 1\n%s", code, out)
	}
	checkAttestedOutput(t, out,
		[]string{"HTTP 201", "repeat the run with WORK=" + work, "FAIL step endorse: endorse-01 -> attestedenrol: endorse: the board went away"},
		[]string{"OK step endorse"})

	for _, tc := range []struct {
		run       string
		want, bad string
		stored    int32
	}{
		{"the repeat", "HTTP 409", "HTTP 201", 1},
		{"a new run", "HTTP 201", "request of an earlier run", 2},
	} {
		out, code = runScript(t, board.addr, env...)
		if code != 0 {
			t.Errorf("%s: exit %d, want 0\n%s", tc.run, code, out)
		}
		checkAttestedOutput(t, out, []string{tc.want, "OK step endorse", "OK step enroll"}, []string{"FAIL ", tc.bad})
		if n := board.stored.Load(); n != tc.stored {
			t.Errorf("%s: the board stored %d approvals, want %d", tc.run, n, tc.stored)
		}
	}
}

// An approval of another request waits at the board: the run stops there,
// again when it is repeated, and does not take it for its own.
func TestEnrolmentScript_AttestedPathStopsAtAnotherApproval(t *testing.T) {
	board := fakeAttestedBoard(t, attestedFault{outage: true})
	if out, code := runScript(t, board.addr, board.env...); code != 0 || board.stored.Load() != 1 {
		t.Fatalf("exit %d, %d approvals stored, want 0 and 1\n%s", code, board.stored.Load(), out)
	}
	env := append(board.env, "WORK="+t.TempDir())
	for range 2 {
		out, _ := runScript(t, board.addr, env...)
		checkAttestedOutput(t, out,
			[]string{"STOP step endorse: POST /api/v1/tenants/system/endorsements -> HTTP 409", "NOT REACHED step enroll"},
			[]string{"OK step endorse"})
	}
}

// heldRun starts a run whose endorse-01 order waits at the board after its
// approval, and returns once it does. The run ends when the file of the second
// result is removed.
func heldRun(t *testing.T, board attestedBoard, env []string) (*exec.Cmd, string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(board.dir, standInHold), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A file, and no pipe: what a killed run leaves running keeps a pipe open.
	out, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	cmd := scriptCommand(t, board.addr, env...)
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	held := filepath.Join(board.dir, standInHeld)
	t.Cleanup(func() {
		_ = os.Remove(held)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if err := waitFor(func() bool { return exists(held) }); err != nil {
		text, _ := os.ReadFile(out.Name())
		t.Fatalf("the run reached no endorse-01 order: %v\n%s", err, text)
	}
	return cmd, held
}

// The board stores an approval and its answer is lost: the repeat gets 409,
// which does not say whether the approval that waits is of the kept request.
// The run stops, keeps the request and says how to confirm it. Once the
// operator did, a repeat goes on with it. An approval of another request
// stays as it is, and so does the kept request.
func TestEnrolmentScript_AttestedPathStopsAtUnconfirmedApproval(t *testing.T) {
	for _, tc := range []struct {
		name  string
		other bool
	}{{"the approval is of the kept request", false}, {"the approval is of another request", true}} {
		t.Run(tc.name, func(t *testing.T) {
			board := fakeAttestedBoard(t, attestedFault{})
			work := t.TempDir()
			env := append(board.env, "STRICT=1", "WORK="+work)
			if err := os.WriteFile(filepath.Join(board.dir, standInLost), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			out, _ := runScript(t, board.addr, env...)
			checkAttestedOutput(t, out, []string{"FAIL step endorse: POST /api/v1/tenants/system/endorsements -> HTTP 502"}, nil)
			files, err := filepath.Glob(filepath.Join(work, "attested-state", "*", "request-*"))
			if err != nil || len(files) != 1 {
				t.Fatalf("kept requests %q, %v, want one", files, err)
			}
			kept := files[0]
			request, err := os.ReadFile(kept)
			if err != nil {
				t.Fatal(err)
			}
			ek, err := os.ReadFile(filepath.Join(board.dir, "request", "ek.pub"))
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(ek)
			if block == nil {
				t.Fatal("the stand-in has no EK")
			}
			// The board's audit trail names a TPM by this digest.
			ekSHA256 := fmt.Sprintf("ek_sha256 %x", sha256.Sum256(block.Bytes))
			approved := filepath.Join(board.dir, standInApproved)
			waiting := strings.TrimSpace(string(request))
			if tc.other {
				waiting = standInRequest + "of-another-run"
				if err := os.WriteFile(approved, []byte(waiting), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			for range 2 {
				out, code := runScript(t, board.addr, env...)
				if code != 1 {
					t.Errorf("exit %d, want 1\n%s", code, out)
				}
				checkAttestedOutput(t, out,
					[]string{"FAIL step endorse: POST /api/v1/tenants/system/endorsements -> HTTP 409",
						"does not say of which request", ekSHA256, "copy " + kept + " to " + kept + ".approved", "WORK=" + work},
					[]string{"OK step endorse", "endorse-01 ->"})
				if got, err := os.ReadFile(kept); err != nil || !bytes.Equal(got, request) {
					t.Errorf("the kept request is %q, %v, want %q", got, err, request)
				}
				if got, err := os.ReadFile(approved); err != nil || string(got) != waiting {
					t.Errorf("the approval that waits is of %q, %v, want %q", got, err, waiting)
				}
			}
			if tc.other {
				return
			}

			if err := os.WriteFile(kept+".approved", request, 0o600); err != nil {
				t.Fatal(err)
			}
			out, code := runScript(t, board.addr, env...)
			if code != 0 {
				t.Errorf("the confirmed run: exit %d, want 0\n%s", code, out)
			}
			checkAttestedOutput(t, out, []string{"HTTP 409", "OK step endorse", "OK step enroll"}, []string{"FAIL "})
			if files, _ := filepath.Glob(kept + "*"); len(files) != 0 {
				t.Errorf("used up, but still kept: %q", files)
			}
		})
	}
}

// One run at a time endorses with a binding. While the first one's order is
// open a second one stops, names the lock and sends nothing: it would use the
// same request, and the first one's order uses the approval up.
func TestEnrolmentScript_AttestedPathOneRunPerBinding(t *testing.T) {
	board := fakeAttestedBoard(t, attestedFault{})
	work := t.TempDir()
	env := append(board.env, "STRICT=1", "WORK="+work)
	first, held := heldRun(t, board, env)

	out, code := runScript(t, board.addr, env...)
	if code != 1 {
		t.Errorf("the second run: exit %d, want 1\n%s", code, out)
	}
	locks, err := filepath.Glob(filepath.Join(work, "attested-state", "*", "lock"))
	if err != nil || len(locks) != 1 {
		t.Fatalf("locks %q, %v, want one", locks, err)
	}
	checkAttestedOutput(t, out,
		[]string{"FAIL step endorse: another run holds " + locks[0]},
		[]string{"HTTP 201", "HTTP 409", "OK step endorse"})
	if n := board.approvals.Load(); n != 1 {
		t.Errorf("the board got %d approvals, want the one of the first run", n)
	}

	if err := os.Remove(held); err != nil {
		t.Fatal(err)
	}
	if err := first.Wait(); err != nil {
		t.Errorf("the first run: %v", err)
	}
	// The lock is free again, though its file is still there.
	if out, code := runScript(t, board.addr, env...); code != 0 {
		t.Errorf("a run after the first: exit %d, want 0\n%s", code, out)
	}
}

// The lock goes away with the run that holds it, also when that run is killed
// and leaves the program it started behind.
func TestEnrolmentScript_AttestedPathLockEndsWithTheRun(t *testing.T) {
	board := fakeAttestedBoard(t, attestedFault{})
	env := append(board.env, "STRICT=1", "WORK="+t.TempDir())
	first, held := heldRun(t, board, env)
	if err := first.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = first.Wait()
	if !exists(held) {
		t.Fatal("the program of the killed run is gone too")
	}
	out, code := runScript(t, board.addr, env...)
	if code != 0 {
		t.Errorf("exit %d, want 0\n%s", code, out)
	}
	checkAttestedOutput(t, out, []string{"OK step endorse", "OK step enroll"}, []string{"another run holds"})
}

// The account key goes into no directory others can reach.
func TestEnrolmentScript_AttestedPathRefusesSharedState(t *testing.T) {
	board := fakeAttestedBoard(t, attestedFault{})
	work := t.TempDir()
	state := filepath.Join(work, "attested-state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0o755); err != nil {
		t.Fatal(err)
	}
	out, _ := runScript(t, board.addr, append(board.env, "WORK="+work)...)
	checkAttestedOutput(t, out,
		[]string{"STOP step endorse: " + state + " is not a private directory", "NOT REACHED step enroll"},
		[]string{"OK step endorse"})
	if n := board.approvals.Load(); n != 0 {
		t.Errorf("the board got %d approvals, want none", n)
	}
}

// A board that refuses the endorsement stops the endorse step with its
// answer: the enroll step is not reached, and the run ends at its last
// working step with exit 0, or with exit 1 at that stop with STRICT=1.
func TestEnrolmentScript_AttestedPathRefusedEndorsementStops(t *testing.T) {
	const answer = " step endorse: POST /api/v1/tenants/system/endorsements -> HTTP 403"
	board := fakeAttestedBoard(t, attestedFault{refuse: true})
	out, code := runScript(t, board.addr, board.env...)
	if code != 0 {
		t.Errorf("exit %d, want 0\n%s", code, out)
	}
	checkAttestedOutput(t, out,
		[]string{"STOP" + answer, "endorsement refused", "NOT REACHED step enroll", "OK step ca"},
		[]string{"OK step endorse", "OK step enroll", "FAIL "})

	out, code = runScript(t, board.addr, append(board.env, "STRICT=1")...)
	if code != 1 {
		t.Errorf("STRICT=1: exit %d, want 1\n%s", code, out)
	}
	checkAttestedOutput(t, out, []string{"FAIL" + answer}, []string{"OK step endorse", "OK step enroll"})
}

// Without a TPM, or with one that does not answer, the endorse step stops and
// nothing is approved: there is no default TPM.
func TestEnrolmentScript_AttestedPathWithoutTPMStops(t *testing.T) {
	for _, tc := range []struct{ name, tpm, want string }{
		{"no TPM named", "", "STOP step endorse: ATTESTED_TPM unset"},
		{"no TPM at the address", "127.0.0.1:1", `STOP step endorse: endorsement request -> attestedenrol: no TPM at "127.0.0.1:1"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			board := fakeAttestedBoard(t, attestedFault{})
			out, code := runScript(t, board.addr, append(board.env, "ATTESTED_TPM="+tc.tpm)...)
			if code != 0 {
				t.Errorf("exit %d, want 0\n%s", code, out)
			}
			checkAttestedOutput(t, out,
				[]string{tc.want, "NOT REACHED step enroll", "OK step ca"},
				[]string{"OK step endorse", "OK step enroll", "FAIL "})
			if n := board.approvals.Load(); n != 0 {
				t.Errorf("the board got %d approvals, want none", n)
			}
		})
	}
}

// With STRICT=1 a working http-01 order is not enough: a run without the
// attested steps ends with exit 1. Without STRICT it ends with exit 0.
func TestEnrolmentScript_StrictHTTP01AloneFails(t *testing.T) {
	board := fakeAttestedBoard(t, attestedFault{})
	env := append(board.env, "ATTESTED_ENROL=", "ATTESTED_TPM=")
	out, code := runScript(t, board.addr, append(env, "STRICT=1")...)
	if code != 1 {
		t.Errorf("exit %d, want 1\n%s", code, out)
	}
	checkAttestedOutput(t, out,
		[]string{"OK step 6", "NOT REACHED step endorse", "NOT REACHED step enroll", "FAIL step endorse: STRICT=1"},
		[]string{"OK step endorse", "OK step enroll"})

	out, code = runScript(t, board.addr, env...)
	if code != 0 {
		t.Errorf("without STRICT: exit %d, want 0\n%s", code, out)
	}
	checkAttestedOutput(t, out, []string{"OK step 6", "NOT REACHED step endorse"}, []string{"FAIL ", "STOP "})
}
