// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

package ssh_test

import (
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// countingAlgorithmSigner counts the signatures it is asked for.
type countingAlgorithmSigner struct {
	gossh.AlgorithmSigner
	calls int
}

func (s *countingAlgorithmSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*gossh.Signature, error) {
	s.calls++
	return s.AlgorithmSigner.SignWithAlgorithm(rand, data, algorithm)
}

// TestSignWithAlgorithm_FIPSOnlyRefusesSSHRSA checks that under
// GODEBUG=fips140=only an explicit ssh-rsa (SHA-1) request is the typed
// refusal, returned before the signer is asked, while rsa-sha2-256 still
// signs. Outside fips140=only the test re-runs itself under it.
func TestSignWithAlgorithm_FIPSOnlyRefusesSSHRSA(t *testing.T) {
	if !fips140.Enforced() {
		runUnderFIPSOnly(t)
		return
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	base, err := gossh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	signer := &countingAlgorithmSigner{AlgorithmSigner: base.(gossh.AlgorithmSigner)}
	data := []byte("data")

	_, err = sshclient.SignWithAlgorithm(signer, rand.Reader, data, gossh.KeyAlgoRSA)
	var unsupported *sshclient.UnsupportedSignatureAlgorithmError
	if !errors.As(err, &unsupported) {
		t.Fatalf("ssh-rsa under fips140=only: err = %v (%T), want *UnsupportedSignatureAlgorithmError", err, err)
	}
	if unsupported.Algorithm != gossh.KeyAlgoRSA || unsupported.KeyType != gossh.KeyAlgoRSA {
		t.Fatalf("refusal = {%q, %q}, want {%q, %q}", unsupported.Algorithm, unsupported.KeyType, gossh.KeyAlgoRSA, gossh.KeyAlgoRSA)
	}
	if signer.calls != 0 {
		t.Fatalf("ssh-rsa reached the signer %d times under fips140=only", signer.calls)
	}

	sig, err := sshclient.SignWithAlgorithm(signer, rand.Reader, data, gossh.KeyAlgoRSASHA256)
	if err != nil {
		t.Fatalf("rsa-sha2-256 under fips140=only: %v", err)
	}
	if err := signer.PublicKey().Verify(data, sig); err != nil {
		t.Fatalf("rsa-sha2-256 signature does not verify: %v", err)
	}
}

// runUnderFIPSOnly runs t.Name() from this test binary under
// GODEBUG=fips140=only and fails t unless it ran and passed.
func runUnderFIPSOnly(t *testing.T) {
	t.Helper()
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GODEBUG=") {
			env = append(env, kv)
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v")
	cmd.Env = append(env, "GODEBUG=fips140=only")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s under GODEBUG=fips140=only failed: %v\n%s", t.Name(), err, out)
	}
	if !strings.Contains(string(out), "--- PASS: "+t.Name()+" ") {
		t.Fatalf("%s did not run under GODEBUG=fips140=only:\n%s", t.Name(), out)
	}
}
