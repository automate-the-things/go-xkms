package ssh_test

import (
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

func newSoftwareRSASigner(t *testing.T) *countingAlgorithmSigner {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	base, err := gossh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return &countingAlgorithmSigner{AlgorithmSigner: base.(gossh.AlgorithmSigner)}
}

func setWeakHashPolicy(t *testing.T, allow bool) {
	t.Helper()
	prev := types.AllowWeakHashes()
	types.SetAllowWeakHashes(allow)
	t.Cleanup(func() { types.SetAllowWeakHashes(prev) })
}

// An explicit ssh-rsa request signs over SHA-1, so it is refused under the
// default weak-hash policy before the signer is asked.
func TestSignWithAlgorithm_SSHRSARefusedByDefaultWeakHashPolicy(t *testing.T) {
	setWeakHashPolicy(t, false)
	signer := newSoftwareRSASigner(t)

	_, err := sshclient.SignWithAlgorithm(signer, rand.Reader, []byte("data"), gossh.KeyAlgoRSA)
	var unsupported *sshclient.UnsupportedSignatureAlgorithmError
	if !errors.As(err, &unsupported) {
		t.Fatalf("ssh-rsa with weak hashes refused: err = %v (%T), want *UnsupportedSignatureAlgorithmError", err, err)
	}
	if unsupported.Algorithm != gossh.KeyAlgoRSA || unsupported.KeyType != gossh.KeyAlgoRSA {
		t.Fatalf("refusal = {%q, %q}, want {%q, %q}", unsupported.Algorithm, unsupported.KeyType, gossh.KeyAlgoRSA, gossh.KeyAlgoRSA)
	}
	if signer.calls != 0 {
		t.Fatalf("ssh-rsa reached the signer %d times under the default policy", signer.calls)
	}
}

// An omitted algorithm on an RSA key signs with the defined default,
// rsa-sha2-512, under either weak-hash policy: no request reaches SHA-1
// unless it names ssh-rsa.
func TestSignWithAlgorithm_OmittedRSAAlgorithmDefaultsToRSASHA2512(t *testing.T) {
	for _, allowWeak := range []bool{false, true} {
		setWeakHashPolicy(t, allowWeak)
		signer := newSoftwareRSASigner(t)
		data := []byte("data")

		sig, err := sshclient.SignWithAlgorithm(signer, rand.Reader, data, "")
		if err != nil {
			t.Fatalf("allow_weak_hashes=%v: omitted algorithm on an RSA key: %v", allowWeak, err)
		}
		if sig.Format != gossh.KeyAlgoRSASHA512 {
			t.Fatalf("allow_weak_hashes=%v: format = %q, want %q", allowWeak, sig.Format, gossh.KeyAlgoRSASHA512)
		}
		if err := signer.PublicKey().Verify(data, sig); err != nil {
			t.Fatalf("allow_weak_hashes=%v: verify: %v", allowWeak, err)
		}
	}
}

// Under the legacy policy an explicit ssh-rsa request is still honoured.
func TestSignWithAlgorithm_SSHRSAPermittedByLegacyWeakHashPolicy(t *testing.T) {
	if fips140.Enabled() {
		t.Log("FIPS mode refuses ssh-rsa whatever the policy; covered by the FIPS test")
		return
	}
	setWeakHashPolicy(t, true)
	signer := newSoftwareRSASigner(t)
	data := []byte("data")

	sig, err := sshclient.SignWithAlgorithm(signer, rand.Reader, data, gossh.KeyAlgoRSA)
	if err != nil {
		t.Fatalf("ssh-rsa with allow_weak_hashes: %v", err)
	}
	if sig.Format != gossh.KeyAlgoRSA {
		t.Fatalf("format = %q, want %q", sig.Format, gossh.KeyAlgoRSA)
	}
	if err := signer.PublicKey().Verify(data, sig); err != nil {
		t.Fatalf("ssh-rsa signature does not verify: %v", err)
	}
}
