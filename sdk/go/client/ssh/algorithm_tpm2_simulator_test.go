// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

//go:build tpm_simulator

package ssh_test

import (
	"crypto"
	"crypto/fips140"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/google/go-tpm/tpm2"
	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/testutil/localtpmtest"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// tpmKeySigner is a crypto.Signer over a TPM key: it signs each digest
// under the hash the caller names, as the TPM keystore's signer does.
type tpmKeySigner struct {
	tpm   pkgtpm2.TrustedPlatformModule
	keys  store.KeyBackend
	attrs *types.KeyAttributes
	pub   crypto.PublicKey
}

func (s *tpmKeySigner) Public() crypto.PublicKey { return s.pub }

func (s *tpmKeySigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	attrs := *s.attrs
	attrs.Hash = opts.HashFunc()
	return s.tpm.Sign(r, digest, &store.SignerOpts{KeyAttributes: &attrs, Backend: s.keys})
}

// TestSignWithAlgorithm_TPMRefusesSSHRSAIsTyped checks, on the TPM
// simulator, that an ssh-rsa (SHA-1) request the weak-hash policy lets
// through is refused by the TPM as the typed algorithm refusal, not as an
// internal error: the TPM signs no SHA-1 digest (store.ErrInvalidHashFunction).
func TestSignWithAlgorithm_TPMRefusesSSHRSAIsTyped(t *testing.T) {
	if fips140.Enabled() {
		t.Log("FIPS mode refuses ssh-rsa before the TPM; covered by the FIPS test")
		return
	}
	setWeakHashPolicy(t, true)

	host := localtpmtest.OpenSimulator(t, t.TempDir(), localtpmtest.MemoryStores)
	tpm, keys := host.Device.TPM(), host.Device.Keys()
	srkAttrs, err := tpm.SSRKAttributes()
	if err != nil {
		t.Fatalf("SSRKAttributes: %v", err)
	}
	attrs := &types.KeyAttributes{
		CN:                 "ssh-rsa-sha1",
		Hash:               crypto.SHA256,
		KeyAlgorithm:       x509.RSA,
		KeyType:            types.KeyTypeSigning,
		Parent:             srkAttrs,
		StoreType:          types.StoreTPM2,
		SignatureAlgorithm: x509.SHA256WithRSA,
		RSAAttributes:      &types.RSAAttributes{KeySize: 2048},
		TPMAttributes:      &types.TPMAttributes{Hierarchy: tpm2.TPMRHOwner},
	}
	pub, err := tpm.CreateRSA(attrs, keys, true)
	if err != nil {
		t.Fatalf("CreateRSA: %v", err)
	}
	base, err := gossh.NewSignerFromSigner(&tpmKeySigner{tpm: tpm, keys: keys, attrs: attrs, pub: pub})
	if err != nil {
		t.Fatalf("NewSignerFromSigner: %v", err)
	}
	signer := base.(gossh.AlgorithmSigner)
	data := []byte("ssh session data")

	sig, err := sshclient.SignWithAlgorithm(signer, rand.Reader, data, gossh.KeyAlgoRSASHA256)
	if err != nil {
		t.Fatalf("rsa-sha2-256: %v", err)
	}
	if err := signer.PublicKey().Verify(data, sig); err != nil {
		t.Fatalf("rsa-sha2-256 signature does not verify: %v", err)
	}

	_, err = sshclient.SignWithAlgorithm(signer, rand.Reader, data, gossh.KeyAlgoRSA)
	var unsupported *sshclient.UnsupportedSignatureAlgorithmError
	if !errors.As(err, &unsupported) {
		t.Fatalf("ssh-rsa on a TPM key: err = %v (%T), want *UnsupportedSignatureAlgorithmError", err, err)
	}
	if unsupported.Algorithm != gossh.KeyAlgoRSA || unsupported.KeyType != gossh.KeyAlgoRSA {
		t.Fatalf("refusal = {%q, %q}, want {%q, %q}", unsupported.Algorithm, unsupported.KeyType, gossh.KeyAlgoRSA, gossh.KeyAlgoRSA)
	}
	if !errors.Is(err, store.ErrInvalidHashFunction) {
		t.Fatalf("err = %v, want errors.Is store.ErrInvalidHashFunction", err)
	}
	if got := sshclient.HTTPStatusForError(err); got == http.StatusInternalServerError {
		t.Fatalf("HTTP status = %d, want a client error", got)
	}
}
