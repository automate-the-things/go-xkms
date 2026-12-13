// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

package ssh_test

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net/http"
	"testing"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"

	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// refusingSigner accepts the requested algorithm at the public key but
// fails algorithm signing with a fixed error, as a backend does when it
// cannot produce the hash the algorithm needs.
type refusingSigner struct {
	ssh.Signer
	err error
}

func (s refusingSigner) SignWithAlgorithm(io.Reader, []byte, string) (*ssh.Signature, error) {
	return nil, s.err
}

func newRefusingSigner(t *testing.T, err error) refusingSigner {
	t.Helper()
	key, genErr := rsa.GenerateKey(rand.Reader, 2048)
	if genErr != nil {
		t.Fatalf("rsa.GenerateKey: %v", genErr)
	}
	signer, sErr := ssh.NewSignerFromSigner(key)
	if sErr != nil {
		t.Fatalf("NewSignerFromSigner: %v", sErr)
	}
	return refusingSigner{Signer: signer, err: err}
}

// assertTypedRefusal checks that a backend algorithm refusal comes back as
// *UnsupportedSignatureAlgorithmError with the backend sentinel reachable.
func assertTypedRefusal(t *testing.T, sentinel error) {
	t.Helper()
	cause := &errs.Detail{Err: sentinel, Detail: "backend does not support the hash"}
	signer := newRefusingSigner(t, cause)
	const algorithm = ssh.KeyAlgoRSASHA256
	if err := sshclient.CheckSignatureAlgorithm(signer.PublicKey(), algorithm); err != nil {
		t.Fatalf("CheckSignatureAlgorithm(%s) = %v, want nil", algorithm, err)
	}

	_, err := sshclient.SignWithAlgorithm(signer, rand.Reader, []byte("data"), algorithm)
	var unsupported *sshclient.UnsupportedSignatureAlgorithmError
	if !errors.As(err, &unsupported) {
		t.Fatalf("SignWithAlgorithm error = %v (%T), want *UnsupportedSignatureAlgorithmError", err, err)
	}
	if unsupported.Algorithm != algorithm || unsupported.KeyType != ssh.KeyAlgoRSA {
		t.Fatalf("refusal = {%q, %q}, want {%q, %q}", unsupported.Algorithm, unsupported.KeyType, algorithm, ssh.KeyAlgoRSA)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("SignWithAlgorithm error = %v, want errors.Is the backend sentinel", err)
	}

	// Every transport reports the refusal as it reports a bare one, never
	// as an internal error.
	bare := &sshclient.UnsupportedSignatureAlgorithmError{Algorithm: algorithm, KeyType: ssh.KeyAlgoRSA}
	if got, want := sshclient.HTTPStatusForError(err), sshclient.HTTPStatusForError(bare); got != want || got == http.StatusInternalServerError {
		t.Errorf("HTTP status = %d, want %d (not 500)", got, want)
	}
	if got, want := sshclient.GRPCCodeForError(err), sshclient.GRPCCodeForError(bare); got != want || got == codes.Internal {
		t.Errorf("gRPC code = %v, want %v (not Internal)", got, want)
	}
	if got, want := sshclient.JSONRPCCodeForError(err), sshclient.JSONRPCCodeForError(bare); got != want || got == sshclient.JSONRPCCodeForError(errors.New("x")) {
		t.Errorf("JSON-RPC code = %d, want %d (not internal)", got, want)
	}
}

func TestSignWithAlgorithm_BackendAlgorithmRefusalIsTyped(t *testing.T) {
	assertTypedRefusal(t, backend.ErrInvalidAlgorithm)
}

func TestSignWithAlgorithm_OtherBackendErrorUnchanged(t *testing.T) {
	cause := errors.New("backend: key is locked")
	signer := newRefusingSigner(t, cause)

	_, err := sshclient.SignWithAlgorithm(signer, rand.Reader, []byte("data"), ssh.KeyAlgoRSASHA256)
	if err != cause {
		t.Fatalf("SignWithAlgorithm error = %v, want the backend error unchanged", err)
	}
	var unsupported *sshclient.UnsupportedSignatureAlgorithmError
	if errors.As(err, &unsupported) {
		t.Fatalf("SignWithAlgorithm error = %v, want no typed refusal", err)
	}
}
