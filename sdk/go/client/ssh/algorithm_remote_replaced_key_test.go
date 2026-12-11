package ssh_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// A remote signer caches the public key at construction and signs by name.
// When the key under that name is replaced by another key of the same type,
// the server's signature has the requested format but does not verify
// against the cached key: the signer refuses it instead of returning it.
func TestRESTSigner_SignatureFromReplacedKeyIsRefused(t *testing.T) {
	line, pub := rsaKeyLine(t)
	replacement, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	replacementSigner, err := gossh.NewSignerFromSigner(replacement)
	if err != nil {
		t.Fatalf("NewSignerFromSigner: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/public") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"algorithm":   "rsa",
				"line":        line,
				"fingerprint": gossh.FingerprintSHA256(pub),
			})
			return
		}
		var req struct {
			Digest    []byte `json:"digest"`
			Algorithm string `json:"algorithm"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		alg := req.Algorithm
		if alg == "" {
			alg = gossh.KeyAlgoRSASHA512
		}
		sig, err := replacementSigner.(gossh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, req.Digest, alg)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"format": sig.Format, "blob": sig.Blob})
	}))
	t.Cleanup(srv.Close)
	client, err := sdkssh.NewREST(sdkssh.RESTOptions{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewREST: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	signer, err := client.Keys().Signer(context.Background(), sdkssh.GetKeyRequest{
		Scope: "user", Owner: "alice", Name: "sign",
	})
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	for _, alg := range []string{gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256} {
		sig, err := signer.(gossh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, []byte("message"), alg)
		if err == nil {
			t.Fatalf("%s: signature %q from the replacement key accepted as a success", alg, sig.Format)
		}
		var protocol *sdkssh.ProtocolError
		if !errors.As(err, &protocol) {
			t.Fatalf("%s: error = %v (%T), want *ProtocolError", alg, err, err)
		}
	}
}
