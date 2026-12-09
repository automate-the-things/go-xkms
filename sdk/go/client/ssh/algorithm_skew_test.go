// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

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

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// skewRSAKey returns an RSA public key and its authorized_keys line.
func skewRSAKey(t *testing.T) (gossh.PublicKey, string, *gossh.Signature) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa: %v", err)
	}
	signer, err := gossh.NewSignerFromSigner(priv)
	if err != nil {
		t.Fatalf("NewSignerFromSigner: %v", err)
	}
	// The server's default: ssh-rsa over the test message "data".
	sig, err := signer.(gossh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, []byte("data"), gossh.KeyAlgoRSA)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	pub := signer.PublicKey()
	return pub, strings.TrimSpace(string(gossh.MarshalAuthorizedKey(pub))), sig
}

// algorithmIgnoringSigners builds one signer per transport, each backed by a
// fake server that ignores the requested algorithm and answers ssh-rsa.
func algorithmIgnoringSigners(t *testing.T) map[string]gossh.Signer {
	t.Helper()
	pub, line, sig := skewRSAKey(t)
	ref := sdkssh.GetKeyRequest{Scope: "user", Owner: "a", Name: "n"}
	ctx := context.Background()
	out := map[string]gossh.Signer{}

	mux := http.NewServeMux()
	mux.HandleFunc("/xkms/v1/ssh/keys/user/a/n/public", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"algorithm": pub.Type(), "line": line})
	})
	mux.HandleFunc("/xkms/v1/ssh/keys/user/a/n/sign", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"format": sig.Format, "blob": sig.Blob})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	rc, err := sdkssh.NewREST(sdkssh.RESTOptions{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewREST: %v", err)
	}
	t.Cleanup(func() { _ = rc.Close() })

	gc := newGRPCFixture(t, &fakeKeystore{
		pubResp:  &pb.SSHPublicKeyResponse{Algorithm: pub.Type(), Line: line},
		signResp: &pb.SSHSignResponse{Format: sig.Format, Blob: sig.Blob},
	})

	ms := newFakeMCPServer(t)
	ms.ok("ssh.keys.export", map[string]interface{}{"line": line, "algorithm": pub.Type()})
	ms.ok("ssh.keys.sign", map[string]interface{}{"format": sig.Format, "blob": sig.Blob})
	mc := newMCPFixture(t, ms)

	for name, c := range map[string]sdkssh.Client{"rest": rc, "grpc": gc, "mcp": mc} {
		s, err := c.Keys().Signer(ctx, ref)
		if err != nil {
			t.Fatalf("%s Signer: %v", name, err)
		}
		out[name] = s
	}
	return out
}

func TestRemoteSigners_RefuseSignatureOfOtherAlgorithm(t *testing.T) {
	for transport, signer := range algorithmIgnoringSigners(t) {
		t.Run(transport, func(t *testing.T) {
			algSigner, ok := signer.(gossh.AlgorithmSigner)
			if !ok {
				t.Fatalf("%T does not implement ssh.AlgorithmSigner", signer)
			}
			for _, alg := range []string{gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSASHA512} {
				sig, err := algSigner.SignWithAlgorithm(rand.Reader, []byte("data"), alg)
				if sig != nil {
					t.Errorf("%s: returned a signature with format %q", alg, sig.Format)
				}
				var unsupported *sdkssh.UnsupportedSignatureAlgorithmError
				if !errors.As(err, &unsupported) {
					t.Fatalf("%s: expected *UnsupportedSignatureAlgorithmError, got %T: %v", alg, err, err)
				}
				if unsupported.Algorithm != alg {
					t.Errorf("error algorithm = %q, want %q", unsupported.Algorithm, alg)
				}
			}
		})
	}
}

func TestRemoteSigners_EmptyAlgorithmKeepsServerDefault(t *testing.T) {
	for transport, signer := range algorithmIgnoringSigners(t) {
		t.Run(transport, func(t *testing.T) {
			algSigner := signer.(gossh.AlgorithmSigner)
			for name, sign := range map[string]func() (*gossh.Signature, error){
				"Sign":                    func() (*gossh.Signature, error) { return signer.Sign(rand.Reader, []byte("data")) },
				"SignWithAlgorithm empty": func() (*gossh.Signature, error) { return algSigner.SignWithAlgorithm(rand.Reader, []byte("data"), "") },
			} {
				sig, err := sign()
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if sig.Format != gossh.KeyAlgoRSA {
					t.Errorf("%s: format = %q, want %q", name, sig.Format, gossh.KeyAlgoRSA)
				}
			}
		})
	}
}
