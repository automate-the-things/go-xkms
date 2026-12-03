// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package ssh_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// rsaPublicKeyLine returns an authorized_keys line for a fresh RSA key.
func rsaPublicKeyLine(t *testing.T) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pub, err := gossh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(pub)))
}

// requireAlgorithmMismatch signs with rsa-sha2-256 through a remote signer
// whose server answers with an ssh-rsa (SHA-1) signature: the signer must
// refuse it with *UnsupportedSignatureAlgorithmError, not hand it on.
func requireAlgorithmMismatch(t *testing.T, signer gossh.Signer) {
	t.Helper()
	algo, ok := signer.(gossh.AlgorithmSigner)
	if !ok {
		t.Fatalf("remote signer %T is not an AlgorithmSigner", signer)
	}
	sig, err := algo.SignWithAlgorithm(rand.Reader, []byte("digest"), gossh.KeyAlgoRSASHA256)
	var unsupported *sdkssh.UnsupportedSignatureAlgorithmError
	if !errors.As(err, &unsupported) {
		t.Fatalf("SignWithAlgorithm = (%+v, %v), want *UnsupportedSignatureAlgorithmError", sig, err)
	}
	if unsupported.Algorithm != gossh.KeyAlgoRSASHA256 {
		t.Fatalf("error algorithm = %q, want %q", unsupported.Algorithm, gossh.KeyAlgoRSASHA256)
	}
}

func TestRESTSigner_RefusesADifferentSignatureAlgorithm(t *testing.T) {
	line := rsaPublicKeyLine(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/xkms/v1/ssh/keys/user/a/n/public", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"algorithm":"ssh-rsa","line":"` + line + `"}`))
	})
	mux.HandleFunc("/xkms/v1/ssh/keys/user/a/n/sign", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"format":"ssh-rsa","blob":"c2ln"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := sdkssh.NewREST(sdkssh.RESTOptions{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewREST: %v", err)
	}
	defer func() { _ = client.Close() }()
	signer, err := client.Keys().Signer(context.Background(), sdkssh.GetKeyRequest{Scope: "user", Owner: "a", Name: "n"})
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	requireAlgorithmMismatch(t, signer)
}

func TestGRPCSigner_RefusesADifferentSignatureAlgorithm(t *testing.T) {
	fake := &fakeKeystore{
		pubResp:  &pb.SSHPublicKeyResponse{Algorithm: "ssh-rsa", Line: rsaPublicKeyLine(t)},
		signResp: &pb.SSHSignResponse{Format: gossh.KeyAlgoRSA, Blob: []byte("sig")},
	}
	client := newGRPCFixture(t, fake)
	signer, err := client.Keys().Signer(context.Background(), sdkssh.GetKeyRequest{Scope: "user", Owner: "a", Name: "n"})
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	requireAlgorithmMismatch(t, signer)
}

func TestMCPSigner_RefusesADifferentSignatureAlgorithm(t *testing.T) {
	srv := newFakeMCPServer(t)
	srv.ok("ssh.keys.export", map[string]interface{}{"line": rsaPublicKeyLine(t), "algorithm": "ssh-rsa"})
	srv.ok("ssh.keys.sign", map[string]interface{}{"format": gossh.KeyAlgoRSA, "blob": []byte("sig")})
	client := newMCPFixture(t, srv)
	signer, err := client.Keys().Signer(context.Background(), sdkssh.GetKeyRequest{Scope: "user", Owner: "a", Name: "n"})
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	requireAlgorithmMismatch(t, signer)
}
