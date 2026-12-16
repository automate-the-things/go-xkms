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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	gossh "golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/internal/sshwire"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// remoteRefusalAlgorithm passes the public-key check for an RSA key, in FIPS
// mode and under the default weak-hash policy alike, but is refused by a
// simulated backend that signs with SHA-256 only, so the round trip reaches
// the wire in every mode.
const remoteRefusalAlgorithm = gossh.KeyAlgoRSASHA512

// rsaKeyLine returns an RSA public key in authorized_keys form.
func rsaKeyLine(t *testing.T) (string, gossh.PublicKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pub, err := gossh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return strings.TrimRight(string(gossh.MarshalAuthorizedKey(pub)), "\n"), pub
}

// backendRefusal is the error SignWithAlgorithm returns on the server when
// the key's backend refuses remoteRefusalAlgorithm.
func backendRefusal(t *testing.T) *sdkssh.UnsupportedSignatureAlgorithmError {
	t.Helper()
	signer := newRefusingSigner(t, &sdkssh.UnsupportedSignatureAlgorithmError{
		Algorithm: remoteRefusalAlgorithm, KeyType: gossh.KeyAlgoRSA,
	})
	if err := sdkssh.CheckSignatureAlgorithm(signer.PublicKey(), remoteRefusalAlgorithm); err != nil {
		t.Fatalf("CheckSignatureAlgorithm(%s) = %v, want nil", remoteRefusalAlgorithm, err)
	}
	_, err := sdkssh.SignWithAlgorithm(signer, rand.Reader, []byte("data"), remoteRefusalAlgorithm)
	var refusal *sdkssh.UnsupportedSignatureAlgorithmError
	if !errors.As(err, &refusal) {
		t.Fatalf("SignWithAlgorithm error = %v (%T), want *UnsupportedSignatureAlgorithmError", err, err)
	}
	return refusal
}

// signRemote signs with remoteRefusalAlgorithm through a remote signer.
func signRemote(t *testing.T, client sdkssh.Client) error {
	t.Helper()
	signer, err := client.Keys().Signer(context.Background(), sdkssh.GetKeyRequest{
		Scope: "user", Owner: "alice", Name: "sign",
	})
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	as, ok := signer.(gossh.AlgorithmSigner)
	if !ok {
		t.Fatalf("remote signer %T is not an AlgorithmSigner", signer)
	}
	_, err = as.SignWithAlgorithm(rand.Reader, []byte("digest"), remoteRefusalAlgorithm)
	if err == nil {
		t.Fatal("SignWithAlgorithm succeeded, want an error")
	}
	return err
}

func assertRemoteRefusal(t *testing.T, err error) {
	t.Helper()
	var refusal *sdkssh.UnsupportedSignatureAlgorithmError
	if !errors.As(err, &refusal) {
		t.Fatalf("error = %v (%T), want *UnsupportedSignatureAlgorithmError", err, err)
	}
	if refusal.Algorithm != remoteRefusalAlgorithm || refusal.KeyType != gossh.KeyAlgoRSA {
		t.Fatalf("refusal = {%q, %q}, want {%q, %q}", refusal.Algorithm, refusal.KeyType, remoteRefusalAlgorithm, gossh.KeyAlgoRSA)
	}
}

func assertPlainInvalidRequest(t *testing.T, err error) {
	t.Helper()
	var invalid *sdkssh.InvalidRequestError
	if !errors.As(err, &invalid) {
		t.Fatalf("error = %v (%T), want *InvalidRequestError", err, err)
	}
	var refusal *sdkssh.UnsupportedSignatureAlgorithmError
	if errors.As(err, &refusal) {
		t.Fatalf("error = %v, want no typed refusal for a plain invalid request", err)
	}
}

func TestRESTSigner_BackendAlgorithmRefusalIsTyped(t *testing.T) {
	line, pub := rsaKeyLine(t)
	refusal := backendRefusal(t)
	var plain bool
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
		if !strings.HasSuffix(r.URL.Path, "/sign") {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		if plain {
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "digest is required"})
			return
		}
		// The envelope the server's writeSSHError sends for the refusal.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":     refusal.Error(),
			"code":      "unsupported_signature_algorithm",
			"algorithm": refusal.Algorithm,
			"key_type":  refusal.KeyType,
		})
	}))
	t.Cleanup(srv.Close)
	client, err := sdkssh.NewREST(sdkssh.RESTOptions{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewREST: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	assertRemoteRefusal(t, signRemote(t, client))
	plain = true
	assertPlainInvalidRequest(t, signRemote(t, client))
}

func TestGRPCSigner_BackendAlgorithmRefusalIsTyped(t *testing.T) {
	line, _ := rsaKeyLine(t)
	refusal := backendRefusal(t)
	fake := &fakeKeystore{pubResp: &pb.SSHPublicKeyResponse{Line: line}}
	client := newGRPCFixture(t, fake)
	signer, err := client.Keys().Signer(context.Background(), sdkssh.GetKeyRequest{
		Scope: "user", Owner: "alice", Name: "sign",
	})
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	as := signer.(gossh.AlgorithmSigner)

	// The status the server's sshStatus sends for the refusal.
	st, err := status.New(sdkssh.GRPCCodeForError(refusal), refusal.Error()).
		WithDetails(sshwire.RefusalErrorInfo(refusal.Algorithm, refusal.KeyType))
	if err != nil {
		t.Fatalf("WithDetails: %v", err)
	}
	fake.err = st.Err()
	_, err = as.SignWithAlgorithm(rand.Reader, []byte("digest"), remoteRefusalAlgorithm)
	assertRemoteRefusal(t, err)

	fake.err = status.Error(codes.InvalidArgument, "digest is required")
	_, err = as.SignWithAlgorithm(rand.Reader, []byte("digest"), remoteRefusalAlgorithm)
	assertPlainInvalidRequest(t, err)
}

func TestMCPSigner_BackendAlgorithmRefusalIsTyped(t *testing.T) {
	line, pub := rsaKeyLine(t)
	refusal := backendRefusal(t)
	var plain bool
	srv := newFakeMCPServer(t)
	srv.handle("ssh.keys.export", func(json.RawMessage) (interface{}, string, qrdbsdk.MCPCode) {
		return map[string]any{
			"algorithm":   "rsa",
			"line":        line,
			"fingerprint": gossh.FingerprintSHA256(pub),
		}, "", qrdbsdk.MCPCodeOK
	})
	srv.handle("ssh.keys.sign", func(json.RawMessage) (interface{}, string, qrdbsdk.MCPCode) {
		if plain {
			return nil, "digest is required", qrdbsdk.MCPCodeInvalidArgument
		}
		// The coded tool result the server's mapSSHError produces.
		return nil, refusal.Error(), qrdbsdk.MCPCodeInvalidArgument
	})
	client := newMCPFixture(t, srv)

	assertRemoteRefusal(t, signRemote(t, client))
	plain = true
	assertPlainInvalidRequest(t, signRemote(t, client))
}
