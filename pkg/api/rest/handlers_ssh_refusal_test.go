package rest

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"

	"github.com/jeremyhahn/go-xkms/internal/sshwire"
)

// A signature-algorithm refusal keeps HTTP 400 and carries the
// machine-readable code the REST client rebuilds the typed error from.
func TestWriteSSHError_AlgorithmRefusalCarriesCode(t *testing.T) {
	refusal := &sdkssh.UnsupportedSignatureAlgorithmError{
		Algorithm: gossh.KeyAlgoRSA, KeyType: gossh.KeyAlgoRSA,
		Err: errors.New("backend refuses SHA-1"),
	}
	rec := httptest.NewRecorder()
	writeSSHError(rec, refusal)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	var env sshErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Code != sshwire.UnsupportedSignatureAlgorithmCode || env.Algorithm != refusal.Algorithm || env.KeyType != refusal.KeyType {
		t.Fatalf("envelope = {%q, %q, %q}, want {%q, %q, %q}", env.Code, env.Algorithm, env.KeyType,
			sshwire.UnsupportedSignatureAlgorithmCode, refusal.Algorithm, refusal.KeyType)
	}

	rec = httptest.NewRecorder()
	writeSSHError(rec, &SSHBadBodyError{Err: errors.New("bad json")})
	env = sshErrorEnvelope{}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Code != "" {
		t.Fatalf("plain bad request code = %q, want none", env.Code)
	}
}
