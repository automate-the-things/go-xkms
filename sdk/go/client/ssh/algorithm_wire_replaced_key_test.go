package ssh_test

import (
	"encoding/json"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	gossh "golang.org/x/crypto/ssh"

	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// A signer created for an RSA key whose name now holds an Ed25519 key gets
// the server's refusal over MCP as the typed error, with the key type the
// server reported rather than the one the signer was created for.
func TestMCPSigner_RefusalOfReplacedKeyIsTyped(t *testing.T) {
	line, pub := rsaKeyLine(t)
	refusal := &sdkssh.UnsupportedSignatureAlgorithmError{
		Algorithm: remoteRefusalAlgorithm, KeyType: gossh.KeyAlgoED25519,
	}
	srv := newFakeMCPServer(t)
	srv.handle("ssh.keys.export", func(json.RawMessage) (interface{}, string, qrdbsdk.MCPCode) {
		return map[string]any{
			"algorithm":   "rsa",
			"line":        line,
			"fingerprint": gossh.FingerprintSHA256(pub),
		}, "", qrdbsdk.MCPCodeOK
	})
	srv.handle("ssh.keys.sign", func(json.RawMessage) (interface{}, string, qrdbsdk.MCPCode) {
		// The coded tool result the server's mapSSHError produces.
		return nil, refusal.Error(), qrdbsdk.MCPCodeInvalidArgument
	})
	client := newMCPFixture(t, srv)

	err := signRemote(t, client)
	var got *sdkssh.UnsupportedSignatureAlgorithmError
	if !errors.As(err, &got) {
		t.Fatalf("error = %v (%T), want *UnsupportedSignatureAlgorithmError", err, err)
	}
	if got.Algorithm != remoteRefusalAlgorithm || got.KeyType != gossh.KeyAlgoED25519 {
		t.Fatalf("refusal = {%q, %q}, want {%q, %q}", got.Algorithm, got.KeyType, remoteRefusalAlgorithm, gossh.KeyAlgoED25519)
	}
}
