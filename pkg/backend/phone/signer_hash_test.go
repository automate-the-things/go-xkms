// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package phone

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
)

// TestPhoneSigner_RefusesOtherHash checks that a phone key bound to one
// signature algorithm (RS256) signs a digest of its own hash and refuses a
// digest of another hash with backend.ErrInvalidAlgorithm before any request
// reaches the phone, through the SSH signer bridge as well.
func TestPhoneSigner_RefusesOtherHash(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	var sent []string
	sender := &mockSender{
		sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			raw, err := json.Marshal(req.Params)
			if err != nil {
				return nil, err
			}
			var params pairingproto.LocalSignParams
			if err := json.Unmarshal(raw, &params); err != nil {
				return nil, err
			}
			sent = append(sent, params.Algorithm)
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, params.Data)
			if err != nil {
				return nil, err
			}
			return mockSuccessResponse(pairingproto.LocalSignResult{Signature: sig, Algorithm: params.Algorithm}), nil
		},
	}
	b := newTestBackend(t, sender)
	signer := newPhoneSigner(b, "test-key", "RS256", &key.PublicKey)

	digest := make([]byte, 32)
	if _, err := signer.Sign(rand.Reader, digest, crypto.SHA256); err != nil {
		t.Fatalf("SHA-256 digest: %v", err)
	}
	if len(sent) != 1 || sent[0] != "RS256" {
		t.Fatalf("sent algorithms = %v, want [RS256]", sent)
	}

	sent = nil
	if _, err := signer.Sign(rand.Reader, make([]byte, 64), crypto.SHA512); !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Fatalf("SHA-512 digest: err = %v, want backend.ErrInvalidAlgorithm", err)
	}

	sshSigner, err := gossh.NewSignerFromSigner(signer)
	if err != nil {
		t.Fatalf("NewSignerFromSigner: %v", err)
	}
	as := sshSigner.(gossh.AlgorithmSigner)
	data := []byte("ssh session data")
	if _, err := as.SignWithAlgorithm(rand.Reader, data, gossh.KeyAlgoRSASHA512); !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Fatalf("rsa-sha2-512: err = %v, want backend.ErrInvalidAlgorithm", err)
	}
	if len(sent) != 0 {
		t.Fatalf("a refused hash reached the phone: %v", sent)
	}
	sig, err := as.SignWithAlgorithm(rand.Reader, data, gossh.KeyAlgoRSASHA256)
	if err != nil {
		t.Fatalf("rsa-sha2-256: %v", err)
	}
	if err := sshSigner.PublicKey().Verify(data, sig); err != nil {
		t.Fatalf("rsa-sha2-256 signature does not verify: %v", err)
	}
}
