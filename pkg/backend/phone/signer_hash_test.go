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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/ssh/keys"
)

// TestPhoneSigner_SSHSendsMessage drives an ECDSA phone key through the SSH
// backend signer with a mock that behaves as the phone app does (it hashes
// the data it receives), and verifies the SSH signature against the key: a
// signer that sent a digest would be hashed twice and fail to verify.
func TestPhoneSigner_SSHSendsMessage(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	var received [][]byte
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
			received = append(received, params.Data)
			h := sha256.Sum256(params.Data)
			sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
			if err != nil {
				return nil, err
			}
			return mockSuccessResponse(pairingproto.LocalSignResult{Signature: sig, Algorithm: params.Algorithm}), nil
		},
	}
	b := newTestBackend(t, sender)
	signer := newPhoneSigner(b, "test-key", "ES256", &key.PublicKey)

	sshSigner, err := keys.NewBackendSSHSigner(signer)
	if err != nil {
		t.Fatalf("NewBackendSSHSigner: %v", err)
	}
	data := []byte("ssh session data")
	sig, err := sshSigner.Sign(rand.Reader, data)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(received) != 1 || string(received[0]) != string(data) {
		t.Fatalf("phone received %q, want the message %q", received, data)
	}
	if err := sshSigner.PublicKey().Verify(data, sig); err != nil {
		t.Fatalf("ecdsa-sha2-nistp256 signature does not verify: %v", err)
	}
}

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
			// The phone app hashes the data it receives with the key's
			// algorithm hash (SHA256withRSA for RS256) before it signs.
			h := sha256.Sum256(params.Data)
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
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

	sshSigner, err := keys.NewBackendSSHSigner(signer)
	if err != nil {
		t.Fatalf("NewBackendSSHSigner: %v", err)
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

// TestPhoneSigner_RefusesOtherPadding checks that the padding a caller asks
// for (*rsa.PSSOptions or PKCS#1 v1.5) must match the phone key's
// algorithm: a PS256 key refuses a PKCS#1 v1.5 SHA-256 request and an RS256
// key refuses a PSS SHA-256 request, both with backend.ErrInvalidAlgorithm
// and before any request reaches the phone.
func TestPhoneSigner_RefusesOtherPadding(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	var sent []string
	sender := &mockSender{
		sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			sent = append(sent, "request")
			raw, err := json.Marshal(req.Params)
			if err != nil {
				return nil, err
			}
			var params pairingproto.LocalSignParams
			if err := json.Unmarshal(raw, &params); err != nil {
				return nil, err
			}
			return mockSuccessResponse(pairingproto.LocalSignResult{Signature: []byte("sig"), Algorithm: params.Algorithm}), nil
		},
	}
	b := newTestBackend(t, sender)
	digest := make([]byte, 32)
	pss := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}

	cases := []struct {
		name      string
		algorithm string
		opts      crypto.SignerOpts
		refused   bool
	}{
		{name: "PS256 key, PKCS#1 v1.5 request", algorithm: "PS256", opts: crypto.SHA256, refused: true},
		{name: "RS256 key, PSS request", algorithm: "RS256", opts: pss, refused: true},
		{name: "PS256 key, PSS request", algorithm: "PS256", opts: pss},
		{name: "RS256 key, PKCS#1 v1.5 request", algorithm: "RS256", opts: crypto.SHA256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sent = nil
			signer := newPhoneSigner(b, "test-key", tc.algorithm, &key.PublicKey)
			_, err := signer.Sign(rand.Reader, digest, tc.opts)
			if !tc.refused {
				if err != nil {
					t.Fatalf("matching padding: %v", err)
				}
				return
			}
			if !errors.Is(err, backend.ErrInvalidAlgorithm) {
				t.Fatalf("err = %v, want backend.ErrInvalidAlgorithm", err)
			}
			if len(sent) != 0 {
				t.Fatalf("a refused padding reached the phone (%d requests)", len(sent))
			}
		})
	}
}
