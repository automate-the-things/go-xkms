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
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
)

// TestPhoneSigner_RefusesOtherHash checks that a phone key bound to one
// signature algorithm (RS256) signs a message under its own hash and refuses
// another hash with backend.ErrInvalidAlgorithm before any request reaches
// the phone. A digest is refused the same way, of its own hash as well, and
// so is every request of the SSH signer bridge, which hashes the data itself.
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
			// The phone (SHA256withRSA) hashes the bytes it receives.
			digest := sha256.Sum256(params.Data)
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if err != nil {
				return nil, err
			}
			return mockSuccessResponse(pairingproto.LocalSignResult{Signature: sig, Algorithm: params.Algorithm}), nil
		},
	}
	b := newTestBackend(t, sender)
	signer := newPhoneSigner(b, "test-key", "RS256", &key.PublicKey)

	data := []byte("ssh session data")
	digest := sha256.Sum256(data)
	sig, err := signer.SignMessage(rand.Reader, data, crypto.SHA256)
	if err != nil {
		t.Fatalf("SHA-256 message: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("SHA-256 signature does not verify: %v", err)
	}
	if len(sent) != 1 || sent[0] != "RS256" {
		t.Fatalf("sent algorithms = %v, want [RS256]", sent)
	}

	sent = nil
	if _, err := signer.Sign(rand.Reader, make([]byte, 64), crypto.SHA512); !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Fatalf("SHA-512 digest: err = %v, want backend.ErrInvalidAlgorithm", err)
	}
	if _, err := signer.SignMessage(rand.Reader, data, crypto.SHA512); !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Fatalf("SHA-512 message: err = %v, want backend.ErrInvalidAlgorithm", err)
	}
	if _, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256); !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Fatalf("SHA-256 digest: err = %v, want backend.ErrInvalidAlgorithm", err)
	}

	sshSigner, err := gossh.NewSignerFromSigner(signer)
	if err != nil {
		t.Fatalf("NewSignerFromSigner: %v", err)
	}
	as := sshSigner.(gossh.AlgorithmSigner)
	if _, err := as.SignWithAlgorithm(rand.Reader, data, gossh.KeyAlgoRSASHA512); !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Fatalf("rsa-sha2-512: err = %v, want backend.ErrInvalidAlgorithm", err)
	}
	if _, err := as.SignWithAlgorithm(rand.Reader, data, gossh.KeyAlgoRSASHA256); !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Fatalf("rsa-sha2-256: err = %v, want backend.ErrInvalidAlgorithm", err)
	}
	if len(sent) != 0 {
		t.Fatalf("a refused hash reached the phone: %v", sent)
	}
	// The signature the phone made over the message is a valid SSH signature.
	if err := sshSigner.PublicKey().Verify(data, &gossh.Signature{Format: gossh.KeyAlgoRSASHA256, Blob: sig}); err != nil {
		t.Fatalf("rsa-sha2-256 signature does not verify: %v", err)
	}
}

// TestPhoneSigner_RefusesUnfitInput checks each request SignMessage and Sign
// cannot pass on as the phone would sign it: a hashing key needs its hash
// named, an Ed25519 key takes none, and neither signs a digest. Nothing is
// sent for a refused request.
func TestPhoneSigner_RefusesUnfitInput(t *testing.T) {
	var sent [][]byte
	b := newTestBackend(t, &mockSender{
		sendFunc: func(_ context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			params := req.Params.(pairingproto.LocalSignParams)
			sent = append(sent, params.Data)
			return mockSuccessResponse(pairingproto.LocalSignResult{Signature: []byte("sig"), Algorithm: params.Algorithm}), nil
		},
	})
	input := make([]byte, 32)
	message := func(s *phoneSigner, opts crypto.SignerOpts) error {
		_, err := s.SignMessage(rand.Reader, input, opts)
		return err
	}
	digest := func(s *phoneSigner, opts crypto.SignerOpts) error {
		_, err := s.Sign(rand.Reader, input, opts)
		return err
	}

	cases := []struct {
		name      string
		algorithm string
		sign      func(*phoneSigner, crypto.SignerOpts) error
		opts      crypto.SignerOpts
		refused   bool
	}{
		{"ES256 message, no hash", "ES256", message, crypto.Hash(0), true},
		{"ES256 message, nil options", "ES256", message, nil, true},
		{"Ed25519 message, SHA-512", "EdDSA", message, crypto.SHA512, true},
		{"Ed25519 message", "EdDSA", message, crypto.Hash(0), false},
		{"ES256 digest", "ES256", digest, crypto.SHA256, true},
		{"RS256 digest", "RS256", digest, crypto.SHA256, true},
		{"RS256 digest, no hash", "RS256", digest, crypto.Hash(0), true},
		{"PS256 digest", "PS256", digest, &rsa.PSSOptions{Hash: crypto.SHA256}, true},
		{"Ed25519 digest", "EdDSA", digest, crypto.SHA512, true},
		{"Ed25519 message through Sign", "EdDSA", digest, crypto.Hash(0), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sent = nil
			err := tc.sign(newPhoneSigner(b, "test-key", tc.algorithm, nil), tc.opts)
			if !tc.refused {
				if err != nil || len(sent) != 1 || !bytes.Equal(sent[0], input) {
					t.Fatalf("err = %v, sent = %x, want the message sent once", err, sent)
				}
				return
			}
			if !errors.Is(err, backend.ErrInvalidAlgorithm) {
				t.Fatalf("err = %v, want backend.ErrInvalidAlgorithm", err)
			}
			if len(sent) != 0 {
				t.Fatalf("a refused request reached the phone: %x", sent)
			}
		})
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
	message := []byte("message")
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
			_, err := signer.SignMessage(rand.Reader, message, tc.opts)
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
