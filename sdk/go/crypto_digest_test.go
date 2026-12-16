// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package xkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// serverLikeSign signs req the way the service does: Data is hashed with
// Hash unless DataIsDigest is set, so a client that sends a digest without
// DataIsDigest gets a signature over the digest's digest.
func serverLikeSign(t *testing.T, priv crypto.Signer, req *transport.SignRequest) []byte {
	t.Helper()
	data := req.Data
	opts := crypto.SignerOpts(crypto.Hash(0))
	if req.Hash != "" {
		opts = crypto.SHA256
		if !req.DataIsDigest {
			sum := sha256.Sum256(data)
			data = sum[:]
		}
	}
	sig, err := priv.Sign(rand.Reader, data, opts)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return sig
}

func publicPEM(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func signerOver(t *testing.T, priv crypto.Signer, seen **transport.SignRequest) *XKMSSigner {
	t.Helper()
	pubPEM := publicPEM(t, priv.Public())
	client := &mockCryptoClient{
		getKeyFn: func(context.Context, string, string) (*transport.GetKeyResponse, error) {
			return &transport.GetKeyResponse{PublicKeyPEM: pubPEM}, nil
		},
		signFn: func(_ context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
			*seen = req
			return &transport.SignResponse{Signature: serverLikeSign(t, priv, req)}, nil
		},
	}
	signer, err := NewXKMSSigner(client, "hsm", "k")
	if err != nil {
		t.Fatalf("NewXKMSSigner: %v", err)
	}
	return signer
}

// TestXKMSSigner_PrehashedDigestSignedOnce proves an RSA or ECDSA digest is
// sent with DataIsDigest, so the service signs it once and the signature
// verifies over the digest the caller passed.
func TestXKMSSigner_PrehashedDigestSignedOnce(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("dsse signing input"))
	for name, tc := range map[string]struct {
		priv   crypto.Signer
		verify func(sig []byte) bool
	}{
		"ecdsa": {ecKey, func(sig []byte) bool { return ecdsa.VerifyASN1(&ecKey.PublicKey, digest[:], sig) }},
		"rsa": {rsaKey, func(sig []byte) bool {
			return rsa.VerifyPKCS1v15(&rsaKey.PublicKey, crypto.SHA256, digest[:], sig) == nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			var seen *transport.SignRequest
			sig, err := signerOver(t, tc.priv, &seen).Sign(nil, digest[:], crypto.SHA256)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if !seen.DataIsDigest || seen.Hash != "SHA-256" {
				t.Fatalf("request DataIsDigest=%v Hash=%q, want true SHA-256", seen.DataIsDigest, seen.Hash)
			}
			if !tc.verify(sig) {
				t.Fatal("signature does not verify over the caller's digest")
			}
		})
	}
}

// TestXKMSSigner_Ed25519SignsMessage proves pure Ed25519 still sends the
// message itself, with no hash and no DataIsDigest.
func TestXKMSSigner_Ed25519SignsMessage(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("dsse signing input")
	var seen *transport.SignRequest
	sig, err := signerOver(t, edKey, &seen).Sign(nil, msg, crypto.Hash(0))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if seen.DataIsDigest || seen.Hash != "" {
		t.Fatalf("request DataIsDigest=%v Hash=%q, want false and empty", seen.DataIsDigest, seen.Hash)
	}
	if !ed25519.Verify(edKey.Public().(ed25519.PublicKey), msg, sig) {
		t.Fatal("Ed25519 signature does not verify over the message")
	}
}

// TestXKMSSigner_RefusesWrongLengthDigest proves an RSA or ECDSA digest
// whose length is not opts.HashFunc().Size() is refused before any request
// reaches the service, so it is never signed as a digest it is not.
func TestXKMSSigner_RefusesWrongLengthDigest(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	short := sha256.Sum224([]byte("dsse signing input"))
	for name, priv := range map[string]crypto.Signer{"ecdsa": ecKey, "rsa": rsaKey} {
		t.Run(name, func(t *testing.T) {
			var seen *transport.SignRequest
			_, err := signerOver(t, priv, &seen).Sign(nil, short[:], crypto.SHA256)
			var signErr *ErrSignerSign
			if !errors.As(err, &signErr) || !errors.Is(err, errDigestLength) {
				t.Fatalf("Sign(28-byte digest, SHA256) error = %v, want ErrSignerSign wrapping errDigestLength", err)
			}
			if seen != nil {
				t.Fatal("a wrong-length digest reached the service")
			}
		})
	}
}
