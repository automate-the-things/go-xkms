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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/ssh/keys"
)

// phoneSign signs data as the phone does: its ES*, RS* and PS* algorithms are
// Android's SHA*withECDSA and SHA*withRSA signatures, which hash the data they
// are given, and EdDSA is Ed25519 over the data (xkey-android,
// docs/hardware-backed-keys/architecture.md).
func phoneSign(key crypto.Signer, algorithm string, data []byte) ([]byte, error) {
	h := phoneAlgorithmHashes[algorithm]
	if h == 0 {
		return key.Sign(rand.Reader, data, crypto.Hash(0))
	}
	hasher := h.New()
	hasher.Write(data)
	var opts crypto.SignerOpts = h
	if strings.HasPrefix(algorithm, "PS") {
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h}
	}
	return key.Sign(rand.Reader, hasher.Sum(nil), opts)
}

// newHashingPhone returns the phone signer of key and the list of the Data
// values its mock phone was sent.
func newHashingPhone(t *testing.T, key crypto.Signer, algorithm string) (*phoneSigner, *[][]byte) {
	t.Helper()
	sent := &[][]byte{}
	sender := &mockSender{
		sendFunc: func(_ context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			raw, err := json.Marshal(req.Params)
			if err != nil {
				return nil, err
			}
			var params pairingproto.LocalSignParams
			if err := json.Unmarshal(raw, &params); err != nil {
				return nil, err
			}
			*sent = append(*sent, params.Data)
			sig, err := phoneSign(key, params.Algorithm, params.Data)
			if err != nil {
				return nil, err
			}
			return mockSuccessResponse(pairingproto.LocalSignResult{Signature: sig, Algorithm: params.Algorithm}), nil
		},
	}
	return newPhoneSigner(newTestBackend(t, sender), "test-key", algorithm, key.Public()), sent
}

func testRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	return key
}

func testECKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	return key
}

// TestPhoneSigner_SignsWholeMessage checks, against a phone that hashes the
// data it is sent, that the whole message is sent and that the signature
// verifies with the standard library.
func TestPhoneSigner_SignsWholeMessage(t *testing.T) {
	rsaKey := testRSAKey(t)
	p256, p384 := testECKey(t, elliptic.P256()), testECKey(t, elliptic.P384())
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	mldsaKey, _ := mldsaTestKey(t, mldsa.MLDSA65())
	msg := []byte("the whole message, not its digest")
	d256, d384 := sha256.Sum256(msg), sha512.Sum384(msg)
	pss := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}

	cases := []struct {
		algorithm string
		key       crypto.Signer
		opts      crypto.SignerOpts
		verify    func(sig []byte) bool
	}{
		{"ES256", p256, crypto.SHA256, func(sig []byte) bool { return ecdsa.VerifyASN1(&p256.PublicKey, d256[:], sig) }},
		{"ES384", p384, crypto.SHA384, func(sig []byte) bool { return ecdsa.VerifyASN1(&p384.PublicKey, d384[:], sig) }},
		{"RS256", rsaKey, crypto.SHA256, func(sig []byte) bool {
			return rsa.VerifyPKCS1v15(&rsaKey.PublicKey, crypto.SHA256, d256[:], sig) == nil
		}},
		{"PS256", rsaKey, pss, func(sig []byte) bool {
			return rsa.VerifyPSS(&rsaKey.PublicKey, crypto.SHA256, d256[:], sig, pss) == nil
		}},
		{"EdDSA", edKey, crypto.Hash(0), func(sig []byte) bool {
			return ed25519.Verify(edKey.Public().(ed25519.PublicKey), msg, sig)
		}},
		{"ML-DSA-65", mldsaKey, crypto.Hash(0), func(sig []byte) bool {
			return mldsa.Verify(mldsaKey.PublicKey(), msg, sig, nil) == nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.algorithm, func(t *testing.T) {
			signer, sent := newHashingPhone(t, tc.key, tc.algorithm)
			sig, err := crypto.SignMessage(signer, rand.Reader, msg, tc.opts)
			if err != nil {
				t.Fatalf("SignMessage: %v", err)
			}
			if len(*sent) != 1 || !bytes.Equal((*sent)[0], msg) {
				t.Fatalf("sent %q, want the message once", *sent)
			}
			if !tc.verify(sig) {
				t.Fatal("signature does not verify")
			}
			if tc.opts.HashFunc() != 0 {
				return
			}
			// Sign of an Ed25519 or ML-DSA key takes the message as well.
			if sig, err = signer.Sign(rand.Reader, msg, tc.opts); err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if len(*sent) != 2 || !bytes.Equal((*sent)[1], msg) || !tc.verify(sig) {
				t.Fatal("Sign did not sign the message")
			}
		})
	}
}

// TestPhoneSigner_RefusesDigest checks that Sign, which is given a digest
// only, is refused with ErrDigestNotSupported before anything reaches the
// phone, and that an EdDSA key, whose Sign takes the message, refuses only a
// request that names a hash.
func TestPhoneSigner_RefusesDigest(t *testing.T) {
	rsaKey := testRSAKey(t)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	pss := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
	cases := []struct {
		name, algorithm string
		key             crypto.Signer
		opts            crypto.SignerOpts
	}{
		{"ES256", "ES256", testECKey(t, elliptic.P256()), crypto.SHA256},
		{"ES384", "ES384", testECKey(t, elliptic.P384()), crypto.SHA384},
		{"RS256", "RS256", rsaKey, crypto.SHA256},
		{"PS256", "PS256", rsaKey, pss},
		{"no hash named", "RS256", rsaKey, crypto.Hash(0)},
		{"no options", "RS256", rsaKey, nil},
		{"EdDSA with a hash", "EdDSA", edKey, crypto.SHA512},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signer, sent := newHashingPhone(t, tc.key, tc.algorithm)
			_, err := signer.Sign(rand.Reader, make([]byte, 32), tc.opts)
			if !errors.Is(err, ErrDigestNotSupported) || !errors.Is(err, backend.ErrInvalidAlgorithm) {
				t.Fatalf("err = %v, want ErrDigestNotSupported and backend.ErrInvalidAlgorithm", err)
			}
			if len(*sent) != 0 {
				t.Fatalf("a digest reached the phone: %x", *sent)
			}
		})
	}
}

// TestPhoneSigner_CertificateAndCSR checks that a certificate and a
// certificate request signed with a phone key verify.
func TestPhoneSigner_CertificateAndCSR(t *testing.T) {
	for _, tc := range []struct {
		algorithm string
		key       crypto.Signer
	}{
		{"ES256", testECKey(t, elliptic.P256())},
		{"RS256", testRSAKey(t)},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			signer, _ := newHashingPhone(t, tc.key, tc.algorithm)
			tmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "phone"},
				NotBefore:             time.Now().Add(-time.Minute),
				NotAfter:              time.Now().Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
			if err != nil {
				t.Fatalf("CreateCertificate: %v", err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatalf("ParseCertificate: %v", err)
			}
			if err := cert.CheckSignatureFrom(cert); err != nil {
				t.Fatalf("certificate signature: %v", err)
			}

			der, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: tmpl.Subject}, signer)
			if err != nil {
				t.Fatalf("CreateCertificateRequest: %v", err)
			}
			csr, err := x509.ParseCertificateRequest(der)
			if err != nil {
				t.Fatalf("ParseCertificateRequest: %v", err)
			}
			if err := csr.CheckSignature(); err != nil {
				t.Fatalf("request signature: %v", err)
			}
		})
	}
}

// phoneProvider resolves every SSH key to one phone signer.
type phoneProvider struct {
	keys.BackendProvider
	signer crypto.Signer
}

func (p phoneProvider) Signer(context.Context, string, string, keys.Algorithm) (crypto.Signer, error) {
	return p.signer, nil
}

// TestPhoneSigner_SSH checks that SSH signatures made with a phone key verify,
// and that an SSH algorithm over another hash than the key's is refused with
// nothing sent.
func TestPhoneSigner_SSH(t *testing.T) {
	data := []byte("ssh session data")
	for _, tc := range []struct {
		algorithm, ssh string
		key            crypto.Signer
	}{
		{"ES256", gossh.KeyAlgoECDSA256, testECKey(t, elliptic.P256())},
		{"RS256", gossh.KeyAlgoRSASHA256, testRSAKey(t)},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			signer, sent := newHashingPhone(t, tc.key, tc.algorithm)
			key := &keys.Key{BackendID: "phone", BackendKeyID: "test-key"}
			sshSigner, err := key.BackendSigner(context.Background(), phoneProvider{signer: signer})
			if err != nil {
				t.Fatalf("BackendSigner: %v", err)
			}
			as, ok := sshSigner.(gossh.AlgorithmSigner)
			if !ok {
				t.Fatal("the SSH signer takes no algorithm")
			}
			sig, err := as.SignWithAlgorithm(rand.Reader, data, tc.ssh)
			if err != nil {
				t.Fatalf("SignWithAlgorithm: %v", err)
			}
			if err := sshSigner.PublicKey().Verify(data, sig); err != nil {
				t.Fatalf("%s signature does not verify: %v", tc.ssh, err)
			}
			if tc.algorithm != "RS256" {
				return
			}
			*sent = nil
			if _, err := as.SignWithAlgorithm(rand.Reader, data, gossh.KeyAlgoRSASHA512); !errors.Is(err, backend.ErrInvalidAlgorithm) {
				t.Fatalf("rsa-sha2-512: err = %v, want backend.ErrInvalidAlgorithm", err)
			}
			if len(*sent) != 0 {
				t.Fatal("a refused hash reached the phone")
			}
		})
	}
}

// TestPhoneSigner_RefusesOtherOptions checks that the hash and the padding a
// caller asks for must be those of the phone key's algorithm: any other is
// refused with backend.ErrInvalidAlgorithm before a request reaches the phone.
func TestPhoneSigner_RefusesOtherOptions(t *testing.T) {
	key := testRSAKey(t)
	pss := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
	for _, tc := range []struct {
		name, algorithm string
		opts            crypto.SignerOpts
	}{
		{"RS256 key, SHA-512", "RS256", crypto.SHA512},
		{"RS256 key, no hash", "RS256", crypto.Hash(0)},
		{"RS256 key, no options", "RS256", nil},
		{"RS256 key, PSS", "RS256", pss},
		{"PS256 key, PKCS#1 v1.5", "PS256", crypto.SHA256},
		{"ES256 key, no hash", "ES256", crypto.Hash(0)},
		{"Ed25519 key, SHA-512", "EdDSA", crypto.SHA512},
		{"ML-DSA-65 key, SHA-512", "ML-DSA-65", crypto.SHA512},
		{"ML-DSA-65 key, context", "ML-DSA-65", &mldsa.Options{Context: "ctx"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, sent := newHashingPhone(t, key, tc.algorithm)
			if _, err := signer.SignMessage(rand.Reader, []byte("message"), tc.opts); !errors.Is(err, backend.ErrInvalidAlgorithm) {
				t.Fatalf("err = %v, want backend.ErrInvalidAlgorithm", err)
			}
			if len(*sent) != 0 {
				t.Fatal("a refused request reached the phone")
			}
		})
	}
}

// TestPhoneSigner_PSSSaltLength checks that a PSS request may name the salt
// length the phone uses, the length of the hash, or none, and that any other
// length is refused before a request reaches the phone.
func TestPhoneSigner_PSSSaltLength(t *testing.T) {
	key := testRSAKey(t)
	msg := []byte("message")
	digest := sha256.Sum256(msg)
	for _, tc := range []struct {
		name    string
		salt    int
		refused bool
	}{
		{"equals hash", rsa.PSSSaltLengthEqualsHash, false},
		{"length of the hash", crypto.SHA256.Size(), false},
		{"none named", rsa.PSSSaltLengthAuto, false},
		{"shorter", 20, true},
		{"longer", 64, true},
		{"largest that fits", key.Size() - 2 - crypto.SHA256.Size(), true},
		{"negative", -2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, sent := newHashingPhone(t, key, "PS256")
			sig, err := signer.SignMessage(rand.Reader, msg, &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: tc.salt})
			if tc.refused {
				if !errors.Is(err, backend.ErrInvalidAlgorithm) {
					t.Fatalf("err = %v, want backend.ErrInvalidAlgorithm", err)
				}
				if len(*sent) != 0 {
					t.Fatal("a refused request reached the phone")
				}
				return
			}
			if err != nil {
				t.Fatalf("SignMessage: %v", err)
			}
			opts := &rsa.PSSOptions{SaltLength: crypto.SHA256.Size()}
			if err := rsa.VerifyPSS(&key.PublicKey, crypto.SHA256, digest[:], sig, opts); err != nil {
				t.Fatalf("signature does not verify with a salt as long as the hash: %v", err)
			}
		})
	}
}
