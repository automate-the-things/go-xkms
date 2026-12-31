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

//go:build gcpkms

package gcpkms

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"sync"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSigner_RefusesHashOtherThanKeyVersion checks that a signer for a key
// version whose algorithm fixes SHA-256 (RSA_SIGN_PKCS1_2048_SHA256) signs a
// SHA-256 digest and refuses a SHA-512 digest (rsa-sha2-512 through the SSH
// signer bridge) with backend.ErrInvalidAlgorithm before any AsymmetricSign
// request is sent.
func TestSigner_RefusesHashOtherThanKeyVersion(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	var mu sync.Mutex
	signCalls := 0
	mockClient := &MockKMSClient{
		GetCryptoKeyFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
			return &kmspb.CryptoKey{
				Name:    req.Name,
				Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
				Primary: &kmspb.CryptoKeyVersion{
					Name:      req.Name + "/cryptoKeyVersions/1",
					State:     kmspb.CryptoKeyVersion_ENABLED,
					Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
				},
			}, nil
		},
		GetPublicKeyFunc: func(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...interface{}) (*kmspb.PublicKey, error) {
			return &kmspb.PublicKey{Pem: pubPEM, Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256}, nil
		},
		AsymmetricSignFunc: func(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
			mu.Lock()
			signCalls++
			mu.Unlock()
			d := req.GetDigest().GetSha256()
			if d == nil {
				return nil, errors.New("key version accepts SHA-256 digests only")
			}
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d)
			if err != nil {
				return nil, err
			}
			return &kmspb.AsymmetricSignResponse{Signature: sig}, nil
		},
	}
	b, err := NewBackendWithClient(&Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, mockClient)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := b.Signer(context.Background(), &types.KeyAttributes{CN: "ssh-rsa-hash", KeyAlgorithm: x509.RSA})
	if err != nil {
		t.Fatal(err)
	}
	sshSigner, err := gossh.NewSignerFromSigner(cs)
	if err != nil {
		t.Fatal(err)
	}
	as := sshSigner.(gossh.AlgorithmSigner)
	data := []byte("ssh session data")

	sig, err := as.SignWithAlgorithm(rand.Reader, data, gossh.KeyAlgoRSASHA256)
	if err != nil {
		t.Fatalf("rsa-sha2-256: %v", err)
	}
	if err := sshSigner.PublicKey().Verify(data, sig); err != nil {
		t.Fatalf("rsa-sha2-256 signature does not verify: %v", err)
	}

	mu.Lock()
	signCalls = 0
	mu.Unlock()
	if _, err := as.SignWithAlgorithm(rand.Reader, data, gossh.KeyAlgoRSASHA512); !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Fatalf("rsa-sha2-512: err = %v, want backend.ErrInvalidAlgorithm", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if signCalls != 0 {
		t.Fatalf("a refused hash reached GCP KMS (%d AsymmetricSign calls)", signCalls)
	}
}

// TestSigner_RefusesPaddingOtherThanKeyVersion checks that a signer for an
// RSA_SIGN_PSS_2048_SHA256 key version refuses a PKCS#1 v1.5 request
// (rsa-sha2-256 through the SSH signer bridge) with
// backend.ErrInvalidAlgorithm before any AsymmetricSign request is sent,
// although the hash matches, and still signs a PSS SHA-256 request.
func TestSigner_RefusesPaddingOtherThanKeyVersion(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	const alg = kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256

	var mu sync.Mutex
	signCalls := 0
	mockClient := &MockKMSClient{
		GetCryptoKeyFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
			return &kmspb.CryptoKey{
				Name:    req.Name,
				Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
				Primary: &kmspb.CryptoKeyVersion{
					Name:      req.Name + "/cryptoKeyVersions/1",
					State:     kmspb.CryptoKeyVersion_ENABLED,
					Algorithm: alg,
				},
			}, nil
		},
		GetPublicKeyFunc: func(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...interface{}) (*kmspb.PublicKey, error) {
			return &kmspb.PublicKey{Pem: pubPEM, Algorithm: alg}, nil
		},
		AsymmetricSignFunc: func(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
			mu.Lock()
			signCalls++
			mu.Unlock()
			d := req.GetDigest().GetSha256()
			if d == nil {
				return nil, errors.New("key version accepts SHA-256 digests only")
			}
			sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, d, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
			if err != nil {
				return nil, err
			}
			return &kmspb.AsymmetricSignResponse{Signature: sig}, nil
		},
	}
	b, err := NewBackendWithClient(&Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, mockClient)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := b.Signer(context.Background(), &types.KeyAttributes{CN: "ssh-rsa-pss", KeyAlgorithm: x509.RSA})
	if err != nil {
		t.Fatal(err)
	}
	sshSigner, err := gossh.NewSignerFromSigner(cs)
	if err != nil {
		t.Fatal(err)
	}
	as := sshSigner.(gossh.AlgorithmSigner)
	if _, err := as.SignWithAlgorithm(rand.Reader, []byte("ssh session data"), gossh.KeyAlgoRSASHA256); !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Fatalf("rsa-sha2-256 on a PSS key version: err = %v, want backend.ErrInvalidAlgorithm", err)
	}
	mu.Lock()
	if signCalls != 0 {
		mu.Unlock()
		t.Fatalf("a refused padding reached GCP KMS (%d AsymmetricSign calls)", signCalls)
	}
	mu.Unlock()

	digest := crypto.SHA256.New()
	digest.Write([]byte("data"))
	sum := digest.Sum(nil)
	pss := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
	sig, err := cs.Sign(rand.Reader, sum, pss)
	if err != nil {
		t.Fatalf("PSS SHA-256: %v", err)
	}
	if err := rsa.VerifyPSS(&key.PublicKey, crypto.SHA256, sum, sig, pss); err != nil {
		t.Fatalf("PSS signature does not verify: %v", err)
	}

	// The salt is as long as the hash: that length signs, by number or by
	// either crypto/rsa sentinel, and any other is refused before a request is
	// sent, by the signer and by Backend.Sign.
	attrs := &types.KeyAttributes{CN: "ssh-rsa-pss", KeyAlgorithm: x509.RSA}
	for name, sign := range map[string]func(*rsa.PSSOptions) ([]byte, error){
		"signer":  func(opts *rsa.PSSOptions) ([]byte, error) { return cs.Sign(rand.Reader, sum, opts) },
		"backend": func(opts *rsa.PSSOptions) ([]byte, error) { return b.Sign(attrs, sum, opts) },
	} {
		for _, length := range []int{-2, 1, 31, 33} {
			mu.Lock()
			signCalls = 0
			mu.Unlock()
			if _, err := sign(&rsa.PSSOptions{SaltLength: length, Hash: crypto.SHA256}); !errors.Is(err, backend.ErrInvalidAlgorithm) {
				t.Errorf("%s, salt length %d: err = %v, want backend.ErrInvalidAlgorithm", name, length, err)
			}
			mu.Lock()
			if signCalls != 0 {
				t.Errorf("%s: salt length %d reached GCP KMS", name, length)
			}
			mu.Unlock()
		}
		for _, length := range []int{rsa.PSSSaltLengthEqualsHash, rsa.PSSSaltLengthAuto, 32} {
			sig, err := sign(&rsa.PSSOptions{SaltLength: length, Hash: crypto.SHA256})
			if err != nil {
				t.Errorf("%s, salt length %d: %v", name, length, err)
				continue
			}
			if err := rsa.VerifyPSS(&key.PublicKey, crypto.SHA256, sum, sig, &rsa.PSSOptions{SaltLength: 32}); err != nil {
				t.Errorf("%s, salt length %d: signature does not verify: %v", name, length, err)
			}
		}
	}
}
