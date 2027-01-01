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

//go:build tpm_simulator

package tpm2

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/opaque"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// signSideBySide signs with signer under several hashes and both RSA schemes at
// the same time and verifies each signature against the key signer shows.
func signSideBySide(t *testing.T, signer crypto.Signer) {
	t.Helper()
	pub, ok := signer.Public().(*rsa.PublicKey)
	if !ok {
		t.Fatalf("Public() returned %T, want *rsa.PublicKey", signer.Public())
	}
	sign := func(hash crypto.Hash, pss bool, round int) error {
		h := hash.New()
		if _, err := fmt.Fprintf(h, "handshake %d", round); err != nil {
			return err
		}
		digest := h.Sum(nil)
		if !pss {
			signature, err := signer.Sign(rand.Reader, digest, hash)
			if err != nil {
				return err
			}
			return rsa.VerifyPKCS1v15(pub, hash, digest, signature)
		}
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash}
		signature, err := signer.Sign(rand.Reader, digest, opts)
		if err != nil {
			return err
		}
		return rsa.VerifyPSS(pub, hash, digest, signature, opts)
	}

	start := make(chan struct{})
	var signing sync.WaitGroup
	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		for _, pss := range []bool{false, true} {
			signing.Add(1)
			go func() {
				defer signing.Done()
				<-start
				for round := range 4 {
					if err := sign(hash, pss, round); err != nil {
						t.Errorf("%v, PSS %t, round %d: %v", hash, pss, round, err)
					}
				}
			}()
		}
	}
	close(start)
	signing.Wait()
}

// TestSign_SideBySide proves signatures that run at the same time each use the
// hash they were asked for, through one opaque key, as the TLS handshakes of a
// listener do, and through one signer.
func TestSign_SideBySide(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	newAttrs := func() *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:            "side-by-side",
			KeyAlgorithm:  x509.RSA,
			KeyType:       types.KeyTypeTLS,
			RSAAttributes: &types.RSAAttributes{KeySize: 2048},
			Hash:          crypto.SHA256,
		}
	}
	generated, err := backend.GenerateKey(ctx, newAttrs())
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, ok := generated.(crypto.Signer)
	if !ok {
		t.Fatalf("GenerateKey returned %T, want a crypto.Signer", generated)
	}

	t.Run("one opaque key", func(t *testing.T) {
		// The provider has not seen these attributes, so the first signatures
		// set the store type and the parent side by side too.
		attrs := newAttrs()
		key, err := opaque.NewOpaqueKey(backend, attrs, signer.Public())
		if err != nil {
			t.Fatalf("NewOpaqueKey: %v", err)
		}
		signSideBySide(t, key)
		if attrs.StoreType != types.StoreTPM2 || attrs.Parent == nil {
			t.Errorf("GetKey left store type %q and parent %v in the caller's attributes", attrs.StoreType, attrs.Parent)
		}
		if attrs.Hash != crypto.SHA256 {
			t.Errorf("a signature changed the caller's hash to %v", attrs.Hash)
		}
	})
	t.Run("one signer", func(t *testing.T) { signSideBySide(t, signer) })
}

// TestGetKey_SignerKeepsItsAttributes proves a signer does not follow later
// changes to the attributes it was fetched with.
func TestGetKey_SignerKeepsItsAttributes(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	attrs := &types.KeyAttributes{
		CN:            "first-name",
		KeyAlgorithm:  x509.RSA,
		KeyType:       types.KeyTypeTLS,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
	generated, err := backend.GenerateKey(ctx, attrs)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fetched, err := backend.Signer(ctx, attrs)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	attrs.CN = "another-name"
	if _, err := backend.GetKey(ctx, attrs); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("GetKey under a name that holds no key = %v, want ErrKeyNotFound", err)
	}
	signSideBySide(t, fetched)
	signer, ok := generated.(crypto.Signer)
	if !ok {
		t.Fatalf("GenerateKey returned %T, want a crypto.Signer", generated)
	}
	signSideBySide(t, signer)
}
