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

package software

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The TPM object attributes of a duplicated key follow the source key's
// purpose: encryption keys decrypt, signing keys sign, and a purpose the TPM
// object cannot honour is refused (Codex round-4 P1 on #2183).
func TestTPM2DuplicateAreas_AttributesFollowKeyPurpose(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	cases := []struct {
		name        string
		key         any
		keyType     types.KeyType
		wantSign    bool
		wantDecrypt bool
	}{
		{"rsa-encryption", rsaKey, types.KeyTypeEncryption, false, true},
		{"ecdsa-encryption", ecKey, types.KeyTypeEncryption, false, true},
		{"rsa-signing", rsaKey, types.KeyTypeSigning, true, false},
		{"ecdsa-tls", ecKey, types.KeyTypeTLS, true, false},
		{"rsa-ca", rsaKey, types.KeyTypeCA, true, false},
	}
	for _, tc := range cases {
		public, _, err := tpm2DuplicateAreas(tc.key, tc.keyType)
		if err != nil {
			t.Fatalf("%s: tpm2DuplicateAreas: %v", tc.name, err)
		}
		attrs := public.ObjectAttributes
		if attrs.SignEncrypt != tc.wantSign || attrs.Decrypt != tc.wantDecrypt {
			t.Fatalf("%s: SignEncrypt=%v Decrypt=%v, want SignEncrypt=%v Decrypt=%v",
				tc.name, attrs.SignEncrypt, attrs.Decrypt, tc.wantSign, tc.wantDecrypt)
		}
		if !attrs.UserWithAuth || attrs.FixedTPM || attrs.FixedParent {
			t.Fatalf("%s: attributes %+v, want UserWithAuth with FixedTPM and FixedParent clear", tc.name, attrs)
		}
	}

	for _, kt := range []types.KeyType{types.KeyTypeHMAC, types.KeyTypeSecret, types.KeyTypeStorage, types.KeyType(0)} {
		if _, _, err := tpm2DuplicateAreas(rsaKey, kt); !errors.Is(err, backend.ErrInvalidAttributes) {
			t.Fatalf("key type %v: error = %v, want ErrInvalidAttributes", kt, err)
		}
	}
}

// TestTPM2DuplicateAreas_RefusesRSABelowFloor checks the duplicate is built
// from the actual modulus size, so legacy 1024-bit material is refused.
func TestTPM2DuplicateAreas_RefusesRSABelowFloor(t *testing.T) {
	legacy, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	_, _, err = tpm2DuplicateAreas(legacy, types.KeyTypeSigning)
	if err == nil {
		t.Fatal("tpm2DuplicateAreas accepted a 1024-bit RSA key")
	}
	var sizeErr *types.RSAKeySizeError
	if !errors.As(err, &sizeErr) {
		t.Fatalf("error = %v, want a types.RSAKeySizeError", err)
	}
}

// TestTPM2DuplicateAreas_RefusesWidePrime covers a valid two-prime RSA key
// whose first prime is wider than half the modulus: the copy refuses it as an
// unsupported key instead of panicking in FillBytes.
func TestTPM2DuplicateAreas_RefusesWidePrime(t *testing.T) {
	var key *rsa.PrivateKey
	for key == nil {
		p, err := rand.Prime(rand.Reader, 1100)
		if err != nil {
			t.Fatalf("rand.Prime: %v", err)
		}
		// rand.Prime sets the top two bits: 1100 + 948 bits always
		// multiply to a 2048-bit modulus.
		q, err := rand.Prime(rand.Reader, 948)
		if err != nil {
			t.Fatalf("rand.Prime: %v", err)
		}
		n := new(big.Int).Mul(p, q)
		if n.BitLen() != 2048 {
			continue
		}
		key = &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: n, E: 65537},
			D:         big.NewInt(1),
			Primes:    []*big.Int{p, q},
		}
	}
	_, _, err := tpm2DuplicateAreas(key, types.KeyTypeSigning)
	if !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Fatalf("error = %v, want backend.ErrInvalidAlgorithm", err)
	}
}
