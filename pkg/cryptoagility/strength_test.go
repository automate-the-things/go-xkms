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

package cryptoagility

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestStrength_EveryNameHasOne: every name of the identifier table has a
// strength in security bits, and composed names derive theirs.
func TestStrength_EveryNameHasOne(t *testing.T) {
	for _, id := range Identifiers() {
		bits, err := Strength(id.Kind, id.Name)
		if err != nil {
			t.Errorf("%s %q: %v", id.Kind, id.Name, err)
			continue
		}
		if bits < 112 || bits > 256 {
			t.Errorf("%s %q: strength %d outside 112..256", id.Kind, id.Name, bits)
		}
	}
	for _, tc := range []struct {
		kind Kind
		name Name
		want int
	}{
		{KindCurve, Name(types.CurveP256), 128},
		{KindCurve, Name(types.CurveP384), 192},
		{KindCurve, Name(types.CurveP521), 256},
		{KindHash, Name(types.HashSHA512), 256},
		{KindKeyAlgorithm, Name(types.QuantumAlgorithmMLKEM768), 192},
		{KindSignature, Name(types.QuantumAlgorithmMLDSA44), 128},
		{KindSignature, Name(types.SigSHA256WithRSAPSS), 112},
		{KindAEAD, Name(types.AEADAES128GCM), 128},
		{KindKeyWrap, Name(types.WrapAES256KWP), 256},
		{KindSuite, "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM", 128},
		{KindSuite, "DHKEM-P-384/HKDF-SHA-384/AES-128-GCM", 128},
		{KindSuite, "DHKEM-P-521/HKDF-SHA-512/AES-256-GCM", 256},
		{KindSuite, "ML-KEM-1024/HKDF-SHA-512/AES-256-GCM", 256},
		{KindSuite, "DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM", 192},
		{KindSignature, "ECDSA-SHA256+ML-DSA-87", 256},
	} {
		got, err := Strength(tc.kind, tc.name)
		if err != nil || got != tc.want {
			t.Errorf("Strength(%s, %q) = %d, %v; want %d", tc.kind, tc.name, got, err, tc.want)
		}
	}
}

func TestStrength_Unknown(t *testing.T) {
	for _, tc := range []struct {
		kind Kind
		name Name
		err  error
	}{
		{KindHash, "MD5", ErrUnknownAlgorithm},
		{KindHash, "sha-256", ErrUnknownAlgorithm},
		{KindSuite, "DHKEM-P-256/HKDF-SHA-256", ErrMalformedName},
		{KindSignature, "ML-DSA-65+ECDSA-SHA384", ErrMalformedName},
	} {
		if _, err := Strength(tc.kind, tc.name); !errors.Is(err, tc.err) {
			t.Errorf("Strength(%s, %q) err = %v, want %v", tc.kind, tc.name, err, tc.err)
		}
	}
}

// TestStrengthWith_Key: a name that leaves a key size open is bounded by
// the key's curve, modulus or AES size, and by the smallest accepted size
// without a key; a fixed name is not bounded by its key.
func TestStrengthWith_Key(t *testing.T) {
	for _, tc := range []struct {
		kind Kind
		name Name
		key  *Key
		want int
	}{
		{KindSignature, Name(types.SigECDSAWithSHA256), &Key{Curve: Name(types.CurveP224)}, 112},
		{KindSignature, Name(types.SigECDSAWithSHA256), &Key{Curve: Name(types.CurveP256)}, 128},
		{KindSignature, Name(types.SigECDSAWithSHA256), &Key{Curve: Name(types.CurveP521)}, 128},
		{KindSignature, Name(types.SigECDSAWithSHA384), &Key{Curve: Name(types.CurveP256)}, 128},
		{KindSignature, Name(types.SigECDSAWithSHA384), &Key{Curve: Name(types.CurveP384)}, 192},
		{KindSignature, Name(types.SigECDSAWithSHA384), nil, 112},
		{KindSignature, Name(types.SigSHA256WithRSAPSS), &Key{Bits: 3072}, 128},
		{KindSignature, Name(types.SigSHA512WithRSA), &Key{Bits: 7680}, 192},
		{KindSignature, Name(types.SigSHA256WithRSA), &Key{Bits: 1024}, 80},
		{KindSignature, "ECDSA-SHA384+ML-DSA-44", &Key{Curve: Name(types.CurveP384)}, 192},
		{KindSignature, Name(types.SigEd25519), &Key{Bits: 4096}, 128},
		{KindKeyWrap, Name(types.WrapRSAOAEPSHA256), &Key{Bits: 15360}, 256},
		{KindKeyWrap, Name(types.WrapAESKWP), &Key{Bits: 256}, 256},
		{KindKeyWrap, Name(types.WrapAESKWP), nil, 128},
		{KindKeyAlgorithm, Name(types.AlgorithmECDSA), &Key{Curve: Name(types.CurveP384)}, 192},
		{KindAEAD, Name(types.AEADAES128GCM), &Key{Bits: 256}, 128},
	} {
		got, err := StrengthWith(tc.kind, tc.name, tc.key)
		if err != nil || got != tc.want {
			t.Errorf("StrengthWith(%s, %q, %+v) = %d, %v; want %d", tc.kind, tc.name, tc.key, got, err, tc.want)
		}
	}
	for _, key := range []*Key{{Curve: "P-192"}, {Curve: Name(types.CurveP256), Bits: 0}} {
		_, err := StrengthWith(KindSignature, Name(types.SigECDSAWithSHA256), key)
		if (key.Curve == "P-192") != errors.Is(err, ErrUnknownAlgorithm) {
			t.Errorf("curve %q: err = %v", key.Curve, err)
		}
	}
	if _, err := StrengthWith(KindKeyWrap, Name(types.WrapAESGCM), &Key{Bits: 100}); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Errorf("100-bit AES key: err = %v, want ErrUnknownAlgorithm", err)
	}
}

func TestRSAModulusAndHashOutput(t *testing.T) {
	if bits, ok := RSAModulus(KindKeyWrap, Name(types.WrapRSAOAEPSHA384), &Key{Bits: 4096}); !ok || bits != 4096 {
		t.Errorf("RSAModulus(OAEP, 4096) = %d, %v", bits, ok)
	}
	if bits, ok := RSAModulus(KindKeyAlgorithm, Name(types.AlgorithmRSA), nil); !ok || bits != 2048 {
		t.Errorf("RSAModulus(RSA, no key) = %d, %v; want the smallest, 2048", bits, ok)
	}
	if _, ok := RSAModulus(KindSignature, Name(types.SigECDSAWithSHA256), &Key{Bits: 4096}); ok {
		t.Error("an ECDSA signature reports an RSA modulus")
	}
	for _, tc := range []struct {
		kind Kind
		name Name
		want int
	}{
		{KindHash, Name(types.HashSHA3_384), 384},
		{KindSignature, Name(types.SigEd25519), 512},
		{KindSignature, Name(types.SigSHA256WithRSA), 256},
		{KindSignature, "ECDSA-SHA384+ML-DSA-65", 384},
		{KindKeyWrap, Name(types.WrapRSAAESKWSHA256), 256},
		{KindSuite, "DHKEM-P-521/HKDF-SHA-512/AES-256-GCM", 512},
	} {
		if bits, ok := HashOutput(tc.kind, tc.name); !ok || bits != tc.want {
			t.Errorf("HashOutput(%s, %q) = %d, %v; want %d", tc.kind, tc.name, bits, ok, tc.want)
		}
	}
	for _, n := range []Name{Name(types.QuantumAlgorithmMLDSA65)} {
		if _, ok := HashOutput(KindSignature, n); ok {
			t.Errorf("HashOutput(%q) reports a hash", n)
		}
	}
	if _, ok := HashOutput(KindAEAD, Name(types.AEADAES256GCM)); ok {
		t.Error("an AEAD reports a hash")
	}
}
