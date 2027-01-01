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
	for name, want := range map[Name]int{
		"X25519MLKEM768":        192,
		"SecP256r1MLKEM768":     192,
		"SecP384r1MLKEM1024":    256,
		"MLKEM1024":             256,
		Name(types.CurveX25519): 128,
		Name(types.CurveP256):   128,
		Name(types.CurveP384):   192,
		Name(types.CurveP521):   256,
	} {
		got, err := Strength(KindKeyExchangeGroup, name)
		if err != nil || got != want {
			t.Errorf("Strength(%s, %q) = %d, %v; want %d", KindKeyExchangeGroup, name, got, err, want)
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
