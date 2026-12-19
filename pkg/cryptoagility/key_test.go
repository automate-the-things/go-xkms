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

// TestKeyStrength pins the key ratings of SP 800-57 Part 1 Rev. 5 Table 2.
func TestKeyStrength(t *testing.T) {
	for _, tc := range []struct {
		key  Key
		want int
	}{
		{Key{Algorithm: Name(types.AlgorithmRSA), Bits: 2048}, 112},
		{Key{Algorithm: Name(types.AlgorithmRSA), Bits: 3072}, 128},
		{Key{Algorithm: Name(types.AlgorithmRSA), Bits: 4096}, 128},
		{Key{Algorithm: Name(types.AlgorithmRSA), Bits: 7680}, 192},
		{Key{Algorithm: Name(types.AlgorithmRSA), Bits: 15360}, 256},
		{Key{Algorithm: Name(types.AlgorithmAES), Bits: 128}, 128},
		{Key{Algorithm: Name(types.AlgorithmAES), Bits: 192}, 192},
		{Key{Algorithm: Name(types.AlgorithmAES), Bits: 256}, 256},
		{Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP256)}, 128},
		{Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP521)}, 256},
		{Key{Algorithm: Name(types.AlgorithmEd25519)}, 128},
		{Key{Algorithm: Name(types.QuantumAlgorithmMLDSA65)}, 192},
		{Key{Algorithm: Name(types.QuantumAlgorithmMLKEM1024)}, 256},
	} {
		got, err := tc.key.Strength()
		if err != nil || got != tc.want {
			t.Errorf("%+v.Strength() = %d, %v; want %d", tc.key, got, err, tc.want)
		}
	}
	var nilKey *Key
	if _, err := nilKey.Strength(); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("nil key: err = %v, want ErrInvalidKey", err)
	}
}

func TestUsesRSA(t *testing.T) {
	for _, tc := range []struct {
		kind Kind
		name Name
		want bool
	}{
		{KindKeyAlgorithm, Name(types.AlgorithmRSA), true},
		{KindSignature, Name(types.SigSHA256WithRSAPSS), true},
		{KindSignature, "SHA256-RSA-PSS+ML-DSA-65", true},
		{KindSignature, "ECDSA-SHA384+ML-DSA-65", false},
		{KindKeyWrap, Name(types.WrapRSAAESKWSHA256), true},
		{KindKeyWrap, Name(types.WrapAESKWP), false},
		{KindHash, Name(types.HashSHA256), false},
	} {
		if got := usesRSA(tc.kind, tc.name); got != tc.want {
			t.Errorf("usesRSA(%s, %q) = %v, want %v", tc.kind, tc.name, got, tc.want)
		}
	}
}
