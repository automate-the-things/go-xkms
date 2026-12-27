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

package quantum

import (
	"bytes"
	"crypto/fips140"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/quantum/hsslms"
)

// encodedHSSKey is a public key of one level in the encoding of RFC 8554. Every
// identifier and root of the right length is a key.
func encodedHSSKey() []byte {
	key := binary.BigEndian.AppendUint32(nil, 1)
	key = binary.BigEndian.AppendUint32(key, uint32(hsslms.LMSSHA256M32H10))
	key = binary.BigEndian.AppendUint32(key, uint32(hsslms.LMOTSSHA256N32W8))
	return append(key, bytes.Repeat([]byte{0x5a}, 16+32)...)
}

func TestHSSPublicKeyHSS(t *testing.T) {
	pk := &HSSPublicKey{Algorithm: hsslms.AlgorithmName, Key: encodedHSSKey()}
	got, err := pk.HSS()
	if fips140.Enabled() {
		if !errors.Is(err, hsslms.ErrFIPSMode) {
			t.Fatalf("in FIPS mode: err = %v, want hsslms.ErrFIPSMode", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("HSS: %v", err)
	}
	if got.Levels() != 1 || got.LMSType() != hsslms.LMSSHA256M32H10 || got.LMOTSType() != hsslms.LMOTSSHA256N32W8 {
		t.Fatalf("got %d levels, %v, %v", got.Levels(), got.LMSType(), got.LMOTSType())
	}
}

func TestHSSPublicKeyHSSRefusesInvalidKeys(t *testing.T) {
	// The cause of a bad encoding stays in the chain.
	cause := hsslms.ErrInvalidPublicKey
	if fips140.Enabled() {
		cause = hsslms.ErrFIPSMode
	}
	key := encodedHSSKey()
	cases := map[string]struct {
		pk   *HSSPublicKey
		want []error
	}{
		"nil":            {nil, []error{ErrNotInitialized}},
		"no name":        {&HSSPublicKey{Key: key}, []error{ErrUnsupportedAlgorithm}},
		"ML-DSA name":    {&HSSPublicKey{Algorithm: "ML-DSA-44", Key: key}, []error{ErrUnsupportedAlgorithm}},
		"empty encoding": {&HSSPublicKey{Algorithm: hsslms.AlgorithmName}, []error{ErrUnsupportedAlgorithm, cause}},
		"truncated":      {&HSSPublicKey{Algorithm: hsslms.AlgorithmName, Key: key[:len(key)-1]}, []error{ErrUnsupportedAlgorithm, cause}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := tc.pk.HSS()
			for _, want := range tc.want {
				if !errors.Is(err, want) {
					t.Errorf("err = %v, want %v", err, want)
				}
			}
		})
	}
}
