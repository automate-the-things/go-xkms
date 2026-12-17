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

package tpm2

import (
	"encoding/json"
	"errors"
	"testing"

	gotpm2 "github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// rsaModulus returns a modulus of exactly bits bits: the top bit set, the
// rest zero but the lowest. Only its length matters to the size check.
func rsaModulus(bits int) []byte {
	m := make([]byte, bits/8)
	if len(m) > 0 {
		m[0] = 0x80
		m[len(m)-1] = 0x01
	}
	return m
}

// rsaDuplicationBlob encodes a duplication blob whose public area is an RSA
// object declaring the given size and carrying a modulus of that size.
func rsaDuplicationBlob(t *testing.T, bits int) []byte {
	t.Helper()
	return rsaDuplicationBlobWithModulus(t, bits, rsaModulus(bits))
}

// rsaDuplicationBlobWithModulus encodes a duplication blob whose public area
// is an RSA object declaring keyBits and carrying the given modulus.
func rsaDuplicationBlobWithModulus(t *testing.T, bits int, modulus []byte) []byte {
	t.Helper()
	public := gotpm2.TPMTPublic{
		Type:    gotpm2.TPMAlgRSA,
		NameAlg: gotpm2.TPMAlgSHA256,
		ObjectAttributes: gotpm2.TPMAObject{
			UserWithAuth: true,
			Decrypt:      true,
		},
		Parameters: gotpm2.NewTPMUPublicParms(gotpm2.TPMAlgRSA, &gotpm2.TPMSRSAParms{
			Symmetric: gotpm2.TPMTSymDefObject{Algorithm: gotpm2.TPMAlgNull},
			Scheme:    gotpm2.TPMTRSAScheme{Scheme: gotpm2.TPMAlgNull},
			KeyBits:   gotpm2.TPMKeyBits(bits),
		}),
		Unique: gotpm2.NewTPMUPublicID(gotpm2.TPMAlgRSA, &gotpm2.TPM2BPublicKeyRSA{Buffer: modulus}),
	}
	encoded, err := json.Marshal(duplicationBlob{
		Public:    gotpm2.Marshal(public),
		Duplicate: []byte{0x00, 0x01},
		EncSecret: []byte{0x00, 0x01},
	})
	if err != nil {
		t.Fatalf("encode duplication blob: %v", err)
	}
	return encoded
}

// TestImportDuplicate_RefusesRSABelowMinimum proves a duplicated RSA object
// whose modulus is below the project floor is refused with
// types.ValidateRSAKeySize's own error before any TPM command runs
// (go-xkms#2498).
func TestImportDuplicate_RefusesRSABelowMinimum(t *testing.T) {
	b := &Backend{}
	for _, bits := range []int{512, 1024, 2047 / 8 * 8} {
		public, private, err := b.importDuplicate(rsaDuplicationBlob(t, bits))
		var sizeErr *types.RSAKeySizeError
		if !errors.As(err, &sizeErr) {
			t.Fatalf("bits=%d: error = %v, want *types.RSAKeySizeError", bits, err)
		}
		if sizeErr.Requested != bits {
			t.Errorf("bits=%d: refusal names %d bits", bits, sizeErr.Requested)
		}
		if public != nil || len(private.Buffer) != 0 {
			t.Errorf("bits=%d: returned an imported object for a sub-floor key", bits)
		}
	}
}

// TestImportDuplicate_AcceptsRSAAtMinimum proves a duplicated RSA object at
// the floor passes the size check: the call goes on to the storage parent,
// which this TPM-less backend lacks, rather than being refused for its size.
func TestImportDuplicate_AcceptsRSAAtMinimum(t *testing.T) {
	b := &Backend{}
	for _, bits := range []int{types.RSAKeySize2048, 3072, 4096} {
		_, _, err := b.importDuplicate(rsaDuplicationBlob(t, bits))
		var sizeErr *types.RSAKeySizeError
		if errors.As(err, &sizeErr) {
			t.Fatalf("bits=%d: refused for its size: %v", bits, err)
		}
		if !errors.Is(err, ErrUnsupportedOperation) {
			t.Fatalf("bits=%d: error = %v, want the missing storage parent (ErrUnsupportedOperation)", bits, err)
		}
	}
}


// TestImportDuplicate_MeasuresTheModulus proves the size check reads the
// modulus the blob carries, not only the size it declares: a blob declaring
// 2048 bits whose modulus is empty, all zero or 1024 bits long is refused with
// the typed size error naming the measured size, and one whose modulus is
// longer than its declared size is refused as inconsistent, all before any
// TPM command runs.
func TestImportDuplicate_MeasuresTheModulus(t *testing.T) {
	b := &Backend{}
	cases := []struct {
		name     string
		modulus  []byte
		measured int
	}{
		{"empty modulus", nil, 0},
		{"all-zero modulus", make([]byte, 256), 0},
		{"1024-bit modulus", rsaModulus(1024), 1024},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			public, private, err := b.importDuplicate(rsaDuplicationBlobWithModulus(t, types.RSAKeySize2048, tc.modulus))
			var sizeErr *types.RSAKeySizeError
			if !errors.As(err, &sizeErr) {
				t.Fatalf("error = %v, want *types.RSAKeySizeError", err)
			}
			if sizeErr.Requested != tc.measured {
				t.Errorf("refusal names %d bits, want the measured %d", sizeErr.Requested, tc.measured)
			}
			if public != nil || len(private.Buffer) != 0 {
				t.Error("returned an imported object for a key whose modulus is out of range")
			}
		})
	}

	t.Run("modulus longer than declared", func(t *testing.T) {
		_, _, err := b.importDuplicate(rsaDuplicationBlobWithModulus(t, types.RSAKeySize2048, rsaModulus(3072)))
		if !errors.Is(err, ErrInvalidKeyAttributes) {
			t.Fatalf("error = %v, want ErrInvalidKeyAttributes for a modulus that disagrees with KeyBits", err)
		}
	})
}
