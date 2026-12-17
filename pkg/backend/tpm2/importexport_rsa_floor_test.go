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

// rsaDuplicationBlob encodes a duplication blob whose public area is an RSA
// object of the given modulus size.
func rsaDuplicationBlob(t *testing.T, bits int) []byte {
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
		Unique: gotpm2.NewTPMUPublicID(gotpm2.TPMAlgRSA, &gotpm2.TPM2BPublicKeyRSA{Buffer: make([]byte, bits/8)}),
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
