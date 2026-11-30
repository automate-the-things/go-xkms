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

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// rsaDuplicateBlob encodes a duplication blob whose public area is an RSA key
// of the given size; the duplicate and seed fields are placeholders.
func rsaDuplicateBlob(t *testing.T, bits uint16) []byte {
	t.Helper()
	public := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			UserWithAuth: true,
			SignEncrypt:  true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
			Scheme:    tpm2.TPMTRSAScheme{Scheme: tpm2.TPMAlgNull},
			KeyBits:   tpm2.TPMKeyBits(bits),
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{
			Buffer: make([]byte, int(bits)/8),
		}),
	}
	encoded, err := json.Marshal(duplicationBlob{
		Public:    tpm2.Marshal(public),
		Duplicate: []byte{0x00, 0x01},
		EncSecret: []byte{0x00, 0x01},
	})
	if err != nil {
		t.Fatalf("encode blob: %v", err)
	}
	return encoded
}

// TestImportDuplicate_RSAKeySizeFloor proves an RSA duplicate below the
// minimum is refused before any TPM command, while one at the minimum passes
// the size check and reaches the storage-parent step.
func TestImportDuplicate_RSAKeySizeFloor(t *testing.T) {
	b := &Backend{}

	t.Run("below minimum is refused", func(t *testing.T) {
		_, _, err := b.importDuplicate(rsaDuplicateBlob(t, 1024))
		var sizeErr *types.RSAKeySizeError
		if !errors.As(err, &sizeErr) {
			t.Fatalf("error = %v, want *types.RSAKeySizeError", err)
		}
		if sizeErr.Requested != 1024 {
			t.Errorf("Requested = %d, want 1024", sizeErr.Requested)
		}
	})

	t.Run("at minimum is accepted", func(t *testing.T) {
		_, _, err := b.importDuplicate(rsaDuplicateBlob(t, types.RSAKeySize2048))
		var sizeErr *types.RSAKeySizeError
		if errors.As(err, &sizeErr) {
			t.Fatalf("RSA-%d duplicate refused by the size floor: %v", types.RSAKeySize2048, err)
		}
		// A bare backend has no storage parent, so the import stops there.
		if !errors.Is(err, ErrUnsupportedOperation) {
			t.Errorf("error = %v, want ErrUnsupportedOperation from the storage-parent step", err)
		}
	})
}
