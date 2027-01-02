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

// Package ckr holds the PKCS#11 return values (CK_RV) by which a token says
// that a ciphertext does not authenticate. It is one table for every caller
// that decrypts on a token, whatever binding it calls the token through, so it
// has no build tag and imports no binding.
package ckr

// The return values that name the ciphertext. The first two are PKCS#11
// v2.40's for C_Decrypt, the third is v3.0's.
const (
	// EncryptedDataInvalid is CKR_ENCRYPTED_DATA_INVALID.
	EncryptedDataInvalid uint64 = 0x00000040

	// EncryptedDataLenRange is CKR_ENCRYPTED_DATA_LEN_RANGE.
	EncryptedDataLenRange uint64 = 0x00000041

	// AEADDecryptFailed is CKR_AEAD_DECRYPT_FAILED.
	AEADDecryptFailed uint64 = 0x00000042

	// signatureInvalid is CKR_SIGNATURE_INVALID. C_Decrypt is not specified to
	// return it, but OP-TEE's token does for an AES-GCM tag that does not match.
	signatureInvalid uint64 = 0x000000C0
)

// NamesCiphertext reports whether rv, returned by C_Decrypt for an AEAD
// mechanism, says that the ciphertext does not authenticate: it was altered,
// cut or extended, made under another key, or bound to other additional data.
// Every other value, CKR_OK included, says nothing about the ciphertext.
//
// It is for C_Decrypt only. CKR_SIGNATURE_INVALID from there can only be the
// tag of the ciphertext; from C_Verify it is a signature that does not verify,
// and a caller of C_Verify must not ask here.
//
// CKR_GENERAL_ERROR is deliberately not one of them. The specification keeps
// it for an unrecoverable error of the token, and a module that also answers
// it for a tag that does not match (SoftHSM before 2.7.0) leaves no way to
// tell the two apart. An ambiguous value is never read as a forged ciphertext.
func NamesCiphertext(rv uint64) bool {
	switch rv {
	case EncryptedDataInvalid, EncryptedDataLenRange, AEADDecryptFailed, signatureInvalid:
		return true
	default:
		return false
	}
}
