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

package ckr

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// returnValueDefine matches one CKR_ value of pkcs11t.h.
var returnValueDefine = regexp.MustCompile(`(?m)^#define\s+(CKR_[A-Z0-9_]+)\s+(0x[0-9A-Fa-f]+)U?L?\b`)

// TestNamesCiphertext_MatchesTheHeader classifies every return value the
// PKCS#11 header defines, by its name there: exactly the four that name the
// ciphertext are recognised, and the constants hold their values.
func TestNamesCiphertext_MatchesTheHeader(t *testing.T) {
	header, err := os.ReadFile(filepath.Join("..", "..", "..", "cmd", "pkcs11-module", "include", "pkcs11t.h"))
	require.NoError(t, err)

	naming := map[string]uint64{
		"CKR_ENCRYPTED_DATA_INVALID":   EncryptedDataInvalid,
		"CKR_ENCRYPTED_DATA_LEN_RANGE": EncryptedDataLenRange,
		"CKR_AEAD_DECRYPT_FAILED":      AEADDecryptFailed,
		"CKR_SIGNATURE_INVALID":        signatureInvalid,
	}

	values := map[string]uint64{}
	for _, define := range returnValueDefine.FindAllStringSubmatch(string(header), -1) {
		value, err := strconv.ParseUint(define[2], 0, 64)
		require.NoError(t, err, define[1])
		values[define[1]] = value
	}
	for _, name := range []string{"CKR_OK", "CKR_GENERAL_ERROR", "CKR_DEVICE_ERROR", "CKR_VENDOR_DEFINED"} {
		require.Contains(t, values, name, "the header was not read as expected")
	}

	for name, constant := range naming {
		require.Contains(t, values, name)
		require.Equal(t, values[name], constant, name)
	}
	for name, value := range values {
		_, want := naming[name]
		require.Equal(t, want, NamesCiphertext(value), name)
	}
}
