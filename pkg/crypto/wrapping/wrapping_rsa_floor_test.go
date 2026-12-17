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

package wrapping

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestWrapRSA_RefusesWrappingKeyBelowMinimum proves the RSA-OAEP export path
// never wraps key material under a destination public key below the project
// RSA floor: both RSA-OAEP families refuse it with types.ValidateRSAKeySize's
// own error, and a key at the floor is accepted (go-xkms#2509).
func TestWrapRSA_RefusesWrappingKeyBelowMinimum(t *testing.T) {
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	floor, err := rsa.GenerateKey(rand.Reader, types.RSAKeySize2048)
	require.NoError(t, err)

	material := make([]byte, 32)
	_, err = rand.Read(material)
	require.NoError(t, err)

	wraps := map[string]func([]byte, *rsa.PublicKey) ([]byte, error){
		"RSAES_OAEP_SHA_256": func(m []byte, pub *rsa.PublicKey) ([]byte, error) {
			return WrapRSAOAEP(m, pub, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
		},
		"RSA_AES_KEY_WRAP_SHA_256": func(m []byte, pub *rsa.PublicKey) ([]byte, error) {
			return WrapRSAAES(m, pub, backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256)
		},
	}
	for name, wrap := range wraps {
		t.Run(name, func(t *testing.T) {
			wrapped, err := wrap(material, &weak.PublicKey)
			var sizeErr *types.RSAKeySizeError
			require.ErrorAs(t, err, &sizeErr)
			assert.Equal(t, 1024, sizeErr.Requested)
			assert.Nil(t, wrapped, "no ciphertext under a sub-floor wrapping key")

			wrapped, err = wrap(material, &floor.PublicKey)
			require.NoError(t, err)
			assert.NotEmpty(t, wrapped)
		})
	}
}
