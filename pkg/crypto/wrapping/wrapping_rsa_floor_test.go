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
	"math/big"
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
	// Only the public modulus's length matters to the refusal, so the weak
	// key is a fixed 1024-bit public value: crypto/rsa refuses to generate a
	// 1024-bit key under GODEBUG=fips140=only.
	weak := &rsa.PrivateKey{PublicKey: *publicKeyOfBits(1024)}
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


// publicKeyOfBits returns an RSA public value whose modulus is exactly bits
// long. It is not a usable key; it stands in for one where only the size of
// the modulus is checked.
func publicKeyOfBits(bits int) *rsa.PublicKey {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Or(n, big.NewInt(1))
	return &rsa.PublicKey{N: n, E: 65537}
}

// TestWrapRSA_RefusesWrappingKeyWithoutModulus proves both RSA-OAEP helpers
// refuse a public key with a nil or zero modulus with an error, never a
// panic, and return no ciphertext.
func TestWrapRSA_RefusesWrappingKeyWithoutModulus(t *testing.T) {
	material := make([]byte, 32)
	keys := map[string]*rsa.PublicKey{
		"nil modulus":  {E: 65537},
		"zero modulus": {N: new(big.Int), E: 65537},
	}
	wraps := map[string]func(*rsa.PublicKey) ([]byte, error){
		"RSAES_OAEP_SHA_256": func(pub *rsa.PublicKey) ([]byte, error) {
			return WrapRSAOAEP(material, pub, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
		},
		"RSA_AES_KEY_WRAP_SHA_256": func(pub *rsa.PublicKey) ([]byte, error) {
			return WrapRSAAES(material, pub, backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256)
		},
	}
	for keyName, pub := range keys {
		for wrapName, wrap := range wraps {
			t.Run(keyName+"/"+wrapName, func(t *testing.T) {
				var wrapped []byte
				var err error
				require.NotPanics(t, func() { wrapped, err = wrap(pub) })
				var sizeErr *types.RSAKeySizeError
				require.ErrorAs(t, err, &sizeErr)
				assert.Equal(t, 0, sizeErr.Requested)
				assert.Nil(t, wrapped)
			})
		}
	}
}
