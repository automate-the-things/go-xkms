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

package types

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// convertedMLDSAKey is an ML-DSA public key of a backend's own type.
type convertedMLDSAKey struct {
	key *mldsa.PublicKey
	err error
}

func (k convertedMLDSAKey) MLDSA() (*mldsa.PublicKey, error) { return k.key, k.err }

// TestSimpleVerifier_MLDSA: an ML-DSA signature is verified over the message
// under the empty context, with either form of the public key, and a hash in
// the options is refused.
func TestSimpleVerifier_MLDSA(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	message := []byte("the whole message")
	sig, err := sk.Sign(nil, message, nil)
	require.NoError(t, err)
	inContext, err := sk.Sign(nil, message, &mldsa.Options{Context: "go-xkms test"})
	require.NoError(t, err)

	for name, pub := range map[string]crypto.PublicKey{
		"crypto/mldsa key": sk.PublicKey(),
		"backend key":      convertedMLDSAKey{key: sk.PublicKey()},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, NewVerifier(nil).Verify(pub, message, sig))
			require.Error(t, NewVerifier(nil).Verify(pub, []byte("another message"), sig))
			require.Error(t, NewVerifier(nil).Verify(pub, message, inContext))
			require.Error(t, NewVerifier(&VerifyOpts{Hash: crypto.SHA256}).Verify(pub, message, sig))
		})
	}

	invalid := errors.New("invalid key")
	require.ErrorIs(t, NewVerifier(nil).Verify(convertedMLDSAKey{err: invalid}, message, sig), invalid)
}
