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

package authenticator

import (
	"bytes"
	"crypto/fips140"
	"crypto/pbkdf2"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"
)

// cheapPINHasher writes the shipped hasher's records and derives their keys with
// one hash. The shipped hasher still checks each record, so a record it refuses
// is refused here too.
//
// The suite derives a PIN's key several hundred times and asserts nothing about
// what that costs. Tests that depend on the shipped derivation restore it with
// withShippedPINHasher.
type cheapPINHasher struct {
	*kdf.PasswordHasher
}

// DeriveKeyFromParams refuses what the shipped hasher refuses and derives the
// rest with one hash.
func (h cheapPINHasher) DeriveKeyFromParams(password []byte, params *kdf.PasswordKeyParams) ([]byte, error) {
	_, err := h.PasswordHasher.DeriveKeyFromParams(nil, params)
	if !errors.Is(err, kdf.ErrHasherInvalidPassword) || len(password) == 0 {
		return nil, err
	}
	key := sha256.Sum256(append(bytes.Clone(params.Salt), password...))
	return key[:], nil
}

// shippedPINHasher is the hasher a shipped binary uses: the value pinHasher has
// before TestMain replaces it.
var shippedPINHasher = pinHasher

// TestMain lowers the cost of a derivation once for the whole binary, so that
// the race-instrumented suite does not hold 64 MiB for each one. It checks the
// shipped hasher first, because it is what hides it from the tests.
func TestMain(m *testing.M) {
	if _, ok := shippedPINHasher.(*kdf.PasswordHasher); !ok {
		fmt.Fprintf(os.Stderr, "pinHasher defaults to %T, want *kdf.PasswordHasher\n", shippedPINHasher)
		os.Exit(1)
	}
	pinHasher = cheapPINHasher{kdf.NewFIPSAwareHasher()}
	os.Exit(m.Run())
}

// withShippedPINHasher restores the shipped hasher for one test.
func withShippedPINHasher(t *testing.T) {
	t.Helper()
	original := pinHasher
	t.Cleanup(func() { pinHasher = original })
	pinHasher = shippedPINHasher
}

// TestPINKeys_UseProductionParameters derives the key of both PINs with the
// shipped hasher and compares each with a derivation whose costs are written
// out here, not read back from the record.
func TestPINKeys_UseProductionParameters(t *testing.T) {
	withShippedPINHasher(t)
	reference := func(pin []byte, params *kdf.PasswordKeyParams) []byte {
		t.Helper()
		var want []byte
		var err error
		if fips140.Enabled() {
			want, err = pbkdf2.Key(sha256.New, string(pin), params.Salt, 600000, 32)
		} else {
			want, err = kdf.NewArgon2idAdapter().DeriveKey(pin, &kdf.KDFParams{
				Algorithm: kdf.AlgorithmArgon2id,
				Salt:      params.Salt,
				Time:      3,
				Memory:    64 * 1024,
				Threads:   4,
				KeyLength: 32,
			})
		}
		require.NoError(t, err)
		return want
	}

	state, config := createTestKeyManagerState()
	km := NewKeyManager(state, config)
	require.NoError(t, km.InitializeSOPIN(testSOPIN))
	hash := createUserPINHash(testUserPINString)
	require.NoError(t, km.InitializeUserPIN(hash))

	require.NotNil(t, state.SOPINManager.derivation)
	assert.Equal(t, reference([]byte(testSOPIN), state.SOPINManager.derivation), bufferBytes(t, km.smk))
	require.NotNil(t, state.userPINDerivation)
	assert.Equal(t, reference(hash, state.userPINDerivation), bufferBytes(t, km.umk))
	assert.NotEqual(t, state.SOPINManager.derivation.Salt, state.userPINDerivation.Salt)
}
