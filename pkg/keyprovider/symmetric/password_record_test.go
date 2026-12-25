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

package symmetric

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// storedDerivation returns the key-derivation record a password-protected key
// was stored with.
func storedDerivation(t *testing.T, stored []byte) kdf.PasswordKeyParams {
	t.Helper()
	start := bytes.Index(stored, []byte(`{"version":`))
	require.GreaterOrEqual(t, start, 0, "the stored key names no key derivation")
	var params kdf.PasswordKeyParams
	require.NoError(t, json.NewDecoder(bytes.NewReader(stored[start:])).Decode(&params))
	return params
}

// TestStoreSymmetricKey_PasswordRecordFollowsTheMode stores a key under a
// password and reads the derivation the stored record names: Argon2id outside
// FIPS mode, PBKDF2 inside it. It asserts the mode it runs in, and
// TestStoreSymmetricKey_PasswordRecordInFIPSMode runs it again in FIPS mode.
func TestStoreSymmetricKey_PasswordRecordFollowsTheMode(t *testing.T) {
	ctx := context.Background()
	store := storage.New()
	provider, err := NewBackend(&Config{KeyStorage: store})
	require.NoError(t, err)
	defer func() { _ = provider.Close() }()
	b := provider.(*Backend)

	key := bytes.Repeat([]byte{0x42}, 32)
	password := backend.StaticPassword([]byte("a password"))
	require.NoError(t, b.storeSymmetricKey(ctx, "a-key", key, password))
	stored, err := storage.GetKey(ctx, store, "a-key")
	require.NoError(t, err)

	want := kdf.AlgorithmArgon2id
	if fips140.Enabled() {
		want = kdf.AlgorithmPBKDF2
	}
	assert.Equal(t, want, storedDerivation(t, stored).Algorithm)

	got, err := b.decodeSymmetricKey(stored, password)
	require.NoError(t, err)
	assert.Equal(t, key, got)
}

// TestStoreSymmetricKey_PasswordRecordInFIPSMode runs the test above in a
// process of its own: the mode is fixed when a process starts.
func TestStoreSymmetricKey_PasswordRecordInFIPSMode(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestStoreSymmetricKey_PasswordRecordFollowsTheMode$", "-test.v")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	assert.Contains(t, string(out), "--- PASS: TestStoreSymmetricKey_PasswordRecordFollowsTheMode")
}

// TestDecryptWithPassword_RefusesAlteredDerivation alters the derivation
// record of a stored key: costs other than the version's are refused before
// anything is derived, and any other change fails authentication.
func TestDecryptWithPassword_RefusesAlteredDerivation(t *testing.T) {
	password := []byte("a password")
	stored, err := encryptWithPassword([]byte("key data"), password)
	require.NoError(t, err)
	storedDerivation(t, stored)

	cost, weaker := `"time":3`, `"time":1`
	if fips140.Enabled() {
		cost, weaker = `"iterations":600000`, `"iterations":100000`
	}
	tests := []struct {
		name, from, to string
		want           error
	}{
		{"costs", cost, weaker, kdf.ErrHasherParamsMismatch},
		// JSON field names match without regard to case, so this record
		// describes the same derivation and only its bytes differ.
		{"bytes", `"salt"`, `"Salt"`, ErrInvalidPassword},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			altered := bytes.Replace(stored, []byte(tt.from), []byte(tt.to), 1)
			require.NotEqual(t, stored, altered)
			_, err := decryptWithPassword(altered, password)
			assert.ErrorIs(t, err, tt.want)
		})
	}
}

// TestDecryptWithPassword_RefusesTruncatedDerivation cuts a stored key inside
// its derivation record.
func TestDecryptWithPassword_RefusesTruncatedDerivation(t *testing.T) {
	password := []byte("a password")
	stored, err := encryptWithPassword([]byte("key data"), password)
	require.NoError(t, err)

	_, err = decryptWithPassword(stored[:64], password)
	assert.ErrorContains(t, err, "key derivation record")
}
