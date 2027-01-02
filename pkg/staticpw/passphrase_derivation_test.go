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

package staticpw

import (
	"bytes"
	"crypto/fips140"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/crypto/aesgcm"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// factorJSON returns f as it is stored, decoded into its fields.
func factorJSON(t *testing.T, f *vaultFactor) map[string]any {
	t.Helper()
	data, err := json.Marshal(f)
	require.NoError(t, err)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(data, &fields))
	return fields
}

// factorFrom decodes a factor from its stored fields.
func factorFrom(t *testing.T, fields map[string]any) *vaultFactor {
	t.Helper()
	data, err := json.Marshal(fields)
	require.NoError(t, err)
	var f vaultFactor
	require.NoError(t, json.Unmarshal(data, &f))
	return &f
}

// derivationOf returns the derivation record f is stored with.
func derivationOf(t *testing.T, f *vaultFactor) *kdf.PasswordKeyParams {
	t.Helper()
	var stored struct {
		Derivation *kdf.PasswordKeyParams `json:"derivation"`
	}
	data, err := json.Marshal(f)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &stored))
	require.NotNil(t, stored.Derivation, "the stored passphrase factor names no key derivation")
	return stored.Derivation
}

// passphraseFactor returns alice's one passphrase factor in tenant-a.
func passphraseFactor(t *testing.T, mgr *TenantPasswordStoreManager, stores *testutil.TenantStores) *vaultFactor {
	t.Helper()
	var found *vaultFactor
	require.NoError(t, stores.Store("tenant-a").Scan(t.Context(), "", func(_ string, value []byte) error {
		var r record
		var factors []*vaultFactor
		if json.Unmarshal(value, &r) != nil || json.Unmarshal(r.Body, &factors) != nil {
			return nil
		}
		for _, f := range factors {
			if f.Type == FactorPassphrase {
				found = f
			}
		}
		return nil
	}))
	require.NotNil(t, found, "no passphrase factor is stored")
	return found
}

// TestVault_PassphraseDerivationFollowsTheMode proves a new passphrase factor
// records the derivation of the mode the process runs in, and opens with it.
func TestVault_PassphraseDerivationFollowsTheMode(t *testing.T) {
	want := kdf.AlgorithmArgon2id
	if fips140.Enabled() {
		want = kdf.AlgorithmPBKDF2
	}

	mgr, stores := vaultFixture(t)
	_, err := mgr.EnrollFactor(t.Context(), "tenant-a", "alice", pass(t, "alice"))
	require.NoError(t, err)
	assert.Equal(t, want, derivationOf(t, passphraseFactor(t, mgr, stores)).Algorithm)

	require.NoError(t, mgr.LockUser("tenant-a", "alice"))
	require.NoError(t, mgr.UnlockUser(t.Context(), "tenant-a", "alice", pass(t, "alice")))
}

// TestVault_PassphraseDerivationInFIPSMode runs the test above in a process of
// its own: FIPS mode is fixed when a process starts.
func TestVault_PassphraseDerivationInFIPSMode(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestVault_PassphraseDerivationFollowsTheMode$", "-test.v")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Contains(t, string(out), "--- PASS: TestVault_PassphraseDerivationFollowsTheMode")
}

// TestVault_PassphraseDerivationIsAuthenticated proves the derivation record
// is additional data of the wrapped DEK, and that a record whose costs or
// algorithm differ from the ones its version pins is refused.
func TestVault_PassphraseDerivationIsAuthenticated(t *testing.T) {
	k, err := newVaultKeyring(newMemoryDAOs(), "tenant-a", "alice")
	require.NoError(t, err)
	dek := bytes.Repeat([]byte{7}, dekLength)
	f, err := k.wrap(t.Context(), pass(t, "alice"), dek)
	require.NoError(t, err)

	params := derivationOf(t, f)
	kek, err := kdf.NewFIPSAwareHasher().DeriveKeyFromParams([]byte("passphrase-of-alice"), params)
	require.NoError(t, err)
	record, err := json.Marshal(params)
	require.NoError(t, err)
	place := []byte("xkms/staticpw/vault/v1|tenant-a|alice|" + f.ID)

	_, err = aesgcm.DecryptWithAAD(kek, f.WrappedDEK, place)
	require.ErrorIs(t, err, aesgcm.ErrDecryptionFailed, "the wrap opens without its derivation record")
	got, err := aesgcm.DecryptWithAAD(kek, f.WrappedDEK, append(append(place, '|'), record...))
	require.NoError(t, err)
	assert.Equal(t, dek, got)

	for field, value := range map[string]any{"time": 1, "memory_kib": 64, "iterations": 1, "algorithm": "scrypt"} {
		t.Run(field, func(t *testing.T) {
			fields := factorJSON(t, f)
			fields["derivation"].(map[string]any)[field] = value
			_, err := k.unwrap(t.Context(), factorFrom(t, fields), pass(t, "alice").Secret)
			assert.ErrorIs(t, err, kdf.ErrHasherParamsMismatch)
		})
	}
}

// earlierPassphraseFactor returns alice's passphrase factor in the layout that
// names no derivation: the salt and the Argon2id costs beside the wrapped DEK.
func earlierPassphraseFactor(t *testing.T, id string) *vaultFactor {
	t.Helper()
	salt := bytes.Repeat([]byte{3}, 16)
	params := kdf.DefaultParams(kdf.AlgorithmArgon2id)
	params.Salt, params.KeyLength = salt, aesgcm.KeySize
	kek, err := kdf.NewArgon2idAdapter().DeriveKey([]byte("passphrase-of-alice"), params)
	require.NoError(t, err)
	wrapped, err := aesgcm.EncryptWithAAD(kek, bytes.Repeat([]byte{7}, dekLength), []byte("xkms/staticpw/vault/v1|tenant-a|alice|"+id))
	require.NoError(t, err)
	return factorFrom(t, map[string]any{
		"id": id, "type": FactorPassphrase, "created_at": "2026-01-02T03:04:05Z", "salt": salt,
		"argon_time": params.Time, "argon_memory_kib": params.Memory, "argon_threads": params.Threads,
		"wrapped_dek": wrapped,
	})
}

// TestVault_RefusesPassphraseFactorWithoutDerivation proves a factor of the
// earlier layout is refused with an error that says so, and does not keep a
// newer passphrase factor from opening the vault.
func TestVault_RefusesPassphraseFactorWithoutDerivation(t *testing.T) {
	k, err := newVaultKeyring(newMemoryDAOs(), "tenant-a", "alice")
	require.NoError(t, err)
	earlier := earlierPassphraseFactor(t, "0011223344556677")

	_, _, err = unwrapWith(t.Context(), k, []*vaultFactor{earlier}, pass(t, "alice"))
	require.ErrorContains(t, err, "names no key derivation")

	dek := bytes.Repeat([]byte{9}, dekLength)
	newer, err := k.wrap(t.Context(), pass(t, "alice"), dek)
	require.NoError(t, err)
	opened, got, err := unwrapWith(t.Context(), k, []*vaultFactor{earlier, newer}, pass(t, "alice"))
	require.NoError(t, err)
	assert.Equal(t, newer.ID, opened.ID)
	assert.Equal(t, dek, got)
}

// TestWithPassphraseKDFParams_LeavesTheDerivation proves the option cannot
// move a factor off the costs the password hasher pins.
func TestWithPassphraseKDFParams_LeavesTheDerivation(t *testing.T) {
	stores := testutil.NewTenantStores()
	mgr, err := NewTenantPasswordStoreManager(stores, newTestStore(t), WithPassphraseKDFParams(func() *kdf.KDFParams {
		return &kdf.KDFParams{Algorithm: kdf.AlgorithmArgon2id, Memory: 64, Time: 1, Threads: 1, KeyLength: 32}
	}))
	require.NoError(t, err)
	_, err = mgr.EnrollFactor(t.Context(), "tenant-a", "alice", pass(t, "alice"))
	require.NoError(t, err)

	got := derivationOf(t, passphraseFactor(t, mgr, stores))
	want, err := kdf.NewFIPSAwareHasher().NewKeyParams()
	require.NoError(t, err)
	want.Salt = got.Salt
	assert.Equal(t, want, got)
}

// storedRecords returns every record tenant-a holds.
func storedRecords(t *testing.T, stores *testutil.TenantStores) map[string][]byte {
	t.Helper()
	all := map[string][]byte{}
	require.NoError(t, stores.Store("tenant-a").Scan(t.Context(), "", func(key string, value []byte) error {
		all[key] = bytes.Clone(value)
		return nil
	}))
	return all
}

// TestVault_PassphraseRecordAcrossModes enrolls a passphrase in one mode and
// unlocks the vault in the other, each in a process of its own. FIPS mode
// refuses a factor whose record names Argon2id and leaves the store as it is;
// outside FIPS mode a factor whose record names PBKDF2 opens.
func TestVault_PassphraseRecordAcrossModes(t *testing.T) {
	const fileEnv, stepEnv = "XKMS_TEST_RECORD_FILE", "XKMS_TEST_RECORD_STEP"
	step := os.Getenv(stepEnv)
	if step == "" {
		run := func(step, mode, file string) {
			t.Helper()
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestVault_PassphraseRecordAcrossModes$", "-test.v")
			cmd.Env = append(os.Environ(), stepEnv+"="+step, fileEnv+"="+file, "GODEBUG=fips140="+mode)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, string(out))
			require.Contains(t, string(out), "--- PASS: TestVault_PassphraseRecordAcrossModes")
		}
		argon := filepath.Join(t.TempDir(), "argon2id")
		run("write", "off", argon)
		run("refuse", "only", argon)
		pbkdf2 := filepath.Join(t.TempDir(), "pbkdf2")
		run("write", "only", pbkdf2)
		run("open", "off", pbkdf2)
		return
	}

	file := os.Getenv(fileEnv)
	mgr, stores := vaultFixture(t)
	if step == "write" {
		_, err := mgr.EnrollFactor(t.Context(), "tenant-a", "alice", pass(t, "alice"))
		require.NoError(t, err)
		data, err := json.Marshal(storedRecords(t, stores))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(file, data, 0o600))
		return
	}
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	var stored map[string][]byte
	require.NoError(t, json.Unmarshal(data, &stored))
	for key, value := range stored {
		require.NoError(t, stores.Store("tenant-a").Put(t.Context(), key, value))
	}
	algorithm := derivationOf(t, passphraseFactor(t, mgr, stores)).Algorithm
	err = mgr.UnlockUser(t.Context(), "tenant-a", "alice", pass(t, "alice"))
	if step == "open" {
		require.Equal(t, kdf.AlgorithmPBKDF2, algorithm)
		require.NoError(t, err)
		return
	}
	require.Equal(t, kdf.AlgorithmArgon2id, algorithm)
	require.ErrorIs(t, err, kdf.ErrUnsupportedAlgorithm)
	assert.ErrorContains(t, err, "Argon2id")
	assert.ErrorContains(t, err, "FIPS mode")
	assert.Equal(t, stored, storedRecords(t, stores), "the refused factor was changed")
}

// TestVault_Argon2idFactorLeavesNewerFactorUsableInFIPSMode proves a passphrase
// factor made outside FIPS mode, which FIPS mode refuses, does not keep a
// passphrase factor enrolled in FIPS mode from opening the vault.
func TestVault_Argon2idFactorLeavesNewerFactorUsableInFIPSMode(t *testing.T) {
	if !fips140.Enabled() {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestVault_Argon2idFactorLeavesNewerFactorUsableInFIPSMode$", "-test.v")
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		require.Contains(t, string(out), "--- PASS: TestVault_Argon2idFactorLeavesNewerFactorUsableInFIPSMode")
		return
	}
	k, err := newVaultKeyring(newMemoryDAOs(), "tenant-a", "alice")
	require.NoError(t, err)
	dek := bytes.Repeat([]byte{9}, dekLength)
	newer, err := k.wrap(t.Context(), pass(t, "alice"), dek)
	require.NoError(t, err)
	argon, err := kdf.NewPasswordHasher(kdf.HashV1)
	require.NoError(t, err)
	older := *newer
	older.ID = "0011223344556677"
	older.Derivation, err = argon.NewKeyParams()
	require.NoError(t, err)

	_, _, err = unwrapWith(t.Context(), k, []*vaultFactor{&older}, pass(t, "alice"))
	require.ErrorIs(t, err, kdf.ErrUnsupportedAlgorithm)
	opened, got, err := unwrapWith(t.Context(), k, []*vaultFactor{&older, newer}, pass(t, "alice"))
	require.NoError(t, err)
	assert.Equal(t, newer.ID, opened.ID)
	assert.Equal(t, dek, got)
}
