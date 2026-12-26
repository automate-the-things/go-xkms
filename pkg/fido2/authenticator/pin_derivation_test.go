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
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// The names under which the stored state holds the derivation record of the
// Security Officer PIN's key and of the user PIN's key.
const (
	soPINRecordName   = "so_pin_derivation"
	userPINRecordName = "user_pin_derivation"
)

// pinsStateKey is where the stores of these tests keep the state.
const pinsStateKey = "pins/" + stateKey

// pinRecordNames are the records of both PINs.
var pinRecordNames = []string{soPINRecordName, userPINRecordName}

// openStoredState builds an authenticator over a store that holds only the
// given state, or nothing when stored is nil.
func openStoredState(t *testing.T, stored []byte) (*Authenticator, xkms.StorageBackend, error) {
	t.Helper()
	backend := storage.New()
	if stored != nil {
		require.NoError(t, backend.Put(t.Context(), pinsStateKey, bytes.Clone(stored)))
	}
	store, err := NewBackendStorage(backend, "pins/")
	require.NoError(t, err)
	config := DefaultConfig()
	config.UserPresenceHandler = NewAutoGrantHandler()
	config.Storage = store
	auth, err := NewAuthenticator(config)
	return auth, backend, err
}

// saveState persists the state of auth and returns the stored bytes.
func saveState(t *testing.T, auth *Authenticator, backend xkms.StorageBackend) []byte {
	t.Helper()
	require.NoError(t, auth.storage.SaveState(auth.state))
	stored, err := backend.Get(t.Context(), pinsStateKey)
	require.NoError(t, err)
	return stored
}

// storedStateWithPINs returns the stored state of an authenticator that has
// both a Security Officer PIN and a user PIN.
func storedStateWithPINs(t *testing.T) []byte {
	t.Helper()
	auth, backend, err := openStoredState(t, nil)
	require.NoError(t, err)
	require.NoError(t, auth.keyManager.InitializeSOPIN(testSOPIN))
	hash := createUserPINHash(testUserPINString)
	require.NoError(t, auth.keyManager.InitializeUserPIN(hash))
	auth.state.PINSet = true
	auth.state.PINHash = hash
	return saveState(t, auth, backend)
}

// storedPINRecord returns the derivation record the stored state holds under name.
func storedPINRecord(t *testing.T, stored []byte, name string) kdf.PasswordKeyParams {
	t.Helper()
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(stored, &fields))
	require.Contains(t, fields, name, "the stored state names no key derivation")
	var params kdf.PasswordKeyParams
	require.NoError(t, json.Unmarshal(fields[name], &params))
	return params
}

// alterPINRecord returns the stored state after edit changed the record name.
// An edit that returns nil removes the record.
func alterPINRecord(t *testing.T, stored []byte, name string, edit func(record []byte) []byte) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(stored, &fields))
	if edited := edit(fields[name]); edited == nil {
		delete(fields, name)
	} else {
		fields[name] = edited
	}
	altered, err := json.Marshal(fields)
	require.NoError(t, err)
	return altered
}

// TestPINRecords_FollowTheMode sets both PINs and reads the derivation each
// stored record names: Argon2id outside FIPS mode, PBKDF2 inside it. It asserts
// the mode it runs in, and TestPINRecords_InFIPSMode runs it again in FIPS mode.
func TestPINRecords_FollowTheMode(t *testing.T) {
	withShippedPINHasher(t)
	stored := storedStateWithPINs(t)
	want := kdf.AlgorithmArgon2id
	if fips140.Enabled() {
		want = kdf.AlgorithmPBKDF2
	}
	for _, name := range pinRecordNames {
		assert.Equal(t, want, storedPINRecord(t, stored, name).Algorithm, name)
	}

	auth, _, err := openStoredState(t, stored)
	require.NoError(t, err)
	require.NoError(t, auth.keyManager.UnlockWithSOPIN(testSOPIN))
	auth.keyManager.Lock()
	require.NoError(t, auth.keyManager.UnlockWithUserPIN(createUserPINHash(testUserPINString)))
}

// TestPINRecords_InFIPSMode runs the test above in a process of its own: the
// mode is fixed when a process starts.
func TestPINRecords_InFIPSMode(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPINRecords_FollowTheMode$", "-test.v")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	assert.Contains(t, string(out), "--- PASS: TestPINRecords_FollowTheMode")
}

// TestPINRecords_AcrossModes sets both PINs in one mode and opens the stored
// state in the other, each in a process of its own. FIPS mode refuses a state
// in which either PIN's record names Argon2id and leaves it as it is; outside
// FIPS mode a state whose records name PBKDF2 opens and both PINs unlock it.
func TestPINRecords_AcrossModes(t *testing.T) {
	const fileEnv, stepEnv = "XKMS_TEST_RECORD_FILE", "XKMS_TEST_RECORD_STEP"
	step := os.Getenv(stepEnv)
	if step == "" {
		run := func(step, mode, file string) {
			t.Helper()
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPINRecords_AcrossModes$", "-test.v")
			cmd.Env = append(os.Environ(), stepEnv+"="+step, fileEnv+"="+file, "GODEBUG=fips140="+mode)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", out)
			require.Contains(t, string(out), "--- PASS: TestPINRecords_AcrossModes")
		}
		dir := t.TempDir()
		argon2id, pbkdf2 := filepath.Join(dir, "argon2id"), filepath.Join(dir, "pbkdf2")
		run("write", "off", argon2id)
		run("write", "only", pbkdf2)
		run("open", "off", pbkdf2)
		// Each PIN alone: the other PIN's record is the one FIPS mode wrote.
		fromFIPS, err := os.ReadFile(pbkdf2)
		require.NoError(t, err)
		fromOutside, err := os.ReadFile(argon2id)
		require.NoError(t, err)
		for _, name := range pinRecordNames {
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(fromOutside, &fields))
			mixed := filepath.Join(dir, name)
			require.NoError(t, os.WriteFile(mixed, alterPINRecord(t, fromFIPS, name, func([]byte) []byte {
				return fields[name]
			}), 0o600))
			run("refuse", "only", mixed)
		}
		return
	}

	withShippedPINHasher(t)
	file := os.Getenv(fileEnv)
	if step == "write" {
		require.NoError(t, os.WriteFile(file, storedStateWithPINs(t), 0o600))
		return
	}
	stored, err := os.ReadFile(file)
	require.NoError(t, err)
	auth, backend, err := openStoredState(t, stored)
	if step == "open" {
		require.NoError(t, err)
		for _, name := range pinRecordNames {
			require.Equal(t, kdf.AlgorithmPBKDF2, storedPINRecord(t, stored, name).Algorithm, name)
		}
		require.NoError(t, auth.keyManager.UnlockWithSOPIN(testSOPIN))
		auth.keyManager.Lock()
		require.NoError(t, auth.keyManager.UnlockWithUserPIN(createUserPINHash(testUserPINString)))
		return
	}
	require.ErrorIs(t, err, kdf.ErrUnsupportedAlgorithm)
	assert.ErrorContains(t, err, "Argon2id")
	assert.ErrorContains(t, err, "FIPS mode")
	assert.Nil(t, auth)
	after, err := backend.Get(t.Context(), pinsStateKey)
	require.NoError(t, err)
	assert.Equal(t, stored, after, "the refused state was changed")
}

// TestNewAuthenticator_RefusesPINRecord opens a stored state in which one
// PIN's record cannot be used. That is an error, and never a state without a
// PIN: such a state would accept a new one.
func TestNewAuthenticator_RefusesPINRecord(t *testing.T) {
	stored := storedStateWithPINs(t)
	cost, weaker := `"time":3`, `"time":1`
	if fips140.Enabled() {
		cost, weaker = `"iterations":600000`, `"iterations":100000`
	}
	tests := []struct {
		name string
		edit func(record []byte) []byte
		want error
	}{
		{"earlier layout", func([]byte) []byte { return nil }, ErrInvalidWrappedData},
		{"altered costs", func(r []byte) []byte {
			return bytes.Replace(r, []byte(cost), []byte(weaker), 1)
		}, kdf.ErrHasherParamsMismatch},
		{"unknown version", func(r []byte) []byte {
			return bytes.Replace(r, []byte(`"version":`), []byte(`"version":9`), 1)
		}, kdf.ErrHasherInvalidVersion},
	}
	for _, name := range pinRecordNames {
		for _, tt := range tests {
			t.Run(name+"/"+tt.name, func(t *testing.T) {
				altered := alterPINRecord(t, stored, name, tt.edit)
				auth, _, err := openStoredState(t, altered)
				require.ErrorIs(t, err, tt.want)
				assert.Nil(t, auth)
				assert.NotErrorIs(t, err, ErrSOPINNotSet)
				assert.NotErrorIs(t, err, ErrKeyManagerUserPINNotSet)
				assert.NotErrorIs(t, err, ErrStateNotFound)
			})
		}
		t.Run(name+"/unreadable", func(t *testing.T) {
			altered := alterPINRecord(t, stored, name, func([]byte) []byte { return []byte(`"cut"`) })
			auth, _, err := openStoredState(t, altered)
			var incompatible ErrIncompatibleState
			require.ErrorAs(t, err, &incompatible)
			assert.Nil(t, auth)
		})
	}
}

// TestUnlock_RefusesAlteredPINRecord alters the salt of one PIN's record. The
// record still names an accepted derivation, so the state opens, and the PIN
// that is right does not unlock it.
func TestUnlock_RefusesAlteredPINRecord(t *testing.T) {
	stored := storedStateWithPINs(t)
	alter := func(name string) *Authenticator {
		params := storedPINRecord(t, stored, name)
		params.Salt[0] ^= 1
		record, err := json.Marshal(params)
		require.NoError(t, err)
		auth, _, err := openStoredState(t, alterPINRecord(t, stored, name, func([]byte) []byte { return record }))
		require.NoError(t, err)
		return auth
	}
	assert.ErrorIs(t, alter(soPINRecordName).keyManager.UnlockWithSOPIN(testSOPIN), ErrSOPINInvalid)
	assert.ErrorIs(t, alter(userPINRecordName).keyManager.UnlockWithUserPIN(createUserPINHash(testUserPINString)), ErrKeyUnwrapFailed)
}

// TestWrappedKeys_AuthenticateTheirPINRecord opens each PIN's wrapped key with
// the right key and without the record it was derived by. The record is part of
// what the wrap authenticates, so that fails.
func TestWrappedKeys_AuthenticateTheirPINRecord(t *testing.T) {
	auth, _, err := openStoredState(t, storedStateWithPINs(t))
	require.NoError(t, err)
	km := auth.keyManager

	require.NoError(t, km.UnlockWithSOPIN(testSOPIN))
	_, err = unwrapIntoProtected(km.smk, km.state.WrappedAK)
	assert.ErrorIs(t, err, ErrKeyUnwrapFailed)

	km.Lock()
	require.NoError(t, km.UnlockWithUserPIN(createUserPINHash(testUserPINString)))
	_, err = unwrapIntoProtected(km.umk, km.state.WrappedCMKUser)
	assert.ErrorIs(t, err, ErrKeyUnwrapFailed)
}

// TestUserPIN_UnlocksAfterSOPINChange changes the Security Officer PIN and
// unlocks with the user PIN, whose record names a salt of its own.
func TestUserPIN_UnlocksAfterSOPINChange(t *testing.T) {
	auth, backend, err := openStoredState(t, storedStateWithPINs(t))
	require.NoError(t, err)
	smk, err := auth.state.SOPINManager.BeginVerify(testSOPIN)
	require.NoError(t, err)
	require.NoError(t, auth.keyManager.ChangeSOPIN(smk, testSOPIN2))

	reopened, _, err := openStoredState(t, saveState(t, auth, backend))
	require.NoError(t, err)
	require.NoError(t, reopened.keyManager.UnlockWithUserPIN(createUserPINHash(testUserPINString)))
	reopened.keyManager.Lock()
	require.NoError(t, reopened.keyManager.UnlockWithSOPIN(testSOPIN2))
}

// TestUnlockWithSOPIN_UnreadableRecordSpendsNoRetry unlocks a state whose
// Security Officer PIN is set and names no derivation. No PIN was tried, so no
// attempt is charged.
func TestUnlockWithSOPIN_UnreadableRecordSpendsNoRetry(t *testing.T) {
	state, config := createTestKeyManagerState()
	state.SOPINManager = NewSOPINManager()
	state.SOPINManager.IsSet = true
	state.SOPINManager.Salt = bytes.Repeat([]byte{0x5a}, SOPINSaltSize)
	state.WrappedAK = make([]byte, 60)

	err := NewKeyManager(state, config).UnlockWithSOPIN(testSOPIN)
	require.ErrorIs(t, err, ErrInvalidWrappedData)
	assert.NotErrorIs(t, err, ErrSOPINNotSet)
	assert.Equal(t, DefaultSOPINMaxRetries, state.SOPINManager.Retries())
}
