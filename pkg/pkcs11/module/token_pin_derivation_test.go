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

package module

import (
	"bytes"
	"crypto/fips140"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"
)

// storedPINDerivation returns the derivation record of a stored PIN verifier,
// read from its layout: version, record length, record, 32-byte tag.
func storedPINDerivation(t *testing.T, stored []byte) *kdf.PasswordKeyParams {
	t.Helper()
	require.Greater(t, len(stored), 3)
	require.Equal(t, byte(0x02), stored[0], "the stored PIN verifier names no key derivation")
	size := int(binary.BigEndian.Uint16(stored[1:3]))
	require.Len(t, stored, 3+size+32)
	var params kdf.PasswordKeyParams
	require.NoError(t, json.Unmarshal(stored[3:3+size], &params))
	return &params
}

// TestTokenPIN_DerivationFollowsTheMode proves setting a token PIN records the
// derivation of the mode the process runs in, and that the PIN verifies.
func TestTokenPIN_DerivationFollowsTheMode(t *testing.T) {
	withProductionPINHashCost(t)
	want := kdf.AlgorithmArgon2id
	if fips140.Enabled() {
		want = kdf.AlgorithmPBKDF2
	}

	token := &Token{}
	require.NoError(t, token.SetSOPin("so-pin-1234"))
	require.NoError(t, token.SetUserPin("user-pin-1234"))
	assert.Equal(t, want, storedPINDerivation(t, token.SOPinHash).Algorithm)
	assert.Equal(t, want, storedPINDerivation(t, token.UserPinHash).Algorithm)

	assert.True(t, token.VerifySOPin("so-pin-1234"))
	assert.True(t, token.VerifyUserPin("user-pin-1234"))
	assert.False(t, token.VerifyUserPin("so-pin-1234"))
}

// TestTokenPIN_DerivationInFIPSMode runs the test above, and the ones that hold
// the shipped cost, in a process of their own: FIPS mode is fixed when a
// process starts.
func TestTokenPIN_DerivationInFIPSMode(t *testing.T) {
	names := []string{
		"TestTokenPIN_DerivationFollowsTheMode",
		"TestPINDerivationUsesProductionParameters",
		"TestPINHashCostIsProductionByDefault",
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^("+strings.Join(names, "|")+")$", "-test.v")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	for _, name := range names {
		assert.Contains(t, string(out), "--- PASS: "+name)
	}
}

// TestTokenPIN_DerivationIsAuthenticated proves the verifier covers its
// derivation record: a record that spells the same derivation with other bytes
// no longer verifies the PIN.
func TestTokenPIN_DerivationIsAuthenticated(t *testing.T) {
	stored := mustHashPin("user-pin-1234")
	params := storedPINDerivation(t, stored)
	require.True(t, verifyPin(stored, "user-pin-1234"))

	respelled := bytes.Replace(stored, []byte(`"salt"`), []byte(`"Salt"`), 1)
	require.Equal(t, params, storedPINDerivation(t, respelled))
	assert.False(t, verifyPin(respelled, "user-pin-1234"))
}

// TestTokenPIN_AlteredCostsAreRefused proves a record whose costs differ from
// the ones its version pins is refused before anything is derived from it.
func TestTokenPIN_AlteredCostsAreRefused(t *testing.T) {
	withProductionPINHashCost(t)
	params, err := pinHasher.NewKeyParams()
	require.NoError(t, err)
	params.Time--
	_, err = derivePinKey("user-pin-1234", params)
	require.ErrorIs(t, err, kdf.ErrHasherParamsMismatch)

	stored := mustHashPin("user-pin-1234")
	altered := bytes.Replace(stored, []byte(`"time":3`), []byte(`"time":2`), 1)
	require.NotEqual(t, stored, altered)
	assert.False(t, verifyPin(altered, "user-pin-1234"))
}

// startStoredToken starts a module whose token state is kept in dir.
func startStoredToken(t *testing.T, dir string) (*Module, CK_RV) {
	t.Helper()
	m, err := New(WithClient(newMockClient()), WithConfig(&Config{StorageType: StorageTypeFile, StoragePath: dir}))
	require.NoError(t, err)
	return m, m.Initialize(nil)
}

// refuseStoredToken starts a module whose token state is kept in dir, requires
// that it refuses, and returns it with the one refusal it logged.
func refuseStoredToken(t *testing.T, dir string) (*Module, error) {
	t.Helper()
	captured := captureRefusals(t)
	m, rv := startStoredToken(t, dir)
	require.Equal(t, CKR_DEVICE_ERROR, rv)
	require.False(t, m.IsInitialized())
	require.Len(t, captured.refusals, 1)
	return m, captured.refusals[0]
}

// storeTokenPINs persists a token whose PINs are so-pin-1234 and user-pin-1234,
// after change has altered the verifiers it stores.
func storeTokenPINs(t *testing.T, change func(*Token)) string {
	t.Helper()
	dir := t.TempDir()
	storeTokenPINsIn(t, dir, change)
	return dir
}

// storeTokenPINsIn is storeTokenPINs with the token state kept in dir.
func storeTokenPINsIn(t *testing.T, dir string, change func(*Token)) {
	t.Helper()
	m, rv := startStoredToken(t, dir)
	require.Equal(t, CKR_OK, rv)
	require.Equal(t, CKR_OK, m.InitToken(0, []byte("so-pin-1234"), "Token"))
	slot, err := m.slotManager.GetSlot(0)
	require.NoError(t, err)
	require.NoError(t, slot.Token.SetUserPin("user-pin-1234"))
	change(slot.Token)
	require.NoError(t, m.saveTokenState(0))
	require.Equal(t, CKR_OK, m.Finalize())
}

// tokenPINs names the two verifiers a token stores.
var tokenPINs = map[string]func(*Token) *[]byte{
	"SO PIN":   func(token *Token) *[]byte { return &token.SOPinHash },
	"user PIN": func(token *Token) *[]byte { return &token.UserPinHash },
}

// TestInitialize_RefusesPINVerifierWithoutDerivation proves a persisted token
// whose PIN verifier is in the earlier layout -- a salt and a key, with no
// derivation named -- is refused with an error that says so.
func TestInitialize_RefusesPINVerifierWithoutDerivation(t *testing.T) {
	earlier := append([]byte{0x01, 16}, bytes.Repeat([]byte{0x42}, 16+32)...)
	for name, verifier := range tokenPINs {
		t.Run(name, func(t *testing.T) {
			dir := storeTokenPINs(t, func(token *Token) { *verifier(token) = earlier })
			m, refusal := refuseStoredToken(t, dir)
			assert.ErrorContains(t, refusal, "names no key derivation")
			assert.ErrorContains(t, m.LastStorageError(), "names no key derivation")
		})
	}
}

// TestInitialize_RefusesUnreadablePINVerifier proves a persisted verifier that
// was cut or damaged stops the token with an error, and is never taken for a
// PIN that was not set.
func TestInitialize_RefusesUnreadablePINVerifier(t *testing.T) {
	damage := map[string]func([]byte) []byte{
		"cut to nothing":             func([]byte) []byte { return nil },
		"cut to its version":         func(stored []byte) []byte { return stored[:1] },
		"cut in the record":          func(stored []byte) []byte { return stored[:20] },
		"cut in the tag":             func(stored []byte) []byte { return stored[:len(stored)-1] },
		"record that does not parse": func(stored []byte) []byte { stored[3] = 'x'; return stored },
		"unknown version":            func(stored []byte) []byte { stored[0] = 0x7f; return stored },
	}
	for pin, verifier := range tokenPINs {
		for name, change := range damage {
			t.Run(pin+" "+name, func(t *testing.T) {
				dir := storeTokenPINs(t, func(token *Token) {
					stored := verifier(token)
					*stored = change(bytes.Clone(*stored))
				})
				m, refusal := refuseStoredToken(t, dir)
				assert.ErrorIs(t, refusal, errPINVerifierUnreadable)
				assert.ErrorIs(t, m.LastStorageError(), errPINVerifierUnreadable)
			})
		}
	}
}

// TestInitialize_RefusesUnreadableTokenRecord proves the same for the record
// the verifiers are stored in, and that a module which was refused starts once
// the record reads back.
func TestInitialize_RefusesUnreadableTokenRecord(t *testing.T) {
	m, err := New(WithClient(newMockClient()), WithConfig(&Config{StorageType: StorageTypeFile, StoragePath: t.TempDir()}))
	require.NoError(t, err)
	require.NoError(t, m.initializeStorage())
	ctx := t.Context()
	require.NoError(t, m.storage.backend.Put(ctx, prefixToken+"0", []byte("{cut")))

	captured := captureRefusals(t)
	assert.Equal(t, CKR_DEVICE_ERROR, m.Initialize(nil))
	require.Len(t, captured.refusals, 1)
	assert.ErrorContains(t, captured.refusals[0], "load persisted token state")

	require.NoError(t, m.storage.backend.Delete(ctx, prefixToken+"0"))
	assert.Equal(t, CKR_OK, m.Initialize(nil))
	assert.Len(t, captured.refusals, 1, "the start that succeeded logged a refusal")
}

// TestLogin_RefusesChangedPINDerivation proves a persisted verifier whose
// derivation record still parses but was changed refuses the right PIN as a
// wrong one, at the shipped cost.
func TestLogin_RefusesChangedPINDerivation(t *testing.T) {
	withProductionPINHashCost(t)
	changes := map[string][2]string{
		"costs":     {`"time":3`, `"time":2`},
		"algorithm": {`"algorithm":"Argon2id"`, `"algorithm":"Argon2xx"`},
		"spelling":  {`"salt"`, `"Salt"`},
	}
	users := map[string]struct {
		userType UserType
		pin      string
	}{
		"SO PIN":   {CKU_SO, "so-pin-1234"},
		"user PIN": {CKU_USER, "user-pin-1234"},
	}
	for name, change := range changes {
		for pin, user := range users {
			t.Run(pin+" "+name, func(t *testing.T) {
				dir := storeTokenPINs(t, func(token *Token) {
					stored := tokenPINs[pin](token)
					changed := bytes.Replace(*stored, []byte(change[0]), []byte(change[1]), 1)
					require.NotEqual(t, *stored, changed)
					*stored = changed
				})
				m, rv := startStoredToken(t, dir)
				require.Equal(t, CKR_OK, rv)
				session, rv := m.OpenSession(0, CKF_SERIAL_SESSION|CKF_RW_SESSION)
				require.Equal(t, CKR_OK, rv)
				assert.Equal(t, CKR_PIN_INCORRECT, m.Login(session, user.userType, []byte(user.pin)))
			})
		}
	}
}

// storedTokenRecord returns the token record kept in dir.
func storedTokenRecord(t *testing.T, dir string) []byte {
	t.Helper()
	m, err := New(WithClient(newMockClient()), WithConfig(&Config{StorageType: StorageTypeFile, StoragePath: dir}))
	require.NoError(t, err)
	require.NoError(t, m.initializeStorage())
	record, err := m.storage.backend.Get(t.Context(), prefixToken+"0")
	require.NoError(t, err)
	return record
}

// TestInitialize_PINRecordsAcrossModes stores a token's PINs in one mode and
// starts the token in the other, each in a process of its own. FIPS mode
// refuses, at C_Initialize, a token whose records name Argon2id and leaves them
// as they are; outside FIPS mode a token whose records name PBKDF2 takes its
// PINs.
func TestInitialize_PINRecordsAcrossModes(t *testing.T) {
	const dirEnv, stepEnv = "XKMS_TEST_TOKEN_DIR", "XKMS_TEST_TOKEN_STEP"
	step := os.Getenv(stepEnv)
	if step == "" {
		run := func(step, mode, dir string) {
			t.Helper()
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestInitialize_PINRecordsAcrossModes$", "-test.v")
			cmd.Env = append(os.Environ(), stepEnv+"="+step, dirEnv+"="+dir, "GODEBUG=fips140="+mode)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, string(out))
			require.Contains(t, string(out), "--- PASS: TestInitialize_PINRecordsAcrossModes")
		}
		argon := t.TempDir()
		run("write", "off", argon)
		run("refuse", "only", argon)
		pbkdf2 := t.TempDir()
		run("write", "only", pbkdf2)
		run("open", "off", pbkdf2)
		return
	}

	withProductionPINHashCost(t)
	dir := os.Getenv(dirEnv)
	if step == "write" {
		storeTokenPINsIn(t, dir, func(*Token) {})
		return
	}
	if step == "refuse" {
		before := storedTokenRecord(t, dir)
		m, refusal := refuseStoredToken(t, dir)
		for _, err := range []error{refusal, m.LastStorageError()} {
			require.ErrorIs(t, err, kdf.ErrUnsupportedAlgorithm)
			assert.ErrorContains(t, err, "Argon2id")
			assert.ErrorContains(t, err, "FIPS mode")
		}
		assert.Equal(t, before, storedTokenRecord(t, dir), "the refused token record was changed")
		return
	}
	m, rv := startStoredToken(t, dir)
	require.Equal(t, CKR_OK, rv)
	slot, err := m.slotManager.GetSlot(0)
	require.NoError(t, err)
	require.Equal(t, kdf.AlgorithmPBKDF2, storedPINDerivation(t, slot.Token.UserPinHash).Algorithm)
	session, rv := m.OpenSession(0, CKF_SERIAL_SESSION|CKF_RW_SESSION)
	require.Equal(t, CKR_OK, rv)
	assert.Equal(t, CKR_OK, m.Login(session, CKU_USER, []byte("user-pin-1234")))
	assert.Equal(t, CKR_OK, m.Logout(session))
	assert.Equal(t, CKR_OK, m.Login(session, CKU_SO, []byte("so-pin-1234")))
}

// TestInitialize_RefusesEitherArgon2idPINInFIPSMode proves one record that names
// Argon2id is enough for FIPS mode to refuse the token, whichever PIN it is.
func TestInitialize_RefusesEitherArgon2idPINInFIPSMode(t *testing.T) {
	if !fips140.Enabled() {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestInitialize_RefusesEitherArgon2idPINInFIPSMode$", "-test.v")
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		require.Contains(t, string(out), "--- PASS: TestInitialize_RefusesEitherArgon2idPINInFIPSMode")
		return
	}
	withProductionPINHashCost(t)
	argon, err := kdf.NewPasswordHasher(kdf.HashV1)
	require.NoError(t, err)
	params, err := argon.NewKeyParams()
	require.NoError(t, err)
	record, err := json.Marshal(params)
	require.NoError(t, err)
	stored := binary.BigEndian.AppendUint16([]byte{0x02}, uint16(len(record)))
	stored = append(append(stored, record...), bytes.Repeat([]byte{0x42}, 32)...)
	for name, verifier := range tokenPINs {
		t.Run(name, func(t *testing.T) {
			dir := storeTokenPINs(t, func(token *Token) { *verifier(token) = stored })
			_, refusal := refuseStoredToken(t, dir)
			assert.ErrorIs(t, refusal, kdf.ErrUnsupportedAlgorithm)
		})
	}
}
