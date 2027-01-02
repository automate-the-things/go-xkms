//go:build softhsm

package pkcs11

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The tests of this file open a token of SoftHSM, which they make through the
// loader itself: they need neither cgo nor a tool. SOFTHSM2_LIB names the
// module (scripts/softhsm-lib.sh); without it they fail.
//
// Two refusals are shown on the fake token only, since SoftHSM discloses every
// attribute and has no protected authentication path.

// What the tests need of pkcs11t.h to make a token, and the provider does not.
const (
	softUserSO           ulong = 0
	softTokenInitialized ulong = 0x400
	softRWUser           ulong = 3
	softRWPublic         ulong = 2
	softAESKeyGen        ulong = 0x1080
	softGenericKeyGen    ulong = 0x350
	softPINIncorrect     ulong = 0x0A0

	softSOPIN = "battery-staple"
)

// softToken is a token of SoftHSM and a session of the test with it, which is
// logged out once the keys are made.
type softToken struct {
	path    string
	module  *module
	slot    ulong
	serial  string
	session ulong
}

// softModule loads SoftHSM with a directory of its own for its tokens.
func softModule(t *testing.T) (string, *module) {
	t.Helper()
	path := os.Getenv("SOFTHSM2_LIB")
	require.NotEmpty(t, path, "SOFTHSM2_LIB names no module: run make test-enclaveprovider-pkcs11")
	dir := t.TempDir()
	tokens, conf := filepath.Join(dir, "tokens"), filepath.Join(dir, "softhsm2.conf")
	require.NoError(t, os.Mkdir(tokens, 0o700))
	require.NoError(t, os.WriteFile(conf, []byte("directories.tokendir = "+tokens+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0o600))
	t.Setenv("SOFTHSM2_CONF", conf)
	m, err := openModule(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.close()) })
	return path, m
}

// must calls a function of the module, which has to answer CKR_OK.
func (s *softToken) must(t *testing.T, f function, args ...uintptr) {
	t.Helper()
	require.NoError(t, answered(f, s.module.call(f, args...)))
}

// withText calls fn with the address and the length of text in locked memory.
func withText(t *testing.T, text string, fn func(address, size uintptr)) {
	t.Helper()
	require.NoError(t, withLocked(func(l *[64]byte) error {
		fn(addressOf(l), uintptr(copy(l[:], text)))
		return nil
	}))
}

// newSoftToken makes a token with the label, the user PIN fakePIN and no key.
// At the end of the test it initializes the token anew, which SoftHSM refuses
// while a session with it is open: a Token or a refused Open left none.
func newSoftToken(t *testing.T, path string, m *module, label string) *softToken {
	t.Helper()
	s := &softToken{path: path, module: m}
	initialize := func() {
		withText(t, softSOPIN, func(pin, size uintptr) {
			withText(t, label+string(bytes.Repeat([]byte(" "), 32-len(label))), func(padded, _ uintptr) {
				s.must(t, fnInitToken, uintptr(s.slot), pin, size, padded)
			})
		})
	}
	s.slot = s.freeSlot(t)
	initialize()
	info := s.info(t, s.slot)
	s.serial = string(bytes.TrimRight(info.serialNumber[:], " "))

	var err error
	s.session, err = s.open(t)
	require.NoError(t, err)
	withText(t, softSOPIN, func(pin, size uintptr) {
		s.must(t, fnLogin, uintptr(s.session), uintptr(softUserSO), pin, size)
	})
	withText(t, fakePIN, func(pin, size uintptr) { s.must(t, fnInitPIN, uintptr(s.session), pin, size) })
	s.must(t, fnLogout, uintptr(s.session))
	t.Cleanup(func() {
		s.must(t, fnCloseSession, uintptr(s.session))
		initialize()
	})
	return s
}

// freeSlot is the slot SoftHSM keeps for the next token. It adds one when it
// is asked for the number of slots.
func (s *softToken) freeSlot(t *testing.T) ulong {
	t.Helper()
	var slots []ulong
	require.NoError(t, withLocked(func(l *struct {
		slots [16]ulong
		count ulong
	}) error {
		s.must(t, fnGetSlotList, 1, 0, addressOf(&l.count))
		l.count = 16
		s.must(t, fnGetSlotList, 1, addressOf(&l.slots), addressOf(&l.count))
		slots = append(slots, l.slots[:l.count]...)
		return nil
	}))
	for _, slot := range slots {
		if info := s.info(t, slot); info.flags&softTokenInitialized == 0 {
			return slot
		}
	}
	t.Fatal("SoftHSM has no slot for another token")
	return 0
}

func (s *softToken) info(t *testing.T, slot ulong) (info tokenInfo) {
	t.Helper()
	require.NoError(t, withLocked(func(l *tokenInfo) error {
		s.must(t, fnGetTokenInfo, uintptr(slot), addressOf(l))
		info = *l
		return nil
	}))
	return info
}

func (s *softToken) open(t *testing.T) (session ulong, err error) {
	t.Helper()
	err = withLocked(func(handle *ulong) error {
		rv := s.module.call(fnOpenSession, uintptr(s.slot), uintptr(ckfSerialSession|ckfRWSession), 0, 0, addressOf(handle))
		session = *handle
		return answered(fnOpenSession, rv)
	})
	return session, err
}

// state is the CK_STATE of the test's session: whether the process is logged
// in to the token.
func (s *softToken) state(t *testing.T) (state ulong) {
	t.Helper()
	require.NoError(t, withLocked(func(info *struct{ slot, state, flags, deviceError ulong }) error {
		s.must(t, fnGetSessionInfo, uintptr(s.session), addressOf(info))
		state = info.state
		return nil
	}))
	return state
}

// generate has the token make a key like the one Open wants, with the
// attributes of change in place of its own, and ends the login it took.
func (s *softToken) generate(t *testing.T, kind ulong, change fakeObject) {
	t.Helper()
	s.generateLoggedIn(t, kind, change)
	s.must(t, fnLogout, uintptr(s.session))
}

// generateLoggedIn is generate, and leaves the test's session logged in.
func (s *softToken) generateLoggedIn(t *testing.T, kind ulong, change fakeObject) {
	t.Helper()
	object := newFakeKey(fakeKeyID)
	for kind, value := range change {
		object[kind] = value
	}
	withText(t, fakePIN, func(pin, size uintptr) {
		s.must(t, fnLogin, uintptr(s.session), uintptr(ckuUser), pin, size)
	})
	require.NoError(t, withLocked(func(l *struct {
		mechanism mechanism
		handle    ulong
		template  [16]attribute
		values    [16][32]byte
	}) error {
		l.mechanism.mechanism = kind
		n := 0
		for kind, value := range object {
			l.template[n] = attribute{kind: kind, value: addressOf(&l.values[n]), valueLen: ulong(copy(l.values[n][:], value))}
			n++
		}
		s.must(t, fnGenerateKey, uintptr(s.session), addressOf(&l.mechanism), addressOf(&l.template), uintptr(n), addressOf(&l.handle))
		return nil
	}))
}

func (s *softToken) config(t *testing.T) Config {
	t.Helper()
	return Config{Module: s.path, TokenLabel: fakeLabel, KeyID: fakeKeyID, PIN: newPIN(t, fakePIN)}
}

// refuse asserts that Open refuses the token, wipes the PIN and names it in no
// error. A refusal of the key comes after the login, which then stays with the
// test's own session, and refuse ends it. No other refusal leaves a login.
func (s *softToken) refuse(t *testing.T, config Config) error {
	t.Helper()
	err := s.refuseAnyLogin(t, config)
	if errors.Is(err, ErrKeyNotFound) || errors.Is(err, ErrKeyAmbiguous) || errors.Is(err, ErrKeyRefused) {
		require.Equal(t, softRWUser, s.state(t), "a refused Open logged out")
		s.must(t, fnLogout, uintptr(s.session))
	}
	require.Equal(t, softRWPublic, s.state(t), "a refused Open left a login it did not make")
	return err
}

// refuseAnyLogin is refuse without the look at the login.
func (s *softToken) refuseAnyLogin(t *testing.T, config Config) error {
	t.Helper()
	token, err := Open(context.Background(), config)
	require.Error(t, err)
	require.Nil(t, token)
	if config.PIN != nil {
		requireWiped(t, config.PIN)
	}
	require.NotContains(t, err.Error(), fakePIN)
	return err
}

func newSoft(t *testing.T) *softToken {
	t.Helper()
	path, m := softModule(t)
	return newSoftToken(t, path, m, fakeLabel)
}

// TestOpen_OnSoftHSM: the token is opened by its label and by its serial
// number, twice in the process, and each refusal that needs no unsuitable key
// is given.
func TestOpen_OnSoftHSM(t *testing.T) {
	path, m := softModule(t)
	s := newSoftToken(t, path, m, fakeLabel)
	other := newSoftToken(t, path, m, "other")
	s.generate(t, softAESKeyGen, nil)
	other.generate(t, softAESKeyGen, nil)

	t.Run("opened", func(t *testing.T) {
		first := s.config(t)
		one, err := Open(context.Background(), first)
		require.NoError(t, err)
		requireWiped(t, first.PIN)
		require.Equal(t, s.slot, one.slot)
		require.Equal(t, softRWUser, s.state(t))

		second := s.config(t)
		second.TokenLabel, second.TokenSerial = "", s.serial
		two, err := Open(context.Background(), second)
		require.NoError(t, err)
		requireWiped(t, second.PIN)
		require.Equal(t, one.key, two.key)

		require.NoError(t, one.Close())
		require.Equal(t, softRWUser, s.state(t), "Close ended the login of the other Token")
		require.NoError(t, two.sessions.use(context.Background(), func(session ulong) error {
			_, err := findKey(two.module, session, fakeKeyID, 256)
			return err
		}))
		require.NoError(t, two.Close())
		s.must(t, fnLogout, uintptr(s.session))
	})

	for name, tc := range map[string]struct {
		change func(*Config)
		reason error
	}{
		"no such token":   {func(c *Config) { c.TokenLabel = "absent" }, ErrTokenNotFound},
		"another serial":  {func(c *Config) { c.TokenSerial = other.serial }, ErrTokenNotFound},
		"no PIN":          {func(c *Config) { c.PIN = nil }, ErrPINRequired},
		"no such key":     {func(c *Config) { c.KeyID = []byte{0xa1} }, ErrKeyNotFound},
		"another size":    {func(c *Config) { c.KeyBits = 128 }, ErrKeyRefused},
		"other mechanism": {func(c *Config) { c.Mechanism = 0x1082 }, ErrMechanismUnsupported},
	} {
		t.Run(name, func(t *testing.T) {
			config := s.config(t)
			tc.change(&config)
			require.ErrorIs(t, s.refuse(t, config), tc.reason)
		})
	}

	t.Run("wrong PIN", func(t *testing.T) {
		config := s.config(t)
		config.PIN = newPIN(t, "not-"+fakePIN)
		require.True(t, failedWith(s.refuse(t, config), softPINIncorrect))
	})

	t.Run("two tokens", func(t *testing.T) {
		newSoftToken(t, path, m, fakeLabel)
		require.ErrorIs(t, s.refuse(t, s.config(t)), ErrTokenAmbiguous)
	})
}

// TestOpen_ExtractableKeyRefused_OnSoftHSM: a key that can leave the token is
// refused.
func TestOpen_ExtractableKeyRefused_OnSoftHSM(t *testing.T) {
	refuseSoftKey(t, softAESKeyGen, fakeObject{ckaExtractable: {1}}, "CKA_EXTRACTABLE")
}

// TestOpen_NotSensitiveKeyRefused_OnSoftHSM: a key whose value can be read is
// refused.
func TestOpen_NotSensitiveKeyRefused_OnSoftHSM(t *testing.T) {
	refuseSoftKey(t, softAESKeyGen, fakeObject{ckaSensitive: {0}}, "CKA_SENSITIVE")
}

// TestOpen_OtherKeysRefused_OnSoftHSM: the refusals of the remaining
// attributes, and of two keys with one CKA_ID.
func TestOpen_OtherKeysRefused_OnSoftHSM(t *testing.T) {
	for name, tc := range map[string]struct {
		kind      ulong
		change    fakeObject
		attribute string
	}{
		"another type":  {softGenericKeyGen, fakeObject{ckaKeyType: number(0x10)}, "CKA_KEY_TYPE"},
		"another size":  {softAESKeyGen, fakeObject{ckaValueLen: number(16)}, "CKA_VALUE_LEN"},
		"encrypts only": {softAESKeyGen, fakeObject{ckaDecrypt: {0}}, "CKA_DECRYPT"},
		"decrypts only": {softAESKeyGen, fakeObject{ckaEncrypt: {0}}, "CKA_ENCRYPT"},
	} {
		t.Run(name, func(t *testing.T) { refuseSoftKey(t, tc.kind, tc.change, tc.attribute) })
	}
	t.Run("a session object", func(t *testing.T) {
		// A private session object ends with the login, so the test keeps its own.
		s := newSoft(t)
		s.generateLoggedIn(t, softAESKeyGen, fakeObject{ckaToken: {0}})
		requireKeyRefused(t, s.refuseAnyLogin(t, s.config(t)), "CKA_TOKEN")
		require.Equal(t, softRWUser, s.state(t), "a refused Open ended the login of another")
		s.must(t, fnLogout, uintptr(s.session))
	})
	t.Run("two keys", func(t *testing.T) {
		s := newSoft(t)
		s.generate(t, softAESKeyGen, nil)
		s.generate(t, softAESKeyGen, nil)
		require.ErrorIs(t, s.refuse(t, s.config(t)), ErrKeyAmbiguous)
	})
}

// TestOpen_KeyNotPrivate_OnSoftHSM: a key without CKA_PRIVATE is accepted.
func TestOpen_KeyNotPrivate_OnSoftHSM(t *testing.T) {
	s := newSoft(t)
	s.generate(t, softAESKeyGen, fakeObject{ckaPrivate: {0}})
	token, err := Open(context.Background(), s.config(t))
	require.NoError(t, err)
	require.Equal(t, fakeKeyID, token.key.id)
	require.NoError(t, token.Close())
	s.must(t, fnLogout, uintptr(s.session))
}

func refuseSoftKey(t *testing.T, kind ulong, change fakeObject, attribute string) {
	t.Helper()
	s := newSoft(t)
	s.generate(t, kind, change)
	requireKeyRefused(t, s.refuse(t, s.config(t)), attribute)
}

// requireKeyRefused asserts that err refuses the key for the attribute, which
// the token disclosed.
func requireKeyRefused(t *testing.T, err error, attribute string) {
	t.Helper()
	var refused *KeyRefusedError
	require.ErrorAs(t, err, &refused)
	require.Equal(t, KeyRefusedError{ID: fakeKeyID, Attribute: attribute, Disclosed: true}, *refused)
}
