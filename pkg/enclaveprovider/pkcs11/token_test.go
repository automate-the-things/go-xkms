package pkcs11

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestOpen_TokenByLabelAndSerial: what is set of the two has to match, and
// nothing less than the whole of it.
func TestOpen_TokenByLabelAndSerial(t *testing.T) {
	for name, tc := range map[string]struct {
		label, serial string
		slot          ulong
	}{
		"label":            {"other", "", 8},
		"serial":           {"", "0002", 8},
		"both":             {fakeLabel, "0003", 9},
		"another's serial": {"other", fakeSerial, 0},
		"part of a label":  {"seal", "", 0},
		"part of a serial": {"", "000", 0},
		"another case":     {"Other", "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFake()
			m.tokens = append(m.tokens, newFakeToken(8, "other", "0002"), newFakeToken(9, fakeLabel, "0003"))
			gone := newFakeToken(10, "other", "0002")
			gone.infoAnswers = ckrTokenNotPresent
			foreign := newFakeToken(11, "other", "0002")
			foreign.infoAnswers = ckrTokenNotRecognized
			m.tokens = append(m.tokens, gone, foreign)

			config := fakeConfig(t)
			config.TokenLabel, config.TokenSerial = tc.label, tc.serial
			if tc.slot != 0 {
				token := openFake(t, m, config)
				require.Equal(t, tc.slot, token.slot)
				require.Equal(t, fakeKeyID, token.key.id)
				return
			}
			err := refuseFake(t, m, config)
			require.ErrorIs(t, err, ErrTokenNotFound)
			var selection *TokenSelectionError
			require.ErrorAs(t, err, &selection)
			require.Equal(t, TokenSelectionError{Label: tc.label, Serial: tc.serial, Reason: ErrTokenNotFound}, *selection)
			require.Contains(t, err.Error(), `label "`+tc.label+`", serial number "`+tc.serial+`"`)
			require.Zero(t, m.calls[fnLogin])
		})
	}
}

// TestOpen_TwoTokensMatchRefused: no token is chosen between two.
func TestOpen_TwoTokensMatchRefused(t *testing.T) {
	m := newFake()
	m.tokens = append(m.tokens, newFakeToken(8, fakeLabel, "0002"))
	err := refuseFake(t, m, fakeConfig(t))
	require.ErrorIs(t, err, ErrTokenAmbiguous)
	require.NotErrorIs(t, err, ErrTokenNotFound)
	require.Zero(t, m.calls[fnLogin])
}

// TestOpen_TokenExchangedBeforeTheLogin: a token that changes between the
// first look at it and its first session is refused, and no PIN reaches it.
func TestOpen_TokenExchangedBeforeTheLogin(t *testing.T) {
	for name, tc := range map[string]struct {
		change  func(*fakeToken)
		refused bool
	}{
		"another label":      {func(f *fakeToken) { f.info.label = newFakeToken(7, "other", fakeSerial).info.label }, true},
		"another serial":     {func(f *fakeToken) { f.info.serialNumber = newFakeToken(7, fakeLabel, "0002").info.serialNumber }, true},
		"its own PIN path":   {func(f *fakeToken) { f.info.flags |= ckfProtectedAuthenticationPath }, true},
		"no login":           {func(f *fakeToken) { f.info.flags &^= ckfLoginRequired }, true},
		"its session count":  {func(f *fakeToken) { f.info.sessionCount = 1 }, false},
		"a flag of no login": {func(f *fakeToken) { f.info.flags |= 1 << 31 }, false},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFake()
			var change sync.Once
			m.before = func(f function) {
				if f == fnOpenSession {
					change.Do(func() { tc.change(m.tokens[0]) })
				}
			}
			if !tc.refused {
				openFake(t, m, fakeConfig(t))
				require.Equal(t, 1, m.calls[fnLogin])
				return
			}
			err := refuseFake(t, m, fakeConfig(t))
			require.ErrorIs(t, err, ErrTokenNotFound)
			var selection *TokenSelectionError
			require.ErrorAs(t, err, &selection)
			require.Equal(t, TokenSelectionError{Label: fakeLabel, Serial: fakeSerial, Reason: errTokenChanged}, *selection)
			require.NotZero(t, m.calls[fnOpenSession])
			require.Zero(t, m.calls[fnLogin], "a PIN was sent to the other token")
		})
	}

	secondLook := func(t *testing.T, answer ulong) error {
		m := newFake()
		m.before = func(f function) {
			if f == fnOpenSession {
				m.tokens[0].infoAnswers = answer
			}
		}
		err := refuseFake(t, m, fakeConfig(t))
		require.NotZero(t, m.calls[fnOpenSession])
		require.Zero(t, m.calls[fnLogin])
		var failed *TokenError
		require.ErrorAs(t, err, &failed)
		require.Equal(t, TokenError{Function: "C_GetTokenInfo", Value: uint64(answer)}, *failed)
		return err
	}
	for name, answer := range map[string]ulong{"removed": ckrTokenNotPresent, "not recognized": ckrTokenNotRecognized} {
		t.Run(name, func(t *testing.T) {
			err := secondLook(t, answer)
			require.ErrorIs(t, err, ErrTokenNotFound)
			var selection *TokenSelectionError
			require.ErrorAs(t, err, &selection)
			require.Equal(t, fakeLabel, selection.Label)
			require.Equal(t, fakeSerial, selection.Serial)
		})
	}
	t.Run("another failure", func(t *testing.T) {
		err := secondLook(t, 0x30) // CKR_DEVICE_ERROR
		require.NotErrorIs(t, err, ErrTokenNotFound)
	})
}

// TestOpen_ConfigRefused: a configuration that names no token or key is
// refused before the module is loaded.
func TestOpen_ConfigRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*Config)
		field  string
	}{
		"no token":         {func(c *Config) { c.TokenLabel = "" }, "TokenLabel"},
		"long label":       {func(c *Config) { c.TokenLabel = strings.Repeat("l", 33) }, "TokenLabel"},
		"long serial":      {func(c *Config) { c.TokenSerial = strings.Repeat("s", 17) }, "TokenSerial"},
		"no key":           {func(c *Config) { c.KeyID = nil }, "KeyID"},
		"long key":         {func(c *Config) { c.KeyID = make([]byte, 256) }, "KeyID"},
		"key size":         {func(c *Config) { c.KeyBits = 512 }, "KeyBits"},
		"negative size":    {func(c *Config) { c.Sessions = -1 }, "Sessions"},
		"many sessions":    {func(c *Config) { c.Sessions = 257 }, "Sessions"},
		"other mechanisms": {func(c *Config) { c.Mechanism = 0x1082 }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFake()
			config := fakeConfig(t)
			tc.change(&config)
			token, err := openToken(context.Background(), config, func(string) (cryptoki, error) {
				t.Error("the module was loaded")
				return m.load("")
			})
			require.Nil(t, token)
			requireWiped(t, config.PIN)
			if tc.field == "" {
				require.ErrorIs(t, err, ErrMechanismUnsupported)
				require.Contains(t, err.Error(), "0x1082")
				return
			}
			require.ErrorIs(t, err, ErrConfig)
			var refused *ConfigError
			require.ErrorAs(t, err, &refused)
			require.Equal(t, tc.field, refused.Field)
			require.Contains(t, err.Error(), tc.field+": "+refused.Reason)
		})
	}
}

// TestConfig_MostSessions: the check accepts 256 sessions and keeps the number.
func TestConfig_MostSessions(t *testing.T) {
	config := fakeConfig(t)
	config.Sessions = 256
	require.NoError(t, config.check())
	require.Equal(t, 256, config.Sessions)
}

// TestOpen_MechanismNotOffered: the token has to offer AES-GCM for the key's
// size in both directions, and is asked before the PIN is used.
func TestOpen_MechanismNotOffered(t *testing.T) {
	for name, tc := range map[string]struct {
		change  func(*fakeToken)
		offered bool
	}{
		"not at all":     {func(f *fakeToken) { f.mechanismKind = 0 }, false},
		"encrypt only":   {func(f *fakeToken) { f.mechanism.flags = ckfEncrypt }, false},
		"decrypt only":   {func(f *fakeToken) { f.mechanism.flags = ckfDecrypt }, false},
		"shorter keys":   {func(f *fakeToken) { f.mechanism.maxKeySize = 24 }, false},
		"longer keys":    {func(f *fakeToken) { f.mechanism.minKeySize = 33; f.mechanism.maxKeySize = 64 }, false},
		"no size":        {func(f *fakeToken) { f.mechanism.minKeySize, f.mechanism.maxKeySize = 0, 0 }, false},
		"sizes in bits":  {func(f *fakeToken) { f.mechanism.minKeySize, f.mechanism.maxKeySize = 128, 256 }, true},
		"sizes in bytes": {func(*fakeToken) {}, true},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFake()
			tc.change(m.tokens[0])
			if tc.offered {
				openFake(t, m, fakeConfig(t))
				return
			}
			err := refuseFake(t, m, fakeConfig(t))
			var refused *MechanismError
			require.ErrorAs(t, err, &refused)
			require.Equal(t, MechanismError{Mechanism: uint64(ckmAESGCM), KeyBits: 256}, *refused)
			require.Zero(t, m.calls[fnLogin])
		})
	}
}

// TestOpen_PINIsWiped: the caller's PIN is gone after a login, a wrong PIN
// and each refusal before the login.
func TestOpen_PINIsWiped(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*fakeModule, *Config)
		logins int
		reason error
	}{
		"login":        {func(*fakeModule, *Config) {}, 1, nil},
		"wrong PIN":    {func(m *fakeModule, _ *Config) { m.tokens[0].pin = "another" }, 1, ErrTokenFailed},
		"key refused":  {func(m *fakeModule, _ *Config) { m.tokens[0].objects = nil }, 1, ErrKeyNotFound},
		"config":       {func(_ *fakeModule, c *Config) { c.KeyID = nil }, 0, ErrConfig},
		"no token":     {func(m *fakeModule, _ *Config) { m.tokens = nil }, 0, ErrTokenNotFound},
		"two tokens":   {func(m *fakeModule, _ *Config) { m.tokens = append(m.tokens, m.tokens[0]) }, 0, ErrTokenAmbiguous},
		"mechanism":    {func(m *fakeModule, _ *Config) { m.tokens[0].mechanismKind = 0 }, 0, ErrMechanismUnsupported},
		"own PIN path": {func(m *fakeModule, _ *Config) { m.tokens[0].info.flags |= ckfProtectedAuthenticationPath }, 0, ErrPINNotAccepted},
		"no session":   {func(m *fakeModule, _ *Config) { m.answers[fnOpenSession] = ckrSessionCount }, 0, ErrTokenFailed},
	} {
		t.Run(name, func(t *testing.T) {
			m, config := newFake(), fakeConfig(t)
			tc.change(m, &config)
			if tc.reason == nil {
				openFake(t, m, config)
				requireWiped(t, config.PIN)
			} else {
				require.ErrorIs(t, refuseFake(t, m, config), tc.reason)
			}
			require.Equal(t, tc.logins, m.calls[fnLogin])
		})
	}

	t.Run("before the key is looked for", func(t *testing.T) {
		m, config := newFake(), fakeConfig(t)
		m.before = func(f function) {
			if f == fnFindObjectsInit {
				requireWiped(t, config.PIN)
			}
		}
		openFake(t, m, config)
	})

	t.Run("module", func(t *testing.T) {
		config := fakeConfig(t)
		config.Module = "relative.so"
		token, err := Open(context.Background(), config)
		require.Error(t, err)
		require.Nil(t, token)
		requireWiped(t, config.PIN)
	})

	t.Run("context", func(t *testing.T) {
		m, config := newFake(), fakeConfig(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		token, err := openToken(ctx, config, m.load)
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, token)
		requireWiped(t, config.PIN)
		require.Zero(t, m.calls[fnLogin])
	})
}

// TestOpen_WrongPINIsTriedOnce: a wrong PIN counts against the token's limit.
func TestOpen_WrongPINIsTriedOnce(t *testing.T) {
	m := newFake()
	m.tokens[0].pin = "another"
	err := refuseFake(t, m, fakeConfig(t))
	var failed *TokenError
	require.ErrorAs(t, err, &failed)
	require.Equal(t, TokenError{Function: "C_Login", Value: 0xA0}, *failed)
	require.Equal(t, 1, m.calls[fnLogin])
	require.Zero(t, m.calls[fnLogout])
}

// TestOpen_ProtectedAuthenticationPath: such a token is logged in to with no
// PIN, and refuses to be given one.
func TestOpen_ProtectedAuthenticationPath(t *testing.T) {
	m := newFake()
	m.tokens[0].info.flags |= ckfProtectedAuthenticationPath
	require.ErrorIs(t, refuseFake(t, m, fakeConfig(t)), ErrPINNotAccepted)
	require.Zero(t, m.calls[fnLogin])

	config := fakeConfig(t)
	config.PIN = nil
	openFake(t, m, config)
	require.Equal(t, 1, m.calls[fnLogin])
	require.True(t, m.tokens[0].loggedIn)
}

// TestOpen_PINRequired: a token that needs a login and has no path of its own
// is refused without a PIN, and with an empty one, before C_Login. A token
// that needs no login is opened with none.
func TestOpen_PINRequired(t *testing.T) {
	m, config := newFake(), fakeConfig(t)
	config.PIN = nil
	require.ErrorIs(t, refuseFake(t, m, config), ErrPINRequired)

	config.PIN = emptyPIN{newPIN(t, fakePIN)}
	require.ErrorIs(t, refuseFake(t, m, config), ErrPINRequired)

	m.tokens[0].info.flags &^= ckfLoginRequired
	config.PIN = nil
	openFake(t, m, config)
	require.Zero(t, m.calls[fnLogin])
}

// TestOpen_AlreadyLoggedIn: a login another part of the program made is
// accepted, and stays also when the key is refused.
func TestOpen_AlreadyLoggedIn(t *testing.T) {
	m := newFake()
	m.loginAsAnother()
	openFake(t, m, fakeConfig(t))
	require.Equal(t, 1, m.calls[fnLogin])

	m = newFake()
	m.loginAsAnother()
	m.tokens[0].objects = nil
	require.ErrorIs(t, refuseFake(t, m, fakeConfig(t)), ErrKeyNotFound)
	require.Zero(t, m.calls[fnLogout])
	require.True(t, m.tokens[0].loggedIn, "the login of another was ended")
}

// TestOpen_RefusalDoesNotLogOut: an Open refused after its login closes its
// sessions and leaves the login to the others that have one.
func TestOpen_RefusalDoesNotLogOut(t *testing.T) {
	m := newFake()
	m.loginAsAnother()
	m.tokens[0].loggedIn = false
	m.tokens[0].objects = nil
	require.ErrorIs(t, refuseFake(t, m, fakeConfig(t)), ErrKeyNotFound)
	require.Equal(t, 1, m.calls[fnLogin])
	require.Equal(t, m.calls[fnOpenSession], m.calls[fnCloseSession])
	require.Zero(t, m.calls[fnLogout])
	require.True(t, m.tokens[0].loggedIn, "the login was ended for the others too")
}

// TestOpen_FunctionFails: whichever function fails, Open answers its name and
// value and leaves nothing open.
func TestOpen_FunctionFails(t *testing.T) {
	for _, f := range []function{
		fnGetSlotList, fnGetTokenInfo, fnGetMechanismInfo, fnOpenSession, fnLogin,
		fnFindObjectsInit, fnFindObjects, fnFindObjectsFinal, fnGetAttributeValue,
	} {
		t.Run(functionNames[f], func(t *testing.T) {
			m := newFake()
			m.answers[f] = 0x30 // CKR_DEVICE_ERROR
			err := refuseFake(t, m, fakeConfig(t))
			var failed *TokenError
			require.ErrorAs(t, err, &failed)
			require.Equal(t, TokenError{Function: functionNames[f], Value: 0x30}, *failed)
			require.False(t, m.tokens[0].loggedIn)
		})
	}
}

// TestOpen_ContextEndsDuringTheCall: a call runs to its end, and Open then
// answers the context's error and closes its sessions, and the login ends with
// the last of them.
func TestOpen_ContextEndsDuringTheCall(t *testing.T) {
	for _, during := range []function{fnLogin, fnGetAttributeValue} {
		t.Run(functionNames[during], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m, config := newFake(), fakeConfig(t)
			m.before = func(f function) {
				if f == during {
					cancel()
				}
			}
			token, err := openToken(ctx, config, m.load)
			require.ErrorIs(t, err, context.Canceled)
			require.Nil(t, token)
			requireWiped(t, config.PIN)
			require.NotZero(t, m.calls[during])
			require.Zero(t, m.calls[fnLogout])
			require.False(t, m.tokens[0].loggedIn)
			require.Empty(t, m.sessions)
			require.Zero(t, m.users)
		})
	}
}

// TestOpen_KeepsTheLoginOfARefusedOne: an Open that accepts the login of
// another one keeps it when that one is then refused.
func TestOpen_KeepsTheLoginOfARefusedOne(t *testing.T) {
	m, refused, accepted := newFake(), fakeConfig(t), fakeConfig(t)
	refused.KeyID = []byte("missing")
	var second *Token
	m.before = func(f function) {
		if f == fnFindObjectsInit {
			m.before = nil
			second = openFake(t, m, accepted)
		}
	}
	token, err := openToken(context.Background(), refused, m.load)
	require.ErrorIs(t, err, ErrKeyNotFound)
	require.Nil(t, token)
	require.Equal(t, 2, m.calls[fnLogin])
	require.True(t, m.tokens[0].loggedIn, "the refused Open ended the login of the other")
	require.NoError(t, second.sessions.use(context.Background(), func(session ulong) error {
		_, err := findKey(second.module, session, fakeKeyID, 256)
		return err
	}))
}

// TestOpen_RefusedBesideAccepted: Opens of one token side by side do not take
// the login from one another when some are refused.
func TestOpen_RefusedBesideAccepted(t *testing.T) {
	m := newFake()
	var opens sync.WaitGroup
	for i := range 16 {
		config := fakeConfig(t)
		if i%2 == 0 {
			config.KeyID = []byte("missing")
		}
		opens.Go(func() {
			token, err := openToken(context.Background(), config, m.load)
			if i%2 == 0 {
				if token != nil || err == nil {
					t.Error("a missing key was accepted")
				}
				return
			}
			if err != nil {
				t.Errorf("open: %v", err)
				return
			}
			err = token.sessions.use(context.Background(), func(session ulong) error {
				_, err := findKey(token.module, session, fakeKeyID, 256)
				return err
			})
			if err != nil {
				t.Errorf("the login was lost: %v", err)
			}
			if err := token.Close(); err != nil {
				t.Errorf("close: %v", err)
			}
		})
	}
	opens.Wait()
	require.Empty(t, m.sessions)
	require.Zero(t, m.users)
}

// TestClose_LeavesTheLoginOfOthers: Close closes the Token's sessions and its
// use of the module, once, and does not log out.
func TestClose_LeavesTheLoginOfOthers(t *testing.T) {
	m := newFake()
	first, second := openFake(t, m, fakeConfig(t)), openFake(t, m, fakeConfig(t))
	require.Len(t, m.sessions, 2*defaultSessions)

	require.NoError(t, first.Close())
	require.NoError(t, first.Close())
	require.Len(t, m.sessions, defaultSessions)
	require.Equal(t, 1, m.users)
	require.Zero(t, m.calls[fnLogout])
	require.True(t, m.tokens[0].loggedIn)
	require.NoError(t, second.sessions.use(context.Background(), func(session ulong) error {
		_, err := findKey(second.module, session, fakeKeyID, 256)
		return err
	}))
}

// TestClose_AgainAfterAnError: a Close that could not close a session answers
// why and keeps the module, and the next one closes that session and no other.
// No call gets a session in between.
func TestClose_AgainAfterAnError(t *testing.T) {
	m := newFake()
	token := openFake(t, m, fakeConfig(t))
	m.once[fnCloseSession] = 0x30 // CKR_DEVICE_ERROR
	err := token.Close()
	require.True(t, failedWith(err, 0x30), "%v", err)
	require.Len(t, m.sessions, 1)
	require.Equal(t, 1, m.users, "the module was given up with a session open")
	require.ErrorIs(t, token.sessions.use(context.Background(), func(ulong) error { return nil }), ErrClosed)

	require.NoError(t, token.Close())
	require.Empty(t, m.sessions)
	require.Zero(t, m.users)
	require.NoError(t, token.Close())
	require.Equal(t, defaultSessions+1, m.calls[fnCloseSession])
}

// TestClose_ModuleWasFinalized: where another part of the program finalized
// the module, the first Close answers so once and gives the module up, also
// with a session from before that did not close, and another does nothing.
func TestClose_ModuleWasFinalized(t *testing.T) {
	for name, unclosed := range map[string]bool{"all sessions free": false, "one did not close before": true} {
		t.Run(name, func(t *testing.T) {
			m := newFake()
			token := openFake(t, m, fakeConfig(t))
			if unclosed {
				m.once[fnCloseSession] = 0x30 // CKR_DEVICE_ERROR
				failure := errors.New("the call failed")
				require.ErrorIs(t, token.sessions.use(context.Background(), func(ulong) error { return failure }), failure)
			}
			m.answers[fnCloseSession] = ckrCryptokiNotInitialized
			err := token.Close()
			cause := &TokenError{Function: "C_CloseSession", Value: uint64(ckrCryptokiNotInitialized)}
			require.EqualError(t, err, cause.Error())
			require.True(t, failedWith(err, ckrCryptokiNotInitialized))
			require.Zero(t, m.users, "the finalized module is still in use")

			calls := m.calls
			require.NoError(t, token.Close())
			require.Equal(t, calls, m.calls)
			require.Zero(t, m.users)
		})
	}
}

// TestClose_FinalizedAfterAnError: a session that did not close at the first
// Close is given up when the module was finalized before the next one.
func TestClose_FinalizedAfterAnError(t *testing.T) {
	m := newFake()
	token := openFake(t, m, fakeConfig(t))
	m.once[fnCloseSession] = 0x30 // CKR_DEVICE_ERROR
	require.True(t, failedWith(token.Close(), 0x30))
	require.Equal(t, 1, m.users)
	m.answers[fnCloseSession] = ckrCryptokiNotInitialized
	require.True(t, failedWith(token.Close(), ckrCryptokiNotInitialized))
	require.Zero(t, m.users)
	require.NoError(t, token.Close())
}

// TestClose_TwoAtTheSameTime: both return, one of them reports the session
// that did not close or closes it for the other, and nothing is closed twice.
func TestClose_TwoAtTheSameTime(t *testing.T) {
	for name, fails := range map[string]bool{"all close": false, "one fails once": true} {
		t.Run(name, func(t *testing.T) {
			m := newFake()
			token := openFake(t, m, fakeConfig(t))
			want := defaultSessions
			if fails {
				m.once[fnCloseSession] = 0x30 // CKR_DEVICE_ERROR
				want++
			}
			var closes sync.WaitGroup
			answers := make(chan error, 2)
			for range 2 {
				closes.Go(func() { answers <- token.Close() })
			}
			closes.Wait()
			failed := 0
			for range 2 {
				if err := <-answers; err != nil {
					require.True(t, failedWith(err, 0x30), "%v", err)
					failed++
				}
			}
			require.Equal(t, want-defaultSessions, failed)
			require.Empty(t, m.sessions)
			require.Zero(t, m.users)
			require.Equal(t, want, m.calls[fnCloseSession])
		})
	}
}

// TestOpen_RefusedWithASessionThatDoesNotClose: a refused Open leaves no
// Token to close again, so it gives the module up and reports both failures.
func TestOpen_RefusedWithASessionThatDoesNotClose(t *testing.T) {
	m, config := newFake(), fakeConfig(t)
	m.tokens[0].objects = nil
	m.answers[fnCloseSession] = 0x30 // CKR_DEVICE_ERROR
	token, err := openToken(context.Background(), config, m.load)
	require.Nil(t, token)
	require.ErrorIs(t, err, ErrKeyNotFound)
	require.True(t, failedWith(err, 0x30), "%v", err)
	require.Zero(t, m.users)
}
