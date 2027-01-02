package pkcs11

import (
	"bytes"
	"context"
	"encoding/hex"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	enclave "github.com/jeremyhahn/go-enclave"
)

var testKey = bytes.Repeat([]byte{0x3c}, enclave.RootKeyBytes)

// sealed is an open Token of m and a blob of testKey.
func sealed(t *testing.T, m *fakeModule) (*Token, []byte) {
	t.Helper()
	token := openFake(t, m, fakeConfig(t))
	blob, err := token.KeyProtector().Protect(context.Background(), testKey)
	require.NoError(t, err)
	return token, blob
}

// requireOpens asserts that the blob opens to testKey.
func requireOpens(t *testing.T, token *Token, blob []byte) {
	t.Helper()
	key := make([]byte, len(testKey))
	require.NoError(t, token.KeyProtector().Unprotect(context.Background(), blob, key))
	require.Equal(t, testKey, key)
}

// refuseBlob asserts that the blob does not open and that its destination is
// not written.
func refuseBlob(t *testing.T, ctx context.Context, token *Token, blob []byte) error {
	t.Helper()
	key := bytes.Repeat([]byte{0xee}, len(testKey))
	err := token.KeyProtector().Unprotect(ctx, blob, key)
	require.Error(t, err)
	require.Equal(t, bytes.Repeat([]byte{0xee}, len(testKey)), key, "a refused call wrote its destination")
	return err
}

// TestProtect_RoundTrip: what Protect sealed opens, whatever its length, and
// two blobs of one key have nothing but the header in common.
func TestProtect_RoundTrip(t *testing.T) {
	token := openFake(t, newFake(), fakeConfig(t))
	p := token.KeyProtector()
	for _, n := range []int{1, enclave.RootKeyBytes, maxKeyBytes} {
		want := bytes.Repeat([]byte{0x3c}, n)
		blob, err := p.Protect(context.Background(), want)
		require.NoError(t, err)
		got := make([]byte, n)
		require.NoError(t, p.Unprotect(context.Background(), blob, got))
		require.Equal(t, want, got)

		another, err := p.Protect(context.Background(), want)
		require.NoError(t, err)
		one, err := parseBlob(blob)
		require.NoError(t, err)
		two, err := parseBlob(another)
		require.NoError(t, err)
		require.Equal(t, fakeKeyID, one.id)
		require.NotEqual(t, one.nonce, two.nonce, "a nonce was used twice")
	}
	require.NoError(t, p.Health())
}

// TestProtect_KeySize: a key of no length or too long never reaches the token.
func TestProtect_KeySize(t *testing.T) {
	m := newFake()
	token := openFake(t, m, fakeConfig(t))
	before := m.calls
	for _, n := range []int{0, maxKeyBytes + 1} {
		blob, err := token.KeyProtector().Protect(context.Background(), make([]byte, n))
		require.ErrorIs(t, err, ErrKeySize)
		var size *KeySizeError
		require.ErrorAs(t, err, &size)
		require.Equal(t, n, size.Len)
		require.Nil(t, blob)
	}
	require.Equal(t, before, m.calls)
}

// TestProtect_Refused: a failure of the token is its own error and gives no
// blob, and neither does a context that ends during the call.
func TestProtect_Refused(t *testing.T) {
	for _, f := range []function{fnEncryptInit, fnEncrypt} {
		m := newFake()
		token := openFake(t, m, fakeConfig(t))
		m.answers[f] = 0x05 // CKR_GENERAL_ERROR
		blob, err := token.KeyProtector().Protect(context.Background(), testKey)
		var failed *TokenError
		require.ErrorAs(t, err, &failed)
		require.Equal(t, TokenError{Function: functionNames[f], Value: 5}, *failed)
		require.Nil(t, blob)
		delete(m.answers, f)

		ctx, cancel := context.WithCancel(context.Background())
		m.before = func(called function) {
			if called == f {
				cancel()
			}
		}
		blob, err = token.KeyProtector().Protect(ctx, testKey)
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, blob)

		_, err = token.KeyProtector().Protect(context.Background(), testKey)
		require.NoError(t, err, "a refused call left the token unusable")
	}
}

// TestProtect_TokenThatChangesTheNonce: also after Open, a blob whose nonce is
// not the one that was given is not handed out.
func TestProtect_TokenThatChangesTheNonce(t *testing.T) {
	m := newFake()
	token := openFake(t, m, fakeConfig(t))
	m.after = func(_ function, call *fakeCrypt) ulong {
		call.iv[0]++
		return ckrOK
	}
	blob, err := token.KeyProtector().Protect(context.Background(), testKey)
	require.ErrorIs(t, err, ErrMechanismRefused)
	require.Nil(t, blob)
}

// TestProtect_KeyThatLeftTheToken: with its key gone nothing is sealed, and
// that is no verdict about a blob.
func TestProtect_KeyThatLeftTheToken(t *testing.T) {
	m := newFake()
	token := openFake(t, m, fakeConfig(t))
	m.tokens[0].objects[0] = nil
	_, err := token.KeyProtector().Protect(context.Background(), testKey)
	require.ErrorIs(t, err, ErrKeyNotFound)
	require.NotErrorIs(t, err, enclave.ErrSealedAuthentication)
}

// TestUnprotect_Altered: a change to any byte of a blob, or to its length, is
// found.
func TestUnprotect_Altered(t *testing.T) {
	token, blob := sealed(t, newFake())
	for i := range blob {
		changed := bytes.Clone(blob)
		changed[i] ^= 0x01
		require.ErrorIs(t, refuseBlob(t, context.Background(), token, changed), enclave.ErrSealedAuthentication, "byte %d", i)
	}
	for _, changed := range [][]byte{nil, blob[:len(blob)-1], append(bytes.Clone(blob), 0)} {
		require.ErrorIs(t, refuseBlob(t, context.Background(), token, changed), enclave.ErrSealedAuthentication)
	}
	requireOpens(t, token, blob)
}

// TestUnprotect_AnotherLength: a destination that is not as long as the sealed
// key is refused before the token is called.
func TestUnprotect_AnotherLength(t *testing.T) {
	m := newFake()
	token, blob := sealed(t, m)
	before := m.calls
	for _, n := range []int{0, len(testKey) - 1, len(testKey) + 1} {
		key := make([]byte, n)
		require.ErrorIs(t, token.KeyProtector().Unprotect(context.Background(), blob, key), enclave.ErrSealedAuthentication)
		require.Equal(t, make([]byte, n), key)
	}
	require.Equal(t, before, m.calls)
}

// TestUnprotect_ReturnValues: the values that name the ciphertext, and only
// from C_Decrypt, refuse the blob. Any other is the token's failure, with its
// function and value, and says nothing about the blob.
func TestUnprotect_ReturnValues(t *testing.T) {
	for name, tc := range map[string]struct {
		f             function
		value         ulong
		authenticated bool
	}{
		"CKR_ENCRYPTED_DATA_INVALID":                {fnDecrypt, 0x40, false},
		"CKR_ENCRYPTED_DATA_LEN_RANGE":              {fnDecrypt, 0x41, false},
		"CKR_AEAD_DECRYPT_FAILED":                   {fnDecrypt, 0x42, false},
		"CKR_SIGNATURE_INVALID":                     {fnDecrypt, 0xC0, false},
		"CKR_GENERAL_ERROR":                         {fnDecrypt, 0x05, true},
		"CKR_FUNCTION_FAILED":                       {fnDecrypt, 0x06, true},
		"CKR_DEVICE_ERROR":                          {fnDecrypt, 0x30, true},
		"CKR_DEVICE_MEMORY":                         {fnDecrypt, 0x31, true},
		"CKR_DATA_INVALID":                          {fnDecrypt, 0x20, true},
		"CKR_OPERATION_NOT_INITIALIZED":             {fnDecrypt, 0x91, true},
		"CKR_BUFFER_TOO_SMALL":                      {fnDecrypt, 0x150, true},
		"of a vendor":                               {fnDecrypt, 0x80000001, true},
		"CKR_GENERAL_ERROR at the init":             {fnDecryptInit, 0x05, true},
		"CKR_KEY_FUNCTION_NOT_PERMITTED":            {fnDecryptInit, 0x68, true},
		"CKR_ENCRYPTED_DATA_INVALID at the init":    {fnDecryptInit, 0x40, true},
		"CKR_SIGNATURE_INVALID at the init":         {fnDecryptInit, 0xC0, true},
		"CKR_KEY_HANDLE_INVALID for a found key":    {fnDecryptInit, ckrKeyHandleInvalid, true},
		"CKR_OBJECT_HANDLE_INVALID for a found key": {fnDecryptInit, ckrObjectHandleInvalid, true},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFake()
			token, blob := sealed(t, m)
			m.answers[tc.f] = tc.value
			err := refuseBlob(t, context.Background(), token, blob)
			var failed *TokenError
			require.ErrorAs(t, err, &failed)
			require.Equal(t, TokenError{Function: functionNames[tc.f], Value: uint64(tc.value)}, *failed)
			if tc.authenticated {
				require.NotErrorIs(t, err, enclave.ErrSealedAuthentication)
			} else {
				require.ErrorIs(t, err, enclave.ErrSealedAuthentication)
			}
			require.NotErrorIs(t, err, ErrLoginLost)

			delete(m.answers, tc.f)
			requireOpens(t, token, blob)
		})
	}
}

// TestUnprotect_OutputOfAnotherLength: a token that says it opened the blob
// and gives another length than the ciphertext has is not believed.
func TestUnprotect_OutputOfAnotherLength(t *testing.T) {
	m := newFake()
	token, blob := sealed(t, m)
	m.after = func(_ function, call *fakeCrypt) ulong {
		*call.outLen--
		return ckrOK
	}
	err := refuseBlob(t, context.Background(), token, blob)
	require.ErrorIs(t, err, ErrMechanismRefused)
	require.NotErrorIs(t, err, enclave.ErrSealedAuthentication)
}

// TestUnprotect_ContextEndedBefore: such a call does not reach the token.
func TestUnprotect_ContextEndedBefore(t *testing.T) {
	m := newFake()
	token, blob := sealed(t, m)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := m.calls
	for _, given := range [][]byte{blob, nil} {
		err := refuseBlob(t, ctx, token, given)
		require.ErrorIs(t, err, context.Canceled)
		require.NotErrorIs(t, err, enclave.ErrSealedAuthentication)
	}
	_, err := token.KeyProtector().Protect(ctx, testKey)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, before, m.calls)
}

// TestUnprotect_ContextEndedDuringTheCall: a call into the token runs to its
// end. Whatever it answers then, Unprotect answers the context's error, writes
// nothing and leaves the token usable.
func TestUnprotect_ContextEndedDuringTheCall(t *testing.T) {
	for _, during := range []function{fnFindObjects, fnDecryptInit, fnDecrypt} {
		for _, answer := range []ulong{ckrOK, 0x40, ckrKeyHandleInvalid} {
			t.Run(functionNames[during]+" answers 0x"+hex.EncodeToString([]byte{byte(answer)}), func(t *testing.T) {
				m := newFake()
				token, blob := sealed(t, m)
				token.forgetAll() // so that the key is looked for
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				calls := m.calls[during]
				m.before = func(f function) {
					if f == during {
						cancel()
					}
				}
				if answer != ckrOK {
					m.answers[during] = answer
				}
				err := refuseBlob(t, ctx, token, blob)
				require.ErrorIs(t, err, context.Canceled)
				require.NotErrorIs(t, err, enclave.ErrSealedAuthentication)
				require.Greater(t, m.calls[during], calls, "the call was not made")

				m.before = nil
				delete(m.answers, during)
				requireOpens(t, token, blob)
			})
		}
	}
}

// TestUnprotect_LoginLost: once the login is gone every call answers so, also
// when the token is back, without a call to the token and without a login.
func TestUnprotect_LoginLost(t *testing.T) {
	answers := func(f function, value ulong) func(*fakeModule) {
		return func(m *fakeModule) { m.answers[f] = value }
	}
	for name, lose := range map[string]func(*fakeModule){
		"CKR_USER_NOT_LOGGED_IN":   answers(fnDecryptInit, ckrUserNotLoggedIn),
		"CKR_DEVICE_REMOVED":       answers(fnDecrypt, ckrDeviceRemoved),
		"CKR_TOKEN_NOT_PRESENT":    answers(fnDecryptInit, ckrTokenNotPresent),
		"another part logged out":  func(m *fakeModule) { m.tokens[0].loggedIn = false },
		"every session was closed": func(m *fakeModule) { clear(m.sessions); m.tokens[0].loggedIn = false },
		"the token was reset":      func(m *fakeModule) { clear(m.sessions); m.tokens[0].loggedIn = false; m.tokens[0].objects = nil },
		"removed, and no new session": func(m *fakeModule) {
			m.answers[fnDecryptInit] = ckrDeviceRemoved
			m.answers[fnOpenSession] = ckrTokenNotPresent
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFake()
			token, blob := sealed(t, m)
			root, err := token.ProvisionRoot(context.Background())
			require.NoError(t, err)
			unsealer, err := token.RootUnsealer(root)
			require.NoError(t, err)

			lose(m)
			err = refuseBlob(t, context.Background(), token, blob)
			require.ErrorIs(t, err, ErrLoginLost)
			require.NotErrorIs(t, err, enclave.ErrSealedAuthentication)

			clear(m.answers)
			m.loginAsAnother()
			before := m.calls
			for range 2 {
				require.ErrorIs(t, refuseBlob(t, context.Background(), token, blob), ErrLoginLost)
				require.ErrorIs(t, refuseBlob(t, context.Background(), token, nil), ErrLoginLost)
			}
			_, err = token.KeyProtector().Protect(context.Background(), testKey)
			require.ErrorIs(t, err, ErrLoginLost)
			_, err = token.ProvisionRoot(context.Background())
			require.ErrorIs(t, err, ErrLoginLost)
			require.ErrorIs(t, unsealer.UnsealRoot(context.Background(), make([]byte, enclave.RootKeyBytes)), ErrLoginLost)
			require.Equal(t, before, m.calls)
			require.Equal(t, 1, m.calls[fnLogin])
		})
	}
}

// TestUnprotect_LoginHolds: a session that ended while the login did not costs
// the one call.
func TestUnprotect_LoginHolds(t *testing.T) {
	for _, value := range []ulong{ckrSessionHandleInvalid, ckrSessionClosed} {
		m := newFake()
		token, blob := sealed(t, m)
		m.answers[fnDecryptInit] = value
		err := refuseBlob(t, context.Background(), token, blob)
		require.True(t, failedWith(err, value))
		require.NotErrorIs(t, err, ErrLoginLost)
		require.NotErrorIs(t, err, enclave.ErrSealedAuthentication)
		delete(m.answers, fnDecryptInit)
		requireOpens(t, token, blob)
	}
}

// TestUnprotect_TokenWithoutALogin: such a token has no login to lose. It goes
// on once it is back, with its keys looked up again.
func TestUnprotect_TokenWithoutALogin(t *testing.T) {
	m, config := newFake(), fakeConfig(t)
	m.tokens[0].info.flags &^= ckfLoginRequired
	config.PIN = nil
	token := openFake(t, m, config)
	blob, err := token.KeyProtector().Protect(context.Background(), testKey)
	require.NoError(t, err)

	m.answers[fnDecryptInit] = ckrDeviceRemoved
	err = refuseBlob(t, context.Background(), token, blob)
	require.True(t, failedWith(err, ckrDeviceRemoved))
	require.NotErrorIs(t, err, ErrLoginLost)
	delete(m.answers, fnDecryptInit)

	// Another key has the old handle now.
	m.tokens[0].objects = []fakeObject{newFakeKey([]byte("another")), newFakeKey(fakeKeyID)}
	requireOpens(t, token, blob)

	require.ErrorIs(t, refuseBlob(t, context.Background(), token, testBlob([]byte("missing"), len(testKey))), enclave.ErrSealedAuthentication)
}

// TestUnprotect_TheKeyTheBlobNames: a blob opens with the key it names and not
// with the one Open was given, and that key passes the same checks. Where it
// does not, the refusal names its CKA_ID.
func TestUnprotect_TheKeyTheBlobNames(t *testing.T) {
	m := newFake()
	_, blob := sealed(t, m)
	config := fakeConfig(t)
	config.KeyID = []byte("next")
	m.tokens[0].objects = append(m.tokens[0].objects, newFakeKey(config.KeyID))
	token := openFake(t, m, config)
	requireOpens(t, token, blob)
	searches := m.calls[fnFindObjectsInit]
	requireOpens(t, token, blob)
	require.Equal(t, searches, m.calls[fnFindObjectsInit], "a key that passed the checks was looked for again")

	old := m.tokens[0].objects[0]
	extractable := newFakeKey(fakeKeyID)
	extractable[ckaExtractable] = []byte{1}
	for name, tc := range map[string]struct {
		first, last fakeObject
		reason      error
	}{
		"deleted":     {nil, nil, ErrKeyNotFound},
		"two of them": {old, old, ErrKeyAmbiguous},
		"extractable": {nil, extractable, ErrKeyRefused},
	} {
		t.Run(name, func(t *testing.T) {
			token.forget(fakeKeyID, 100)
			m.tokens[0].objects = []fakeObject{tc.first, m.tokens[0].objects[1], tc.last}
			sessions := m.calls[fnOpenSession]
			err := refuseBlob(t, context.Background(), token, blob)
			require.ErrorIs(t, err, enclave.ErrSealedAuthentication)
			require.ErrorIs(t, err, tc.reason)
			require.ErrorContains(t, err, hex.EncodeToString(fakeKeyID))
			require.Equal(t, sessions, m.calls[fnOpenSession], "a sound session was replaced")
		})
	}
}

// TestUnprotect_KeyThatMoved: the handle of a key that was deleted is not
// held on to. Without the key the blob is refused, and with the key back under
// another handle it opens.
func TestUnprotect_KeyThatMoved(t *testing.T) {
	m := newFake()
	token, blob := sealed(t, m)
	old := m.tokens[0].objects[0]
	m.tokens[0].objects[0] = nil
	err := refuseBlob(t, context.Background(), token, blob)
	require.ErrorIs(t, err, enclave.ErrSealedAuthentication)
	require.ErrorIs(t, err, ErrKeyNotFound)
	require.ErrorContains(t, err, hex.EncodeToString(fakeKeyID))

	m.tokens[0].objects = []fakeObject{nil, old}
	requireOpens(t, token, blob)
	m.tokens[0].objects = []fakeObject{nil, nil, old} // while its handle is kept
	requireOpens(t, token, blob)
}

// TestUnprotect_LookupFails: a token that fails while the key is looked for
// says nothing about the blob.
func TestUnprotect_LookupFails(t *testing.T) {
	for _, f := range []function{fnFindObjectsInit, fnGetAttributeValue} {
		m := newFake()
		token, blob := sealed(t, m)
		token.forgetAll()
		m.answers[f] = 0x05
		err := refuseBlob(t, context.Background(), token, blob)
		require.True(t, failedWith(err, 0x05))
		require.NotErrorIs(t, err, enclave.ErrSealedAuthentication)
	}
	// A key that does not show is not missing if the login cannot be asked for.
	m := newFake()
	token, blob := sealed(t, m)
	m.tokens[0].objects[0] = nil
	m.answers[fnGetSessionInfo] = 0x05
	err := refuseBlob(t, context.Background(), token, blob)
	require.True(t, failedWith(err, 0x05))
	require.NotErrorIs(t, err, enclave.ErrSealedAuthentication)
}

// TestOpen_TokenThatRefusesTheNonce: a token that wants a nonce of its own, or
// another tag, is refused before anything is sealed with it, and leaves
// nothing open.
func TestOpen_TokenThatRefusesTheNonce(t *testing.T) {
	on := func(f function, do func(*fakeCrypt) ulong) func(*fakeModule) {
		return func(m *fakeModule) {
			m.after = func(called function, call *fakeCrypt) ulong {
				if called != f {
					return ckrOK
				}
				return do(call)
			}
		}
	}
	for name, spoil := range map[string]func(*fakeModule){
		"refused":              func(m *fakeModule) { m.answers[fnEncryptInit] = 0x71 },
		"refused to open with": func(m *fakeModule) { m.answers[fnDecryptInit] = 0x71 },
		"replaced":             on(fnEncrypt, func(c *fakeCrypt) ulong { c.iv[0]++; return ckrOK }),
		"a shorter tag":        on(fnEncrypt, func(c *fakeCrypt) ulong { *c.outLen -= 4; return ckrOK }),
		"its own put in front": on(fnEncrypt, func(c *fakeCrypt) ulong { *c.outLen += nonceBytes; return ckrOK }),
		"its own not told":     on(fnDecrypt, func(*fakeCrypt) ulong { return 0x40 }),
		"opened to another":    on(fnDecrypt, func(c *fakeCrypt) ulong { c.out[0]++; return ckrOK }),
	} {
		t.Run(name, func(t *testing.T) {
			m := newFake()
			spoil(m)
			err := refuseFake(t, m, fakeConfig(t))
			require.ErrorIs(t, err, ErrMechanismRefused)
			require.NotErrorIs(t, err, enclave.ErrSealedAuthentication)
			require.False(t, m.tokens[0].loggedIn)
		})
	}

	// The token's answer stays readable, and one that is about the login
	// stays about the login.
	m := newFake()
	m.answers[fnEncryptInit] = 0x71
	require.True(t, failedWith(refuseFake(t, m, fakeConfig(t)), 0x71))
	m = newFake()
	m.answers[fnEncryptInit] = ckrUserNotLoggedIn
	err := refuseFake(t, m, fakeConfig(t))
	require.ErrorIs(t, err, ErrLoginLost)
	require.NotErrorIs(t, err, ErrMechanismRefused)
}

// TestRoot_RoundTrip: a provisioned root opens to one value each time, and two
// are not alike. The unsealer keeps a copy of its blob.
func TestRoot_RoundTrip(t *testing.T) {
	m := newFake()
	token := openFake(t, m, fakeConfig(t))
	unseal := func(blob []byte) []byte {
		u, err := token.RootUnsealer(blob)
		require.NoError(t, err)
		clear(blob)
		one, two := make([]byte, enclave.RootKeyBytes), make([]byte, enclave.RootKeyBytes)
		require.NoError(t, u.UnsealRoot(context.Background(), one))
		require.NoError(t, u.UnsealRoot(context.Background(), two))
		require.Equal(t, one, two)
		return one
	}
	first, err := token.ProvisionRoot(context.Background())
	require.NoError(t, err)
	second, err := token.ProvisionRoot(context.Background())
	require.NoError(t, err)
	require.NotEqual(t, unseal(first), unseal(second))

	u, err := token.RootUnsealer([]byte("no blob"))
	require.ErrorIs(t, err, enclave.ErrSealedAuthentication)
	require.Nil(t, u)

	m.answers[fnEncrypt] = 0x05
	blob, err := token.ProvisionRoot(context.Background())
	require.True(t, failedWith(err, 0x05))
	require.Nil(t, blob)
}

// requirePurposes asserts that a blob made for one purpose does not open for
// the other.
func requirePurposes(t *testing.T, token *Token) {
	t.Helper()
	ctx, dst := context.Background(), make([]byte, enclave.RootKeyBytes)
	protected, err := token.KeyProtector().Protect(ctx, testKey)
	require.NoError(t, err)
	root, err := token.ProvisionRoot(ctx)
	require.NoError(t, err)

	require.ErrorIs(t, token.KeyProtector().Unprotect(ctx, root, dst), enclave.ErrSealedAuthentication)
	u, err := token.RootUnsealer(protected)
	require.NoError(t, err)
	require.ErrorIs(t, u.UnsealRoot(ctx, dst), enclave.ErrSealedAuthentication)
	require.Equal(t, make([]byte, enclave.RootKeyBytes), dst)

	require.NoError(t, token.KeyProtector().Unprotect(ctx, protected, dst))
	u, err = token.RootUnsealer(root)
	require.NoError(t, err)
	require.NoError(t, u.UnsealRoot(ctx, dst))
}

// TestPurposes_AreNotInterchangeable: a protected key is no root and a root is
// no protected key.
func TestPurposes_AreNotInterchangeable(t *testing.T) {
	requirePurposes(t, openFake(t, newFake(), fakeConfig(t)))
}

// TestProtect_Concurrent: more calls than sessions, with a key that is looked
// for by several at once, all succeed.
func TestProtect_Concurrent(t *testing.T) {
	m, config := newFake(), fakeConfig(t)
	config.Sessions = 2
	token := openFake(t, m, config)
	var calls sync.WaitGroup
	for range 16 {
		calls.Go(func() {
			for range 8 {
				blob, err := token.KeyProtector().Protect(context.Background(), testKey)
				if err != nil {
					t.Errorf("protect: %v", err)
					return
				}
				token.forgetAll()
				key := make([]byte, len(testKey))
				if err := token.KeyProtector().Unprotect(context.Background(), blob, key); err != nil || !bytes.Equal(key, testKey) {
					t.Errorf("unprotect: %v", err)
				}
			}
		})
	}
	calls.Wait()
}

// TestProtect_Closed: a closed Token seals and opens nothing.
func TestProtect_Closed(t *testing.T) {
	token, blob := sealed(t, newFake())
	require.NoError(t, token.Close())
	_, err := token.KeyProtector().Protect(context.Background(), testKey)
	require.ErrorIs(t, err, ErrClosed)
	require.ErrorIs(t, refuseBlob(t, context.Background(), token, blob), ErrClosed)
}
