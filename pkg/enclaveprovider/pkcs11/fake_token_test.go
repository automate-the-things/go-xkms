package pkcs11

import (
	"bytes"
	"context"
	"encoding/binary"
	"slices"
	"sync"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"

	enclave "github.com/jeremyhahn/go-enclave"
)

const (
	fakePIN    = "correct-horse"
	fakeLabel  = "sealer"
	fakeSerial = "0001"
)

var fakeKeyID = []byte{0xa1, 0x00, 0xb2}

// fakeModule is a PKCS#11 module in Go. It keeps the rules of the standard a
// provider can break: a session has one search at a time, the login is the
// process's and ends with its last session, and keys show only after it.
type fakeModule struct {
	mu       sync.Mutex
	tokens   []*fakeToken
	sessions map[ulong]*fakeSession
	last     ulong
	users    int
	calls    [functionCount]int

	// answers has a function fail with a value.
	answers map[function]ulong
	// once has the next call of a function fail with a value.
	once map[function]ulong
	// before runs before a function does, without the lock.
	before func(function)
}

type fakeToken struct {
	slot          ulong
	info          tokenInfo
	infoAnswers   ulong
	mechanism     mechanismInfo
	mechanismKind ulong
	pin           string
	loggedIn      bool
	objects       []fakeObject
}

// fakeObject maps an attribute to its value. A nil value is one the token
// calls sensitive, and an attribute that is missing is one it does not know.
type fakeObject map[ulong][]byte

type fakeSession struct {
	token  *fakeToken
	search []ulong // object handles still to be found
	active bool
}

// newFake is a module with one token that holds one key as Open wants it.
func newFake() *fakeModule {
	return &fakeModule{
		tokens:   []*fakeToken{newFakeToken(7, fakeLabel, fakeSerial)},
		sessions: map[ulong]*fakeSession{},
		answers:  map[function]ulong{},
		once:     map[function]ulong{},
	}
}

func newFakeToken(slot ulong, label, serial string) *fakeToken {
	token := &fakeToken{
		slot:          slot,
		pin:           fakePIN,
		mechanismKind: ckmAESGCM,
		mechanism:     mechanismInfo{minKeySize: 16, maxKeySize: 32, flags: ckfEncrypt | ckfDecrypt},
		objects:       []fakeObject{newFakeKey(fakeKeyID)},
	}
	token.info.flags = ckfLoginRequired
	copy(token.info.label[:], bytes.Repeat([]byte(" "), 32))
	copy(token.info.label[:], label)
	copy(token.info.serialNumber[:], bytes.Repeat([]byte(" "), 16))
	copy(token.info.serialNumber[:], serial)
	return token
}

func number(value ulong) []byte { return binary.NativeEndian.AppendUint64(nil, uint64(value)) }

func newFakeKey(id []byte) fakeObject {
	return fakeObject{
		ckaClass: number(ckoSecretKey), ckaKeyType: number(ckkAES), ckaValueLen: number(32), ckaID: id,
		ckaToken: {1}, ckaPrivate: {1}, ckaSensitive: {1}, ckaExtractable: {0}, ckaEncrypt: {1}, ckaDecrypt: {1},
	}
}

// fakeUser is one user's hold on the fake module.
type fakeUser struct {
	*fakeModule
	once sync.Once
}

func (m *fakeModule) load(string) (cryptoki, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users++
	return &fakeUser{fakeModule: m}, nil
}

func (u *fakeUser) close() error {
	u.once.Do(func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.users--
	})
	return nil
}

// at is the locked memory at an address the provider handed over.
func at[T any](address uintptr) *T { return *(**T)(unsafe.Pointer(&address)) }

func (m *fakeModule) call(f function, args ...uintptr) ulong {
	if m.before != nil {
		m.before(f)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls[f]++
	if rv, ok := m.once[f]; ok {
		delete(m.once, f)
		return rv
	}
	if rv, ok := m.answers[f]; ok {
		return rv
	}
	switch f {
	case fnGetSlotList:
		slots := unsafe.Slice(at[ulong](args[1]), *at[ulong](args[2]))
		for i, token := range m.tokens {
			slots[i] = token.slot
		}
		*at[ulong](args[2]) = ulong(len(m.tokens))
		return ckrOK
	case fnGetTokenInfo, fnGetMechanismInfo, fnOpenSession:
		i := slices.IndexFunc(m.tokens, func(token *fakeToken) bool { return token.slot == ulong(args[0]) })
		if i < 0 {
			return 0x03 // CKR_SLOT_ID_INVALID
		}
		return m.onToken(m.tokens[i], f, args)
	}
	session, ok := m.sessions[ulong(args[0])]
	if !ok {
		return ckrSessionHandleInvalid
	}
	return m.inSession(session, f, args)
}

func (m *fakeModule) onToken(token *fakeToken, f function, args []uintptr) ulong {
	switch f {
	case fnGetTokenInfo:
		*at[tokenInfo](args[1]) = token.info
		return token.infoAnswers
	case fnGetMechanismInfo:
		if ulong(args[1]) != token.mechanismKind {
			return ckrMechanismInvalid
		}
		*at[mechanismInfo](args[2]) = token.mechanism
		return ckrOK
	}
	if limit := token.info.maxSessionCount; limit != ckEffectivelyInfinite && limit != ckUnavailableInformation && m.open(token) >= int(limit) {
		return ckrSessionCount
	}
	m.last++
	m.sessions[m.last] = &fakeSession{token: token}
	*at[ulong](args[4]) = m.last
	return ckrOK
}

func (m *fakeModule) open(token *fakeToken) int {
	n := 0
	for _, session := range m.sessions {
		if session.token == token {
			n++
		}
	}
	return n
}

func (m *fakeModule) inSession(session *fakeSession, f function, args []uintptr) ulong {
	token := session.token
	switch f {
	case fnCloseSession:
		delete(m.sessions, ulong(args[0]))
		if m.open(token) == 0 {
			token.loggedIn = false
		}
	case fnLogin:
		pin := ""
		if args[2] != 0 {
			pin = string(unsafe.Slice(at[byte](args[2]), args[3]))
		}
		ownPath := token.info.flags&ckfProtectedAuthenticationPath != 0
		switch {
		case ulong(args[1]) != ckuUser || ownPath != (args[2] == 0):
			return 0x07 // CKR_ARGUMENTS_BAD
		case token.loggedIn:
			return ckrUserAlreadyLoggedIn
		case !ownPath && pin != token.pin:
			return 0xA0 // CKR_PIN_INCORRECT
		}
		token.loggedIn = true
	case fnLogout:
		token.loggedIn = false
	case fnFindObjectsInit:
		if session.active {
			return 0x90 // CKR_OPERATION_ACTIVE
		}
		session.active, session.search = true, nil
		template := unsafe.Slice(at[attribute](args[1]), args[2])
		for i, object := range token.objects {
			matches := token.loggedIn || token.info.flags&ckfLoginRequired == 0
			for _, a := range template {
				matches = matches && bytes.Equal(object[a.kind], unsafe.Slice(at[byte](a.value), a.valueLen))
			}
			if matches {
				session.search = append(session.search, ulong(100+i))
			}
		}
	case fnFindObjects:
		n := copy(unsafe.Slice(at[ulong](args[1]), args[2]), session.search)
		session.search = session.search[n:]
		*at[ulong](args[3]) = ulong(n)
	case fnFindObjectsFinal:
		session.active = false
	case fnGetAttributeValue:
		return token.objects[args[1]-100].read(unsafe.Slice(at[attribute](args[2]), args[3]))
	default:
		return ckrFunctionNotSupported
	}
	return ckrOK
}

func (o fakeObject) read(template []attribute) ulong {
	for i := range template {
		value, known := o[template[i].kind]
		if value == nil || ulong(len(value)) > template[i].valueLen {
			template[i].valueLen = ckUnavailableInformation
			if known {
				return ckrAttributeSensitive
			}
			return ckrAttributeTypeInvalid
		}
		template[i].valueLen = ulong(copy(unsafe.Slice(at[byte](template[i].value), template[i].valueLen), value))
	}
	return ckrOK
}

// loginAsAnother has another part of the program open a session with the
// first token and log in.
func (m *fakeModule) loginAsAnother() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.last++
	m.sessions[m.last] = &fakeSession{token: m.tokens[0]}
	m.tokens[0].loggedIn = true
}

// newPIN is a PIN as a caller hands it over.
func newPIN(t *testing.T, pin string) enclave.ByteAccess {
	t.Helper()
	memory, err := enclave.NewMemory([]byte(pin))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, memory.Destroy()) })
	return memory
}

// requireWiped asserts that the PIN is gone.
func requireWiped(t *testing.T, pin enclave.ByteAccess) {
	t.Helper()
	err := pin.WithBytes(func([]byte) error {
		t.Error("the PIN can still be read")
		return nil
	})
	require.ErrorIs(t, err, enclave.ErrEnclaveDestroyed)
}

// fakeConfig is the configuration that opens the token of newFake.
func fakeConfig(t *testing.T) Config {
	t.Helper()
	return Config{TokenLabel: fakeLabel, KeyID: fakeKeyID, PIN: newPIN(t, fakePIN)}
}

// openFake opens the token and closes it at the end of the test.
func openFake(t *testing.T, m *fakeModule, config Config) *Token {
	t.Helper()
	token, err := openToken(context.Background(), config, m.load)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, token.Close()) })
	return token
}

// refuseFake asserts that the token is refused, that the PIN is wiped and in
// no error text, and that nothing is left open.
func refuseFake(t *testing.T, m *fakeModule, config Config) error {
	t.Helper()
	before := len(m.sessions)
	token, err := openToken(context.Background(), config, m.load)
	require.Error(t, err)
	require.Nil(t, token)
	if config.PIN != nil {
		requireWiped(t, config.PIN)
	}
	require.NotContains(t, err.Error(), fakePIN)
	require.Len(t, m.sessions, before, "a refused Open left a session")
	require.Zero(t, m.users, "a refused Open left its use of the module")
	return err
}
