package pkcs11

import (
	"testing"

	"github.com/stretchr/testify/require"

	enclave "github.com/jeremyhahn/go-enclave"
)

// emptyPIN is a PIN of no bytes, which go-enclave's memory cannot be.
type emptyPIN struct{ enclave.ByteAccess }

func (p emptyPIN) WithBytes(fn func([]byte) error) error {
	return p.ByteAccess.WithBytes(func([]byte) error { return fn(nil) })
}

// TestOpen_KeyRefused: each way a key can be other than the provider asks is
// refused under its own name, and the login ends with the sessions.
func TestOpen_KeyRefused(t *testing.T) {
	set := func(kind ulong, value ...byte) func(*fakeToken) {
		return func(f *fakeToken) { f.objects[0][kind] = value }
	}
	remove := func(kind ulong) func(*fakeToken) {
		return func(f *fakeToken) { delete(f.objects[0], kind) }
	}
	for name, tc := range map[string]struct {
		change    func(*fakeToken)
		reason    error
		attribute string
		disclosed bool
	}{
		"missing":              {func(f *fakeToken) { f.objects = nil }, ErrKeyNotFound, "", false},
		"another CKA_ID":       {set(ckaID, 0xa1), ErrKeyNotFound, "", false},
		"no secret key":        {set(ckaClass, number(3)...), ErrKeyNotFound, "", false},
		"two of them":          {func(f *fakeToken) { f.objects = append(f.objects, newFakeKey(fakeKeyID)) }, ErrKeyAmbiguous, "", false},
		"extractable":          {set(ckaExtractable, 1), ErrKeyRefused, "CKA_EXTRACTABLE", true},
		"not sensitive":        {set(ckaSensitive, 0), ErrKeyRefused, "CKA_SENSITIVE", true},
		"another type":         {set(ckaKeyType, number(0x10)...), ErrKeyRefused, "CKA_KEY_TYPE", true},
		"another size":         {set(ckaValueLen, number(16)...), ErrKeyRefused, "CKA_VALUE_LEN", true},
		"encrypts only":        {set(ckaDecrypt, 0), ErrKeyRefused, "CKA_DECRYPT", true},
		"decrypts only":        {set(ckaEncrypt, 0), ErrKeyRefused, "CKA_ENCRYPT", true},
		"a session object":     {set(ckaToken, 0), ErrKeyRefused, "CKA_TOKEN", true},
		"extractable unknown":  {remove(ckaExtractable), ErrKeyRefused, "CKA_EXTRACTABLE", false},
		"extractable withheld": {set(ckaExtractable), ErrKeyRefused, "CKA_EXTRACTABLE", false},
		"extractable empty":    {func(f *fakeToken) { f.objects[0][ckaExtractable] = []byte{} }, ErrKeyRefused, "CKA_EXTRACTABLE", false},
		"sensitive unknown":    {remove(ckaSensitive), ErrKeyRefused, "CKA_SENSITIVE", false},
		"type unknown":         {remove(ckaKeyType), ErrKeyRefused, "CKA_KEY_TYPE", false},
		"size unknown":         {remove(ckaValueLen), ErrKeyRefused, "CKA_VALUE_LEN", false},
		"token unknown":        {remove(ckaToken), ErrKeyRefused, "CKA_TOKEN", false},
		"encrypt unknown":      {remove(ckaEncrypt), ErrKeyRefused, "CKA_ENCRYPT", false},
		"decrypt unknown":      {remove(ckaDecrypt), ErrKeyRefused, "CKA_DECRYPT", false},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFake()
			tc.change(m.tokens[0])
			err := refuseFake(t, m, fakeConfig(t))
			require.ErrorIs(t, err, tc.reason)
			require.Contains(t, err.Error(), "a100b2", "the error names the CKA_ID")
			require.Equal(t, 1, m.calls[fnLogin])
			require.Zero(t, m.calls[fnLogout])
			require.False(t, m.tokens[0].loggedIn)
			if tc.attribute == "" {
				var selection *KeySelectionError
				require.ErrorAs(t, err, &selection)
				require.Equal(t, KeySelectionError{ID: fakeKeyID, Reason: tc.reason}, *selection)
				return
			}
			var refused *KeyRefusedError
			require.ErrorAs(t, err, &refused)
			require.Equal(t, KeyRefusedError{ID: fakeKeyID, Attribute: tc.attribute, Disclosed: tc.disclosed}, *refused)
			require.Contains(t, err.Error(), tc.attribute)
		})
	}
}

// TestOpen_KeyPrivateOrNot: CKA_PRIVATE is no condition, whatever the token
// says of it.
func TestOpen_KeyPrivateOrNot(t *testing.T) {
	for name, change := range map[string]func(fakeObject){
		"private":     func(fakeObject) {},
		"not private": func(o fakeObject) { o[ckaPrivate] = []byte{0} },
		"unknown":     func(o fakeObject) { delete(o, ckaPrivate) },
		"withheld":    func(o fakeObject) { o[ckaPrivate] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			m := newFake()
			change(m.tokens[0].objects[0])
			require.Equal(t, fakeKeyID, openFake(t, m, fakeConfig(t)).key.id)
		})
	}
}

// TestOpen_KeySizes: each size of AES key is accepted where the configuration
// names it, and only there.
func TestOpen_KeySizes(t *testing.T) {
	for _, bits := range []int{128, 192, 256} {
		for _, configured := range []int{128, 192, 256} {
			m, config := newFake(), fakeConfig(t)
			m.tokens[0].objects[0][ckaValueLen] = number(ulong(bits / 8))
			config.KeyBits = configured
			if bits == configured {
				openFake(t, m, config)
			} else {
				require.ErrorIs(t, refuseFake(t, m, config), ErrKeyRefused)
			}
		}
	}
}
