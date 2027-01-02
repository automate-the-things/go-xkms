//go:build softhsm

package pkcs11

import (
	"context"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-enclave/providertest"
)

// openSoft opens the token with the key of the CKA_ID. The Token is closed
// before the token is initialized anew at the end of the test.
func (s *softToken) openSoft(t *testing.T, id []byte) *Token {
	t.Helper()
	config := s.config(t)
	config.KeyID = id
	token, err := Open(context.Background(), config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, token.Close()) })
	return token
}

// conform runs the suite of go-enclave with nothing skipped.
//
// SoftHSM decrypts inside this process, so the sweep for copies of a key
// covers the module and the C stack too. A preemption signal can have the
// kernel save the module's registers in memory the Go runtime owns; the sweep
// means something only without those signals, so a run with them fails.
func conform(t *testing.T, mode enclave.Mode, provider func(*Token) any) {
	t.Helper()
	require.True(t, slices.Contains(strings.Split(os.Getenv("GODEBUG"), ","), "asyncpreemptoff=1"),
		"GODEBUG lacks asyncpreemptoff=1: run make test-enclaveprovider-pkcs11")
	s := newSoft(t)
	s.generate(t, softAESKeyGen, nil)
	token := s.openSoft(t, fakeKeyID)
	require.NoError(t, providertest.TestProvider(context.Background(), providertest.Config{
		New:   func() (any, error) { return provider(token), nil },
		Modes: []enclave.Mode{mode},
		Logf:  t.Logf,
	}))
}

func TestProviderConformance_PerOperation_OnSoftHSM(t *testing.T) {
	conform(t, enclave.ModePerOperation, func(token *Token) any { return token.KeyProtector() })
}

func TestProviderConformance_RootKey_OnSoftHSM(t *testing.T) {
	conform(t, enclave.ModeRootKey, func(token *Token) any {
		root, err := token.ProvisionRoot(context.Background())
		require.NoError(t, err)
		unsealer, err := token.RootUnsealer(root)
		require.NoError(t, err)
		return unsealer
	})
}

// TestSealer_RoundTripInBothModes_OnSoftHSM: a sealer over the token seals a
// value and opens it.
func TestSealer_RoundTripInBothModes_OnSoftHSM(t *testing.T) {
	s := newSoft(t)
	s.generate(t, softAESKeyGen, nil)
	token := s.openSoft(t, fakeKeyID)
	root, err := token.ProvisionRoot(context.Background())
	require.NoError(t, err)
	unsealer, err := token.RootUnsealer(root)
	require.NoError(t, err)

	for mode, provider := range map[enclave.Mode]enclave.SealerOption{
		enclave.ModePerOperation: enclave.WithKeyProtector(token.KeyProtector()),
		enclave.ModeRootKey:      enclave.WithRootUnsealer(unsealer),
	} {
		sealer, err := enclave.NewSealer(provider)
		require.NoError(t, err)
		require.Equal(t, mode, sealer.Mode())
		const value = "a value to keep"
		kept, err := sealer.Seal(context.Background(), []byte(value))
		require.NoError(t, err)
		opened, err := kept.Open(context.Background())
		require.NoError(t, err)
		require.NoError(t, opened.WithBytes(func(view []byte) error {
			require.Equal(t, value, string(view))
			return nil
		}))
		require.NoError(t, opened.Destroy())
		require.NoError(t, kept.Destroy())
		require.NoError(t, sealer.Destroy())
	}
}

// TestUnprotect_OlderKeyAfterANewOne_OnSoftHSM: once a new key is in use, the
// blobs of the older one open while it is on the token.
func TestUnprotect_OlderKeyAfterANewOne_OnSoftHSM(t *testing.T) {
	s, next := newSoft(t), []byte("next")
	s.generate(t, softAESKeyGen, nil)
	s.generate(t, softAESKeyGen, fakeObject{ckaID: next})
	before := s.openSoft(t, fakeKeyID)
	blob, err := before.KeyProtector().Protect(context.Background(), testKey)
	require.NoError(t, err)
	require.NoError(t, before.Close())

	after := s.openSoft(t, next)
	requireOpens(t, after, blob)
	newer, err := after.KeyProtector().Protect(context.Background(), testKey)
	require.NoError(t, err)
	b, err := parseBlob(newer)
	require.NoError(t, err)
	require.Equal(t, next, b.id)
	requireOpens(t, after, newer)
}

// TestUnprotect_KeyThatLeftTheToken_OnSoftHSM: a blob whose key was deleted is
// refused with the CKA_ID in the text, also while the Token still has the
// key's handle.
func TestUnprotect_KeyThatLeftTheToken_OnSoftHSM(t *testing.T) {
	s := newSoft(t)
	s.generate(t, softAESKeyGen, nil)
	token := s.openSoft(t, fakeKeyID)
	blob, err := token.KeyProtector().Protect(context.Background(), testKey)
	require.NoError(t, err)
	requireOpens(t, token, blob)

	require.Equal(t, cksRWUserFunctions, s.state(t))
	k, err := findKey(s.module, s.session, fakeKeyID, defaultKeyBits)
	require.NoError(t, err)
	s.must(t, fnDestroyObject, uintptr(s.session), uintptr(k.object))

	for range 2 {
		err = refuseBlob(t, context.Background(), token, blob)
		require.ErrorIs(t, err, enclave.ErrSealedAuthentication)
		require.ErrorIs(t, err, ErrKeyNotFound)
		require.ErrorContains(t, err, hex.EncodeToString(fakeKeyID))
	}
}

// TestUnprotect_LoginLost_OnSoftHSM: a logout by another part of the program
// ends the Token's use, and says nothing about the blob.
func TestUnprotect_LoginLost_OnSoftHSM(t *testing.T) {
	s := newSoft(t)
	s.generate(t, softAESKeyGen, nil)
	token := s.openSoft(t, fakeKeyID)
	blob, err := token.KeyProtector().Protect(context.Background(), testKey)
	require.NoError(t, err)
	s.must(t, fnLogout, uintptr(s.session))
	for range 2 {
		err = refuseBlob(t, context.Background(), token, blob)
		require.ErrorIs(t, err, ErrLoginLost)
		require.NotErrorIs(t, err, enclave.ErrSealedAuthentication)
	}
}

// TestUnprotect_Altered_OnSoftHSM: the token's own refusal of a ciphertext is
// one about the blob.
func TestUnprotect_Altered_OnSoftHSM(t *testing.T) {
	s := newSoft(t)
	s.generate(t, softAESKeyGen, nil)
	token := s.openSoft(t, fakeKeyID)
	blob, err := token.KeyProtector().Protect(context.Background(), testKey)
	require.NoError(t, err)
	blob[len(blob)-1] ^= 1
	require.ErrorIs(t, refuseBlob(t, context.Background(), token, blob), enclave.ErrSealedAuthentication)
}

// TestPurposes_AreNotInterchangeable_OnSoftHSM is
// [TestPurposes_AreNotInterchangeable] with the token's own check of the
// additional data.
func TestPurposes_AreNotInterchangeable_OnSoftHSM(t *testing.T) {
	s := newSoft(t)
	s.generate(t, softAESKeyGen, nil)
	requirePurposes(t, s.openSoft(t, fakeKeyID))
}
