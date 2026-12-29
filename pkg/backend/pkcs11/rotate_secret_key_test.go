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

//go:build pkcs11

package pkcs11

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
	"github.com/jeremyhahn/go-xkms/pkg/storage/hardware"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// errToken is the failure a test has the token answer with.
var errToken = errors.New("token failure")

// rotationKey generates an AES key and returns its attributes and a message
// sealed under it.
func rotationKey(t *testing.T, b *Backend) (*types.KeyAttributes, *types.EncryptedData) {
	t.Helper()
	attrs := symmetricAttrs("rotated", types.SymmetricAES256GCM)
	_, err := b.GenerateSymmetricKey(context.Background(), attrs)
	require.NoError(t, err)
	return attrs, sealMessage(t, b, attrs)
}

func sealMessage(t *testing.T, b *Backend, attrs *types.KeyAttributes) *types.EncryptedData {
	t.Helper()
	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	require.NoError(t, err)
	sealed, err := encrypter.Encrypt([]byte("message"), nil)
	require.NoError(t, err)
	return sealed
}

// opens reports whether the key attrs names decrypts sealed.
func opens(t *testing.T, b *Backend, attrs *types.KeyAttributes, sealed *types.EncryptedData) bool {
	t.Helper()
	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	require.NoError(t, err)
	opened, err := encrypter.Decrypt(sealed, nil)
	return err == nil && string(opened) == "message"
}

// namedSecretKeys returns the secret keys that share the name of attrs.
func namedSecretKeys(t *testing.T, b *Backend, attrs *types.KeyAttributes) []pkcs11.ObjectHandle {
	t.Helper()
	var held []pkcs11.ObjectHandle
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) (err error) {
		held, err = b.findAllObjects(session, secretKeyTemplate(attrs))
		return err
	}))
	return held
}

// onDestroy has the backend destroy the keys of a rotation through destroy,
// which is told the number of the call, from 1.
func onDestroy(t *testing.T, destroy func(call int, ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle) error) {
	t.Helper()
	prev, call := ctxDestroyObject, 0
	ctxDestroyObject = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle) error {
		call++
		return destroy(call, ctx, session, key)
	}
	t.Cleanup(func() { ctxDestroyObject = prev })
}

// TestRotateKey_StartsAFreshByteCount rotates a key whose byte limit is used
// up. The new key encrypts as many bytes as the limit allows, and no more.
func TestRotateKey_StartsAFreshByteCount(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-byte-count")
	ctx := context.Background()
	attrs, sealed := rotationKey(t, b)
	keyID := createKeyID(attrs)
	require.NoError(t, b.GetTracker().ResetTracking(keyID))
	require.NoError(t, b.GetTracker().SetAEADOptions(keyID, &types.AEADOptions{BytesTracking: true, BytesTrackingLimit: 64}))
	encrypter, err := b.SymmetricEncrypter(ctx, attrs)
	require.NoError(t, err)
	useUp := func() {
		_, err := encrypter.Encrypt(make([]byte, 64), nil)
		require.NoError(t, err)
		_, err = encrypter.Encrypt([]byte("x"), nil)
		require.ErrorIs(t, err, backend.ErrBytesLimitExceeded)
	}

	useUp()
	require.NoError(t, b.RotateKey(ctx, attrs))
	require.Len(t, namedSecretKeys(t, b, attrs), 1)
	assert.False(t, opens(t, b, attrs, sealed), "the name still holds the old key")
	useUp()
}

// TestRotateKey_WithoutOptionsGetsTheDefaults rotates a key this process has
// no byte limit for, one from before a restart.
func TestRotateKey_WithoutOptionsGetsTheDefaults(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-default-limit")
	attrs := symmetricAttrs("rotated", types.SymmetricAES256GCM)
	_, err := b.GenerateSecretKey(attrs, 256)
	require.NoError(t, err)

	require.NoError(t, b.RotateKey(context.Background(), attrs))
	options, err := b.GetTracker().GetAEADOptions(createKeyID(attrs))
	require.NoError(t, err)
	assert.Equal(t, types.DefaultAEADOptions(), options)
}

// TestRotateKey_FailureKeepsTheOldKey has the token fail at each step at which
// the old key is still there. It must stay the only key and decrypt.
func TestRotateKey_FailureKeepsTheOldKey(t *testing.T) {
	tests := map[string]struct {
		fail func(t *testing.T)
		want error
	}{
		"the new key is not generated": {
			fail: func(t *testing.T) {
				prev := ctxGenerateKey
				ctxGenerateKey = func(*pkcs11.Ctx, pkcs11.SessionHandle, []*pkcs11.Mechanism, []*pkcs11.Attribute) (pkcs11.ObjectHandle, error) {
					return 0, errToken
				}
				t.Cleanup(func() { ctxGenerateKey = prev })
			},
			want: errToken,
		},
		"the search for both keys fails": {
			fail: func(t *testing.T) {
				prev := ctxGenerateKey
				ctxGenerateKey = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, mech []*pkcs11.Mechanism, template []*pkcs11.Attribute) (pkcs11.ObjectHandle, error) {
					handle, err := prev(ctx, session, mech, template)
					require.NoError(t, err)
					return handle, ctx.FindObjectsInit(session, nil)
				}
				// The undo finds the session usable again.
				onDestroy(t, func(_ int, ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle) error {
					return errors.Join(finishSearch(ctx, session), ctx.DestroyObject(session, key))
				})
				t.Cleanup(func() { ctxGenerateKey = prev })
			},
			want: pkcs11.Error(pkcs11.CKR_OPERATION_ACTIVE),
		},
		"the old key is not destroyed": {
			fail: func(t *testing.T) {
				onDestroy(t, func(call int, ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle) error {
					if call == 1 {
						return errToken
					}
					return ctx.DestroyObject(session, key)
				})
			},
			want: errToken,
		},
		"the token only says that the old key is destroyed": {
			fail: func(t *testing.T) {
				onDestroy(t, func(call int, ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle) error {
					if call == 1 {
						return nil
					}
					return ctx.DestroyObject(session, key)
				})
			},
			want: hardware.ErrDeleteNotSupportedOnToken,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			b := newProvisionedBackend(t, "rotate-failure")
			attrs, sealed := rotationKey(t, b)
			before := namedSecretKeys(t, b, attrs)
			tt.fail(t)

			require.ErrorIs(t, b.RotateKey(context.Background(), attrs), tt.want)
			assert.Equal(t, before, namedSecretKeys(t, b, attrs))
			assert.True(t, opens(t, b, attrs, sealed), "the old key must still decrypt")
			counted, err := b.GetTracker().GetBytesEncrypted(createKeyID(attrs))
			require.NoError(t, err)
			assert.NotZero(t, counted, "the old key must keep its byte count")
		})
	}
}

// finishSearch ends the search a test left open on session.
func finishSearch(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
	if err := ctx.FindObjectsFinal(session); err != nil && !isCKR(err, pkcs11.CKR_OPERATION_NOT_INITIALIZED) {
		return err
	}
	return nil
}

// TestRotateKey_UndoFailureIsReported has the token destroy nothing at all.
// The error names both failures, because two keys share the name now.
func TestRotateKey_UndoFailureIsReported(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-undo-failure")
	attrs, _ := rotationKey(t, b)
	onDestroy(t, func(int, *pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) error { return errToken })

	err := b.RotateKey(context.Background(), attrs)
	require.ErrorIs(t, err, errToken)
	assert.ErrorContains(t, err, "destroy the old key")
	assert.ErrorContains(t, err, "may still share the name")
	assert.Len(t, namedSecretKeys(t, b, attrs), 2)
}

// TestRotateKey_UnverifiedDestructionKeepsTheNewKey fails the search that
// follows the destruction of the old key. The rotation is not reported as
// done, and the new key, the only one left, is not touched.
func TestRotateKey_UnverifiedDestructionKeepsTheNewKey(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-unverified")
	attrs, sealed := rotationKey(t, b)
	before := namedSecretKeys(t, b, attrs)
	calls := 0
	onDestroy(t, func(call int, ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle) error {
		calls = call
		if err := ctx.DestroyObject(session, key); err != nil {
			return err
		}
		return ctx.FindObjectsInit(session, nil)
	})

	err := b.RotateKey(context.Background(), attrs)
	require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_OPERATION_ACTIVE))
	assert.ErrorContains(t, err, "verify that the old key is gone")
	assert.Equal(t, 1, calls, "only the old key may be destroyed")

	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		return finishSearch(b.p11ctx, session)
	}))
	after := namedSecretKeys(t, b, attrs)
	require.Len(t, after, 1)
	assert.NotEqual(t, before, after)
	assert.False(t, opens(t, b, attrs, sealed))
	assert.True(t, opens(t, b, attrs, sealMessage(t, b, attrs)), "the new key must work")
}

// TestRotateKey_DestroyErrorAfterTheFact has the token destroy the old key and
// answer with an error. The search shows that the rotation is done.
func TestRotateKey_DestroyErrorAfterTheFact(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-late-error")
	attrs, sealed := rotationKey(t, b)
	onDestroy(t, func(_ int, ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle) error {
		return errors.Join(errToken, ctx.DestroyObject(session, key))
	})

	require.NoError(t, b.RotateKey(context.Background(), attrs))
	require.Len(t, namedSecretKeys(t, b, attrs), 1)
	assert.False(t, opens(t, b, attrs, sealed))
}

// TestRotateKey_WaitsForUsesOfTheKey holds the lock of a rotation and starts an
// encryption and a decryption, then holds the lock of a use and starts a
// rotation. Each must wait: both keys of a rotation are on the token for a
// moment, and a use that ran then could take the one that goes.
func TestRotateKey_WaitsForUsesOfTheKey(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-concurrent")
	ctx := context.Background()
	attrs, sealed := rotationKey(t, b)
	encrypter, err := b.SymmetricEncrypter(ctx, attrs)
	require.NoError(t, err)

	waits := func(name string, lock, unlock func(), run func() error) {
		t.Helper()
		done := make(chan error, 1)
		lock()
		go func() { done <- run() }()
		select {
		case <-done:
			unlock()
			t.Fatalf("%s did not wait", name)
		case <-time.After(300 * time.Millisecond):
			unlock()
		}
		require.NoError(t, <-done, name)
	}
	waits("Encrypt", b.secretKeyUse.Lock, b.secretKeyUse.Unlock, func() error {
		_, err := encrypter.Encrypt([]byte("message"), nil)
		return err
	})
	waits("Decrypt", b.secretKeyUse.Lock, b.secretKeyUse.Unlock, func() error {
		_, err := encrypter.Decrypt(sealed, nil)
		return err
	})
	waits("RotateKey", b.secretKeyUse.RLock, b.secretKeyUse.RUnlock, func() error {
		return b.RotateKey(ctx, attrs)
	})
}

// TestRotateKey_RefusesAnExtractableKey rotates a key that was imported to be
// exported. A generated key could not be, so the old one stays.
func TestRotateKey_RefusesAnExtractableKey(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-extractable")
	attrs := symmetricAttrs("rotated", types.SymmetricAES256GCM)
	keyID := createKeyID(attrs)
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		_, err := b.p11ctx.CreateObject(session, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, keyID),
			pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(keyID)),
			pkcs11.NewAttribute(pkcs11.CKA_ENCRYPT, true),
			pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true),
			pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, true),
			pkcs11.NewAttribute(pkcs11.CKA_VALUE, make([]byte, 32)),
		})
		return err
	}))
	sealed, before := sealMessage(t, b, attrs), namedSecretKeys(t, b, attrs)

	err := b.RotateKey(context.Background(), attrs)
	require.ErrorIs(t, err, backend.ErrOperationNotSupported)
	assert.ErrorContains(t, err, "extractable")
	assert.Equal(t, before, namedSecretKeys(t, b, attrs))
	assert.True(t, opens(t, b, attrs, sealed))
}

// TestRequireNotExtractable accepts CK_FALSE alone.
func TestRequireNotExtractable(t *testing.T) {
	flag := func(value ...byte) *pkcs11.Attribute {
		return &pkcs11.Attribute{Type: pkcs11.CKA_EXTRACTABLE, Value: value}
	}
	require.NoError(t, requireNotExtractable([]*pkcs11.Attribute{flag(0)}))
	for name, answer := range map[string][]*pkcs11.Attribute{
		"true":         {flag(1)},
		"no answer":    nil,
		"nil":          {nil},
		"no value":     {flag()},
		"a long value": {flag(0, 0)},
		"two answers":  {flag(0), flag(0)},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, requireNotExtractable(answer), backend.ErrOperationNotSupported)
		})
	}
}

// TestRotateKey_Refusals rotates what must not rotate; no key changes.
func TestRotateKey_Refusals(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-refusals")
	ctx := context.Background()
	attrs, sealed := rotationKey(t, b)
	shared := symmetricAttrs("shared", types.SymmetricAES256GCM)
	for range 2 {
		GenerateForeignSecretKey(t, b, createKeyID(shared), createKeyID(shared))
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()

	require.ErrorIs(t, b.RotateKey(ctx, nil), ErrInvalidKeyAttributes)
	require.ErrorIs(t, b.RotateKey(ctx, &types.KeyAttributes{CN: "rsa", KeyAlgorithm: x509.RSA}), backend.ErrOperationNotSupported)
	require.ErrorIs(t, b.RotateKey(ctx, symmetricAttrs("absent", types.SymmetricAES256GCM)), backend.ErrKeyNotFound)
	require.ErrorIs(t, b.RotateKey(ctx, shared), backend.ErrOperationNotSupported)
	require.ErrorIs(t, b.RotateKey(cancelled, attrs), context.Canceled)
	require.Error(t, b.RotateKey(ctx, symmetricAttrs("rotated", types.SymmetricChaCha20Poly1305)))
	require.ErrorIs(t, (&Backend{config: b.config}).RotateKey(ctx, attrs), ErrNotInitialized)

	assert.Len(t, namedSecretKeys(t, b, shared), 2)
	assert.Len(t, namedSecretKeys(t, b, attrs), 1)
	assert.True(t, opens(t, b, attrs, sealed))
}

// TestVerifyKeyRemoved_FailedSearch fails the search that is to prove a
// deletion. A search without an answer is no proof.
func TestVerifyKeyRemoved_FailedSearch(t *testing.T) {
	b := newProvisionedBackend(t, "verify-failed-search")
	attrs := symmetricAttrs("aes", types.SymmetricAES256GCM)
	searches, err := b.keyObjectSearches(attrs)
	require.NoError(t, err)

	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		require.NoError(t, b.verifyKeyRemoved(session, searches, attrs.CN), "no key has the name")
		require.NoError(t, b.p11ctx.FindObjectsInit(session, nil), "leave a stale search on the session")
		err := b.verifyKeyRemoved(session, searches, attrs.CN)
		require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_OPERATION_ACTIVE))
		require.ErrorContains(t, err, attrs.CN)
		return finishSearch(b.p11ctx, session)
	}))
}

// pivLibrary is a path Config.IsYubiKeyPIV takes for the YubiKey module.
const pivLibrary = "/usr/lib/libykcs11.so"

// NewUnreadPIVBackend returns a backend on a token that is taken for a YubiKey
// PIV token and whose slots could not be read at login.
func NewUnreadPIVBackend(t *testing.T, label string) *Backend {
	t.Helper()
	b := newProvisionedBackend(t, label)
	b.mu.Lock()
	defer b.mu.Unlock()
	config, pool := *b.config, b.pool
	config.Library = pivLibrary
	b.config = &config
	b.pool = &SessionPool{} // serves no session
	b.attachSlotModel()
	b.pool = pool
	return b
}

// TestSlotModel_UnreadSlots gives a PIV token a slot model whether its slots
// were read or not. One that was not read answers with the reason.
func TestSlotModel_UnreadSlots(t *testing.T) {
	for name, tt := range map[string]struct {
		b    *Backend
		want error
	}{
		"the inventory failed": {NewUnreadPIVBackend(t, "unread-slots"), ErrSessionPoolClosed},
		"before the login":     {&Backend{config: &Config{Library: pivLibrary}}, ErrNotInitialized},
	} {
		t.Run(name, func(t *testing.T) {
			model := tt.b.SlotModel()
			require.NotNil(t, model)
			assert.Equal(t, pivcert.AllSlots(), model.AllSlots())
			_, err := model.AvailableSlots()
			require.ErrorIs(t, err, tt.want)
			_, err = model.OccupiedSlots()
			require.ErrorIs(t, err, tt.want)
			_, err = model.IsOccupied(pivcert.PIVSlotAuthentication)
			require.ErrorIs(t, err, tt.want)
			_, err = model.NextAvailable()
			require.ErrorIs(t, err, tt.want)
			_, err = model.SlotOccupancy(pivcert.PIVSlotAuthentication)
			require.ErrorIs(t, err, tt.want)
			require.ErrorIs(t, model.Refresh(), tt.want)
			require.ErrorIs(t, tt.b.RotateKey(context.Background(), symmetricAttrs("aes", types.SymmetricAES256GCM)), backend.ErrOperationNotSupported)
		})
	}
	require.Nil(t, (&Backend{config: &Config{Library: "/usr/lib/other.so"}}).SlotModel())
}

// TestQuantumPublicKey_Equal compares by the encoded key: a handle a token
// gives out again is not the same key, and another handle may be.
func TestQuantumPublicKey_Equal(t *testing.T) {
	key := &pkcs11QuantumPublicKey{pool: &SessionPool{}, handle: 7, algorithm: "ML-DSA-65", value: []byte{1, 2}}
	assert.True(t, key.Equal(&pkcs11QuantumPublicKey{handle: 9, algorithm: "ML-DSA-65", value: []byte{1, 2}}), "another login's handle")
	assert.False(t, key.Equal(&pkcs11QuantumPublicKey{pool: key.pool, handle: 7, algorithm: "ML-DSA-65", value: []byte{1, 3}}), "a handle given out again")
	assert.False(t, key.Equal(&pkcs11QuantumPublicKey{handle: 7, algorithm: "ML-DSA-87", value: []byte{1, 2}}))
	assert.False(t, key.Equal((*pkcs11QuantumPublicKey)(nil)))
	assert.False(t, key.Equal([]byte{1, 2}))
	unknown := &pkcs11QuantumPublicKey{pool: key.pool, handle: 7, algorithm: "ML-DSA-65"}
	assert.False(t, unknown.Equal(unknown), "a key without a value proves nothing")
}

// TestQuantumPublicValue_ReadsTheObject reads the value of the object behind a
// handle, and none where the token has no such object. A pool that cannot
// serve is an error. SoftHSM has no post-quantum key, so a data object with a
// CKA_VALUE stands for one.
func TestQuantumPublicValue_ReadsTheObject(t *testing.T) {
	b := newProvisionedBackend(t, "quantum-value")
	var handle pkcs11.ObjectHandle
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) (err error) {
		handle, err = b.p11ctx.CreateObject(session, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_DATA),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, "public key"),
			pkcs11.NewAttribute(pkcs11.CKA_VALUE, []byte{1, 2, 3}),
		})
		return err
	}))

	signer, err := newQuantumSigner(quantumFamilyMLDSA, b.pool, handle, 0, []byte("key"))
	require.NoError(t, err)
	public, ok := signer.Public().(*pkcs11QuantumPublicKey)
	require.True(t, ok)
	assert.Equal(t, []byte{1, 2, 3}, public.value)

	value, err := quantumPublicValue(b.pool, handle+1000)
	require.NoError(t, err)
	assert.Nil(t, value)

	_, err = newQuantumSigner(quantumFamilyMLDSA, &SessionPool{}, handle, 0, nil)
	require.ErrorIs(t, err, ErrSessionPoolClosed)
}
