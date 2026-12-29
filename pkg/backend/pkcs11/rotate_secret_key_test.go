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
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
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

// stagedKeys returns the staged replacements of the key attrs names.
func stagedKeys(t *testing.T, b *Backend, attrs *types.KeyAttributes) []pkcs11.ObjectHandle {
	t.Helper()
	var held []pkcs11.ObjectHandle
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) (err error) {
		held, err = b.findAllObjects(session, stagedKeyTemplate(attrs))
		return err
	}))
	return held
}

// onSetAttribute has the backend write the attributes of a rotated key through
// set, which is told the number of the call, from 1. It returns what puts the
// token's own answer back.
func onSetAttribute(t *testing.T, set func(call int, ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle, attrs []*pkcs11.Attribute) error) (restore func()) {
	t.Helper()
	prev, call := ctxSetAttributeValue, 0
	ctxSetAttributeValue = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle, attrs []*pkcs11.Attribute) error {
		call++
		return set(call, ctx, session, key, attrs)
	}
	restore = func() { ctxSetAttributeValue = prev }
	t.Cleanup(restore)
	return restore
}

// countGenerated counts the secret keys the backend generates from now on.
func countGenerated(t *testing.T) *int {
	t.Helper()
	prev, count := ctxGenerateKey, 0
	ctxGenerateKey = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, mech []*pkcs11.Mechanism, template []*pkcs11.Attribute) (pkcs11.ObjectHandle, error) {
		count++
		return prev(ctx, session, mech, template)
	}
	t.Cleanup(func() { ctxGenerateKey = prev })
	return &count
}

// anotherBackend returns a second backend on b's token, as another process has
// one: with its own locks and its own byte counts.
func anotherBackend(b *Backend) *Backend {
	other := &Backend{config: b.config, tracker: backend.NewMemoryAEADTracker()}
	other.SetSessionPool(b.Pool())
	return other
}

// stopAfterGenerating leaves the token as a process that exits between the
// generation of the new key and the destruction of the old one does.
func stopAfterGenerating(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
	t.Helper()
	prev := ctxDestroyObject
	ctxDestroyObject = func(*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) error { return errToken }
	defer func() { ctxDestroyObject = prev }()
	require.ErrorIs(t, b.RotateKey(context.Background(), attrs), errToken)
	require.Len(t, stagedKeys(t, b, attrs), 1)
}

// stopBeforeRenaming leaves the token as a process that exits after the
// destruction of the old key does. The first written calls of the rename that
// would follow still reach the token. The trial that comes before the
// destruction is two calls.
func stopBeforeRenaming(t *testing.T, b *Backend, attrs *types.KeyAttributes, written int) {
	t.Helper()
	restore := onSetAttribute(t, func(call int, ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle, values []*pkcs11.Attribute) error {
		if call > 2+written {
			return errToken
		}
		return ctx.SetAttributeValue(session, key, values)
	})
	defer restore()
	require.ErrorIs(t, b.RotateKey(context.Background(), attrs), errToken)
	require.Empty(t, namedSecretKeys(t, b, attrs))
	require.Len(t, stagedKeys(t, b, attrs), 1)
}

// TestRotateKey_StoppedBeforeTheOldKeyIsGone stops a rotation while both keys
// are on the token. The name selects the old key alone, here and in another
// process, and the next rotation takes up the staged key.
func TestRotateKey_StoppedBeforeTheOldKeyIsGone(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-stopped-early")
	attrs, sealed := rotationKey(t, b)
	before, generated := namedSecretKeys(t, b, attrs), countGenerated(t)
	stopAfterGenerating(t, b, attrs)

	other := anotherBackend(b)
	assert.Equal(t, before, namedSecretKeys(t, b, attrs))
	assert.True(t, opens(t, other, attrs, sealed))
	assert.True(t, opens(t, b, attrs, sealMessage(t, other, attrs)))
	assert.Len(t, stagedKeys(t, b, attrs), 1, "a use must not take the staged key while the old one is there")
	handle, err := b.FindSecretKey(attrs)
	require.NoError(t, err)
	assert.Equal(t, before[0], handle)

	staged := stagedKeys(t, b, attrs)
	require.NoError(t, other.RotateKey(context.Background(), attrs))
	assert.Equal(t, staged, namedSecretKeys(t, b, attrs))
	assert.Empty(t, stagedKeys(t, b, attrs))
	assert.Equal(t, 1, *generated, "the retry must use the staged key")
	assert.False(t, opens(t, b, attrs, sealed))
}

// TestRotateKey_AnotherBackendDuringTheRotation encrypts through a second
// backend at the moment both keys are on the token. The message must be sealed
// under the old key, which a rotation that fails then keeps.
func TestRotateKey_AnotherBackendDuringTheRotation(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-another-backend")
	attrs, _ := rotationKey(t, b)
	other := anotherBackend(b)
	var during *types.EncryptedData
	onDestroy(t, func(int, *pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) error {
		during = sealMessage(t, other, attrs)
		return errToken
	})
	require.ErrorIs(t, b.RotateKey(context.Background(), attrs), errToken)
	assert.True(t, opens(t, b, attrs, during))
}

// TestRotateKey_StoppedAfterTheOldKeyIsGone stops a rotation once the old key
// is destroyed: before the new key is renamed and half way through. Whatever
// comes next finishes it with the same key, in this process or in another.
func TestRotateKey_StoppedAfterTheOldKeyIsGone(t *testing.T) {
	ctx := context.Background()
	next := map[string]func(t *testing.T, b *Backend, attrs *types.KeyAttributes){
		"rotate again": func(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
			require.NoError(t, b.RotateKey(ctx, attrs))
		},
		"encrypt": func(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
			sealMessage(t, b, attrs)
		},
		"encrypt with a nonce": func(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
			encrypter, err := b.SymmetricEncrypter(ctx, attrs)
			require.NoError(t, err)
			nonce := make([]byte, 12) // new each time: the claims are the process's, not the backend's
			_, err = rand.Read(nonce)
			require.NoError(t, err)
			_, err = encrypter.Encrypt([]byte("message"), &types.EncryptOptions{Nonce: nonce})
			require.NoError(t, err)
			_, err = encrypter.Encrypt([]byte("message"), &types.EncryptOptions{Nonce: nonce})
			require.ErrorIs(t, err, backend.ErrNonceReused, "the nonce must be claimed")
		},
		"encrypt without authentication": func(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
			encrypter, err := b.SymmetricEncrypter(ctx, attrs)
			require.NoError(t, err)
			_, err = encrypter.Encrypt(make([]byte, 16), &types.EncryptOptions{Mode: types.CipherModeECB})
			require.NoError(t, err)
		},
		"decrypt what the old key sealed": func(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
			encrypter, err := b.SymmetricEncrypter(ctx, attrs)
			require.NoError(t, err)
			_, err = encrypter.Decrypt(&types.EncryptedData{Ciphertext: []byte("message"), Nonce: make([]byte, 12), Tag: make([]byte, 16)}, nil)
			require.ErrorContains(t, err, "decryption failed (authentication error)")
		},
	}
	for name, use := range next {
		for written, state := range []string{"not renamed", "half renamed"} {
			t.Run(name+"/"+state, func(t *testing.T) {
				b := newProvisionedBackend(t, "rotate-stopped-late")
				attrs, sealed := rotationKey(t, b)
				generated := countGenerated(t)
				stopBeforeRenaming(t, b, attrs, written)
				staged := stagedKeys(t, b, attrs)
				handle, err := b.FindSecretKey(attrs)
				require.NoError(t, err, "the key is not gone")
				assert.Equal(t, staged[0], handle)

				use(t, anotherBackend(b), attrs)
				assert.Equal(t, staged, namedSecretKeys(t, b, attrs))
				assert.Empty(t, stagedKeys(t, b, attrs))
				assert.Equal(t, 1, *generated, "one rotation generates one key")
				assert.False(t, opens(t, b, attrs, sealed))
				assert.True(t, opens(t, b, attrs, sealMessage(t, b, attrs)))
			})
		}
	}
}

// TestRotateKey_UnfinishedRotationThatCannotFinish has the token go on refusing
// the rename. A use reports that instead of taking the staged key.
func TestRotateKey_UnfinishedRotationThatCannotFinish(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-stuck")
	attrs, _ := rotationKey(t, b)
	stopBeforeRenaming(t, b, attrs, 0)
	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	require.NoError(t, err)
	onSetAttribute(t, func(int, *pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle, []*pkcs11.Attribute) error {
		return errToken
	})

	_, err = encrypter.Encrypt([]byte("message"), nil)
	require.ErrorIs(t, err, errToken)
	assert.ErrorContains(t, err, "finish the rotation")
	assert.Len(t, stagedKeys(t, b, attrs), 1)
	require.ErrorIs(t, (&Backend{}).finishRotation(attrs), ErrNotInitialized)
}

// TestRotateKey_TokenThatDoesNotRename refuses the rename from the start. The
// rotation must find that out while the old key is still there.
func TestRotateKey_TokenThatDoesNotRename(t *testing.T) {
	for refused, attribute := range map[int]string{1: "CKA_ID", 2: "CKA_LABEL"} {
		t.Run(attribute, func(t *testing.T) {
			b := newProvisionedBackend(t, "rotate-no-rename")
			attrs, sealed := rotationKey(t, b)
			before := namedSecretKeys(t, b, attrs)
			onSetAttribute(t, func(call int, ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle, values []*pkcs11.Attribute) error {
				if call == refused {
					return errToken
				}
				return ctx.SetAttributeValue(session, key, values)
			})

			err := b.RotateKey(context.Background(), attrs)
			require.ErrorIs(t, err, backend.ErrOperationNotSupported)
			require.ErrorIs(t, err, errToken)
			assert.ErrorContains(t, err, attribute)
			assert.Equal(t, before, namedSecretKeys(t, b, attrs))
			assert.Empty(t, stagedKeys(t, b, attrs))
			assert.True(t, opens(t, b, attrs, sealed))
		})
	}
}

// TestRotateKey_StagedKeyIsNotDiscarded fails the destruction of a staged key
// that is not going to be used. The error names both failures.
func TestRotateKey_StagedKeyIsNotDiscarded(t *testing.T) {
	for name, answer := range map[string]error{"an error": errToken, "only says so": nil} {
		t.Run(name, func(t *testing.T) {
			b := newProvisionedBackend(t, "rotate-no-discard")
			attrs, sealed := rotationKey(t, b)
			onSetAttribute(t, func(int, *pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle, []*pkcs11.Attribute) error {
				return pkcs11.Error(pkcs11.CKR_ATTRIBUTE_READ_ONLY)
			})
			onDestroy(t, func(int, *pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) error { return answer })

			err := b.RotateKey(context.Background(), attrs)
			require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_ATTRIBUTE_READ_ONLY))
			if answer == nil {
				answer = hardware.ErrDeleteNotSupportedOnToken
			}
			require.ErrorIs(t, err, answer)
			assert.ErrorContains(t, err, "staged key may still be on the token")
			assert.True(t, opens(t, b, attrs, sealed))
		})
	}
}

// failingTracker is a byte counter whose named calls fail.
type failingTracker struct {
	types.AEADSafetyTracker
	options, setOptions, reset error
}

func (f *failingTracker) GetAEADOptions(keyID string) (*types.AEADOptions, error) {
	if f.options != nil {
		return nil, f.options
	}
	return f.AEADSafetyTracker.GetAEADOptions(keyID)
}

func (f *failingTracker) SetAEADOptions(keyID string, options *types.AEADOptions) error {
	if f.setOptions != nil {
		return f.setOptions
	}
	return f.AEADSafetyTracker.SetAEADOptions(keyID, options)
}

func (f *failingTracker) ResetTracking(keyID string) error {
	if f.reset != nil {
		return f.reset
	}
	return f.AEADSafetyTracker.ResetTracking(keyID)
}

// TestRotateKey_TrackerFailure fails the byte counter. What is prepared before
// the old key goes leaves the token as it was; a count that is not restarted
// afterwards leaves a rotation that the retry finishes with the same key.
func TestRotateKey_TrackerFailure(t *testing.T) {
	ctx := context.Background()
	for name, fail := range map[string]failingTracker{
		"the options are not read": {options: errToken},
		"the options are not set":  {setOptions: errToken},
	} {
		t.Run(name, func(t *testing.T) {
			b := newProvisionedBackend(t, "rotate-tracker")
			attrs, sealed := rotationKey(t, b)
			before, generated := namedSecretKeys(t, b, attrs), countGenerated(t)
			fail.AEADSafetyTracker = backend.NewMemoryAEADTracker()
			working := b.tracker
			b.tracker = &fail
			require.ErrorIs(t, b.RotateKey(ctx, attrs), errToken)
			b.tracker = working
			assert.Equal(t, before, namedSecretKeys(t, b, attrs))
			assert.Zero(t, *generated)
			assert.True(t, opens(t, b, attrs, sealed))
		})
	}

	t.Run("the count is not restarted", func(t *testing.T) {
		b := newProvisionedBackend(t, "rotate-tracker-reset")
		attrs, _ := rotationKey(t, b)
		generated, tracker := countGenerated(t), &failingTracker{AEADSafetyTracker: b.tracker, reset: errToken}
		b.tracker = tracker
		require.ErrorIs(t, b.RotateKey(ctx, attrs), errToken)
		staged := stagedKeys(t, b, attrs)
		require.Len(t, staged, 1)
		assert.Empty(t, namedSecretKeys(t, b, attrs))

		tracker.reset = nil
		require.NoError(t, b.RotateKey(ctx, attrs))
		assert.Equal(t, staged, namedSecretKeys(t, b, attrs))
		assert.Equal(t, 1, *generated, "the retry must not rotate again")
		counted, err := b.tracker.GetBytesEncrypted(createKeyID(attrs))
		require.NoError(t, err)
		assert.Zero(t, counted)
	})
}

// TestRotateKey_RefusesAnotherSize asks for a replacement of another size than
// the key on the token has. The name does not tell the size.
func TestRotateKey_RefusesAnotherSize(t *testing.T) {
	ctx := context.Background()
	b := newProvisionedBackend(t, "rotate-size")
	attrs, sealed := rotationKey(t, b)
	before, generated := namedSecretKeys(t, b, attrs), countGenerated(t)
	smaller := symmetricAttrs(attrs.CN, types.SymmetricAES128GCM)

	err := b.RotateKey(ctx, smaller)
	require.ErrorIs(t, err, backend.ErrInvalidAlgorithm)
	assert.ErrorContains(t, err, "256")
	assert.Zero(t, *generated)
	assert.Equal(t, before, namedSecretKeys(t, b, attrs))
	assert.True(t, opens(t, b, attrs, sealed))

	stopBeforeRenaming(t, b, attrs, 0)
	require.ErrorIs(t, b.RotateKey(ctx, smaller), backend.ErrInvalidAlgorithm)
	assert.Len(t, stagedKeys(t, b, attrs), 1)
}

// TestRotateKey_AnotherReplacementAppears has another process stage a key
// between the first search and the second. Only the key generated here goes.
func TestRotateKey_AnotherReplacementAppears(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-two-staged")
	attrs, sealed := rotationKey(t, b)
	stagedName := createKeyID(attrs) + stagedKeySuffix
	var foreign pkcs11.ObjectHandle
	prev := ctxGenerateKey
	ctxGenerateKey = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, mech []*pkcs11.Mechanism, template []*pkcs11.Attribute) (pkcs11.ObjectHandle, error) {
		foreign = GenerateForeignSecretKey(t, b, stagedName, stagedName)
		return prev(ctx, session, mech, template)
	}
	t.Cleanup(func() { ctxGenerateKey = prev })

	require.ErrorIs(t, b.RotateKey(context.Background(), attrs), backend.ErrOperationNotSupported)
	assert.Equal(t, []pkcs11.ObjectHandle{foreign}, stagedKeys(t, b, attrs))
	assert.True(t, opens(t, b, attrs, sealed))

	GenerateForeignSecretKey(t, b, stagedName, stagedName)
	require.ErrorIs(t, b.RotateKey(context.Background(), attrs), backend.ErrOperationNotSupported, "two staged keys")
	assert.True(t, opens(t, b, attrs, sealed))
}

// TestRotateKey_OldKeyGoesAway has the old key vanish while the new one is
// generated. The staged key may be the only one left, so it stays.
func TestRotateKey_OldKeyGoesAway(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-old-gone")
	attrs, _ := rotationKey(t, b)
	old := namedSecretKeys(t, b, attrs)[0]
	prev := ctxGenerateKey
	ctxGenerateKey = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, mech []*pkcs11.Mechanism, template []*pkcs11.Attribute) (pkcs11.ObjectHandle, error) {
		require.NoError(t, ctx.DestroyObject(session, old))
		return prev(ctx, session, mech, template)
	}
	t.Cleanup(func() { ctxGenerateKey = prev })

	require.ErrorIs(t, b.RotateKey(context.Background(), attrs), backend.ErrKeyNotFound)
	assert.Len(t, stagedKeys(t, b, attrs), 1)
}

// TestStagedKey_ListAndDelete lists one key for a name in every state of a
// rotation, and deletes the staged key with it: left behind, it would come
// back as the key.
func TestStagedKey_ListAndDelete(t *testing.T) {
	ctx := context.Background()
	for name, stop := range map[string]func(*testing.T, *Backend, *types.KeyAttributes){
		"both keys on the token": stopAfterGenerating,
		"the new key alone":      func(t *testing.T, b *Backend, attrs *types.KeyAttributes) { stopBeforeRenaming(t, b, attrs, 0) },
		"the new key, half renamed": func(t *testing.T, b *Backend, attrs *types.KeyAttributes) {
			stopBeforeRenaming(t, b, attrs, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newProvisionedBackend(t, "rotate-list")
			attrs, _ := rotationKey(t, b)
			stop(t, b, attrs)

			listed, err := b.ListKeys(ctx)
			require.NoError(t, err)
			require.Len(t, listed, 1)
			assert.Equal(t, attrs.CN, listed[0].CN)
			assert.Equal(t, attrs.SymmetricAlgorithm, listed[0].SymmetricAlgorithm)

			require.NoError(t, b.DeleteKey(ctx, attrs))
			assert.Empty(t, namedSecretKeys(t, b, attrs))
			assert.Empty(t, stagedKeys(t, b, attrs))
			_, err = b.FindSecretKey(attrs)
			require.ErrorIs(t, err, backend.ErrKeyNotFound)
		})
	}

	t.Run("a key of other software", func(t *testing.T) {
		b := newProvisionedBackend(t, "rotate-list-foreign")
		GenerateForeignSecretKey(t, b, "theirs."+stagedKeySuffix, "id")
		listed, err := b.ListKeys(ctx)
		require.NoError(t, err)
		require.Len(t, listed, 1)
		assert.Equal(t, "theirs."+stagedKeySuffix, listed[0].CN)
		assert.Empty(t, listed[0].SymmetricAlgorithm)
	})
}

// TestCapabilities_KeyRotation declares the rotation RotateKey performs: of an
// AES key on a generic token, and of none on a PIV token.
func TestCapabilities_KeyRotation(t *testing.T) {
	t.Run("generic token", func(t *testing.T) {
		b := newProvisionedBackend(t, "rotate-capability")
		attrs, _ := rotationKey(t, b)
		require.NoError(t, b.RotateKey(context.Background(), attrs))
		assert.True(t, b.Capabilities().KeyRotation)
	})
	t.Run("PIV token", func(t *testing.T) {
		b := NewUnreadPIVBackend(t, "rotate-capability-piv")
		attrs := symmetricAttrs("aes", types.SymmetricAES256GCM)
		require.ErrorIs(t, b.RotateKey(context.Background(), attrs), backend.ErrOperationNotSupported)
		assert.False(t, b.Capabilities().KeyRotation)
	})
}

// TestRotateKey_UnverifiedDestructionKeepsTheNewKey fails the search that
// follows the destruction of the old key. The rotation is not reported as
// done, the new key, the only one left, is not touched, and the next use
// finishes the rotation with it.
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
	staged := stagedKeys(t, b, attrs)
	require.Len(t, staged, 1)
	assert.False(t, opens(t, b, attrs, sealed))
	assert.True(t, opens(t, b, attrs, sealMessage(t, b, attrs)), "the new key must work")
	after := namedSecretKeys(t, b, attrs)
	assert.Equal(t, staged, after)
	assert.NotEqual(t, before, after)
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
// rotation. Each must wait: a use that ran during a rotation could take the key
// that goes.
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

// TestCheckRotatable accepts CK_FALSE and the requested size alone.
func TestCheckRotatable(t *testing.T) {
	flag := func(value ...byte) *pkcs11.Attribute {
		return &pkcs11.Attribute{Type: pkcs11.CKA_EXTRACTABLE, Value: value}
	}
	size := pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, uint(32))
	require.NoError(t, checkRotatable([]*pkcs11.Attribute{flag(0), size}, 256))
	require.ErrorIs(t, checkRotatable([]*pkcs11.Attribute{flag(0), size}, 128), backend.ErrInvalidAlgorithm)
	for name, answer := range map[string][]*pkcs11.Attribute{
		"extractable":   {flag(1), size},
		"no answer":     nil,
		"nil":           {nil, size},
		"no value":      {flag(), size},
		"a long value":  {flag(0, 0), size},
		"no size":       {flag(0)},
		"a nil size":    {flag(0), nil},
		"an empty size": {flag(0), flag()},
		"three answers": {flag(0), flag(0), size},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, checkRotatable(answer, 256), backend.ErrOperationNotSupported)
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
// handle, and none for no handle or an object without one. A handle that names
// no object is an error. SoftHSM has no post-quantum key, so a data object with
// a CKA_VALUE stands for one.
func TestQuantumPublicValue_ReadsTheObject(t *testing.T) {
	b := newProvisionedBackend(t, "quantum-value")
	pair := ecdsaKeyAttrs("pair", elliptic.P256())
	_, err := b.GenerateKey(context.Background(), pair)
	require.NoError(t, err)

	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		handle, err := b.p11ctx.CreateObject(session, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_DATA),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, "public key"),
			pkcs11.NewAttribute(pkcs11.CKA_VALUE, []byte{1, 2, 3}),
		})
		require.NoError(t, err)
		value, err := quantumPublicValue(b.p11ctx, session, handle)
		require.NoError(t, err)
		assert.Equal(t, []byte{1, 2, 3}, value)

		value, err = quantumPublicValue(b.p11ctx, session, 0)
		require.NoError(t, err)
		assert.Nil(t, value)

		noValue, err := b.findObjectsByClassAndID(session, pkcs11.CKO_PUBLIC_KEY, []byte(createKeyID(pair)))
		require.NoError(t, err)
		require.Len(t, noValue, 1)
		value, err = quantumPublicValue(b.p11ctx, session, noValue[0])
		require.NoError(t, err)
		assert.Nil(t, value)

		_, err = quantumPublicValue(b.p11ctx, session, handle+1000)
		require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_OBJECT_HANDLE_INVALID))
		return nil
	}))
}

// standInMLDSA has the token treat P-256 key pairs as ML-DSA-65 ones, which
// SoftHSM does not have: it generates them, reports them as ML-DSA keys and
// gives them the public value read returns.
func standInMLDSA(t *testing.T, b *Backend, read func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, public pkcs11.ObjectHandle) ([]byte, error)) *types.KeyAttributes {
	t.Helper()
	prevGenerate, prevRead := ctxGenerateQuantumKeyPair, ctxReadPublicValue
	prevType, prevFactory := quantumFamilyMLDSA.keyType, signerFactories[pkcs11.CKK_EC]
	t.Cleanup(func() {
		ctxGenerateQuantumKeyPair, ctxReadPublicValue = prevGenerate, prevRead
		quantumFamilyMLDSA.keyType, signerFactories[pkcs11.CKK_EC] = prevType, prevFactory
	})
	quantumFamilyMLDSA.keyType = pkcs11.CKK_EC
	signerFactories[pkcs11.CKK_EC] = quantumSignerFactory(quantumFamilyMLDSA)
	b.supportsMLDSA, b.mldsaSets = true, []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA65}
	attrs := &types.KeyAttributes{
		CN:                "pq",
		StoreType:         types.StorePKCS11,
		KeyType:           types.KeyTypeSigning,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65},
	}
	ctxGenerateQuantumKeyPair = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, _ []*pkcs11.Mechanism, _, _ []*pkcs11.Attribute) (pkcs11.ObjectHandle, pkcs11.ObjectHandle, error) {
		id := []byte(createQuantumKeyID(attrs))
		p256, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
		require.NoError(t, err)
		return ctx.GenerateKeyPair(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)},
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
				pkcs11.NewAttribute(pkcs11.CKA_ID, id),
				pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, p256),
			},
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
				pkcs11.NewAttribute(pkcs11.CKA_ID, id),
				pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
			})
	}
	ctxReadPublicValue = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, public pkcs11.ObjectHandle) ([]*pkcs11.Attribute, error) {
		value, err := read(ctx, session, public)
		if err != nil {
			return nil, err
		}
		return []*pkcs11.Attribute{{Type: pkcs11.CKA_VALUE, Value: value}}, nil
	}
	return attrs
}

// readPoint gives a stand-in key its own value, the EC point.
func readPoint(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, public pkcs11.ObjectHandle) ([]byte, error) {
	answer, err := ctx.GetAttributeValue(session, public, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil)})
	if err != nil {
		return nil, err
	}
	return answer[0].Value, nil
}

// pairObjects returns the token objects of the key attrs names.
func pairObjects(t *testing.T, b *Backend, attrs *types.KeyAttributes) (held []pkcs11.ObjectHandle) {
	t.Helper()
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) (err error) {
		held, err = b.findAllObjects(session, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(createQuantumKeyID(attrs)))})
		return err
	}))
	return held
}

// TestGenerateQuantumKey_UnreadPublicKeyLeavesNoPair fails the read of the new
// public key. Neither half of the pair stays, and a half that does is reported.
func TestGenerateQuantumKey_UnreadPublicKeyLeavesNoPair(t *testing.T) {
	b := newProvisionedBackend(t, "quantum-rollback")
	attrs := standInMLDSA(t, b, func(*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) ([]byte, error) {
		return nil, pkcs11.Error(pkcs11.CKR_OBJECT_HANDLE_INVALID)
	})
	_, err := b.GenerateKey(context.Background(), attrs)
	require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_OBJECT_HANDLE_INVALID))
	assert.Empty(t, pairObjects(t, b, attrs))

	onDestroy(t, func(call int, ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle) error {
		if call == 1 {
			return errToken
		}
		return ctx.DestroyObject(session, key)
	})
	_, err = b.GenerateKey(context.Background(), attrs)
	require.ErrorIs(t, err, errToken)
	require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_OBJECT_HANDLE_INVALID))
	assert.ErrorContains(t, err, "still on the token")
	assert.Len(t, pairObjects(t, b, attrs), 1, "the other half must still be destroyed")
}

// TestQuantumSigner_SignsWithTheKeyItShows signs through a signer whose handles
// are from another session, and through one whose pair was replaced or lost
// its public half. Only a key with the value the signer shows is used.
func TestQuantumSigner_SignsWithTheKeyItShows(t *testing.T) {
	ctx := context.Background()
	b := newProvisionedBackend(t, "quantum-sign")
	attrs := standInMLDSA(t, b, readPoint)
	var used []pkcs11.ObjectHandle
	prev := ctxSignInit
	ctxSignInit = func(_ *pkcs11.Ctx, _ pkcs11.SessionHandle, _ []*pkcs11.Mechanism, key pkcs11.ObjectHandle) error {
		used = append(used, key)
		return errToken
	}
	t.Cleanup(func() { ctxSignInit = prev })
	sign := func(signer crypto.Signer) error {
		_, err := signer.Sign(nil, []byte("message"), crypto.Hash(0))
		return err
	}

	_, err := b.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	found, err := b.Signer(ctx, attrs)
	require.NoError(t, err)
	signer, ok := found.(*pkcs11MLDSASigner)
	require.True(t, ok)
	require.NotEmpty(t, signer.publicValue, "the lookup must read the value")
	current := signer.privateHandle
	signer.privateHandle, signer.publicHandle = 9001, 9002
	require.ErrorIs(t, sign(signer), errToken)
	assert.Equal(t, []pkcs11.ObjectHandle{current}, used, "the handle must be the signing session's")

	used = nil
	require.NoError(t, b.DeleteKey(ctx, attrs))
	require.ErrorIs(t, sign(signer), backend.ErrKeyNotFound)
	generated, err := b.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	require.ErrorIs(t, sign(signer), backend.ErrKeyNotFound, "the pair was replaced")
	replacement, ok := generated.(*pkcs11MLDSASigner)
	require.True(t, ok)
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		return b.p11ctx.DestroyObject(session, replacement.publicHandle)
	}))
	require.ErrorIs(t, sign(replacement), backend.ErrKeyNotFound, "the public half is gone")
	assert.Empty(t, used)
}

// TestFindKeyPairByID_UnreadQuantumValue reports a public value the token does
// not give because the object is gone, not a key without an identity.
func TestFindKeyPairByID_UnreadQuantumValue(t *testing.T) {
	b := newProvisionedBackend(t, "quantum-unread")
	attrs := standInMLDSA(t, b, readPoint)
	_, err := b.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	ctxReadPublicValue = func(*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) ([]*pkcs11.Attribute, error) {
		return nil, pkcs11.Error(pkcs11.CKR_OBJECT_HANDLE_INVALID)
	}
	_, err = b.Signer(context.Background(), attrs)
	require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_OBJECT_HANDLE_INVALID))
}
