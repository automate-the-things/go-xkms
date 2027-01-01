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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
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

// onDestroy has the backend destroy a half-made key pair through destroy,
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

// finishSearch ends the search a test left open on session.
func finishSearch(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
	if err := ctx.FindObjectsFinal(session); err != nil && !isCKR(err, pkcs11.CKR_OPERATION_NOT_INITIALIZED) {
		return err
	}
	return nil
}

// TestCapabilities_KeyRotation declares no rotation on any token, which is what
// RotateKey does.
func TestCapabilities_KeyRotation(t *testing.T) {
	for name, provision := range map[string]func(*testing.T, string) *Backend{
		"generic": newProvisionedBackend,
		"piv":     NewUnreadPIVBackend,
	} {
		t.Run(name, func(t *testing.T) {
			b := provision(t, "rotate-capability-"+name)
			attrs := symmetricAttrs("aes", types.SymmetricAES256GCM)
			require.ErrorIs(t, b.RotateKey(context.Background(), attrs), backend.ErrOperationNotSupported)
			assert.False(t, b.Capabilities().KeyRotation)
		})
	}
}

// TestRotateKey_Refusals rotates keys of each kind; no key changes.
func TestRotateKey_Refusals(t *testing.T) {
	b := newProvisionedBackend(t, "rotate-refusals")
	ctx := context.Background()
	attrs, sealed := rotationKey(t, b)
	before := namedSecretKeys(t, b, attrs)

	require.ErrorIs(t, b.RotateKey(ctx, attrs), backend.ErrOperationNotSupported)
	require.ErrorIs(t, b.RotateKey(ctx, &types.KeyAttributes{CN: "rsa", KeyAlgorithm: x509.RSA}), backend.ErrOperationNotSupported)
	require.ErrorIs(t, b.RotateKey(ctx, symmetricAttrs("absent", types.SymmetricAES256GCM)), backend.ErrOperationNotSupported)

	assert.Equal(t, before, namedSecretKeys(t, b, attrs))
	assert.True(t, opens(t, b, attrs, sealed))
}

// TestDeleteKey_LeavesALongerNameAlone deletes a key beside one of other
// software whose label only begins with the name of the deleted key. That one
// is listed under its own label and stays.
func TestDeleteKey_LeavesALongerNameAlone(t *testing.T) {
	b := newProvisionedBackend(t, "delete-longer-name")
	ctx := context.Background()
	attrs, _ := rotationKey(t, b)
	label := createKeyID(attrs) + "#rotating"
	foreign := GenerateForeignSecretKey(t, b, label, label)

	require.NoError(t, b.DeleteKey(ctx, attrs))
	assert.Empty(t, namedSecretKeys(t, b, attrs))
	var held []pkcs11.ObjectHandle
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) (err error) {
		held, err = b.findAllObjects(session, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_LABEL, label)})
		return err
	}))
	assert.Equal(t, []pkcs11.ObjectHandle{foreign}, held)
	_, err := b.FindSecretKey(attrs)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
	listed, err := b.ListKeys(ctx)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, label, listed[0].CN)
	assert.Empty(t, listed[0].SymmetricAlgorithm)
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
	assert.False(t, key.Equal((*pkcs11MLDSAPublicKey)(nil)))
	assert.False(t, key.Equal((*pkcs11MLKEMPublicKey)(nil)))
	mldsaKey, mlkemKey := &pkcs11MLDSAPublicKey{*key}, &pkcs11MLKEMPublicKey{*key}
	assert.True(t, mldsaKey.Equal(&pkcs11MLDSAPublicKey{*key}), "the type an ML-DSA signer shows")
	assert.True(t, mlkemKey.Equal(&pkcs11MLKEMPublicKey{*key}), "the type an ML-KEM key shows")
	assert.False(t, mldsaKey.Equal(&pkcs11MLDSAPublicKey{pkcs11QuantumPublicKey{handle: 7, algorithm: "ML-DSA-65", value: []byte{1, 3}}}))
	assert.False(t, mldsaKey.Equal((*pkcs11MLDSAPublicKey)(nil)))
	assert.False(t, mlkemKey.Equal((*pkcs11MLKEMPublicKey)(nil)))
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
// gives them the public value read returns. A signature is checked as an ECDSA
// one.
func standInMLDSA(t *testing.T, b *Backend, read func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, public pkcs11.ObjectHandle) ([]byte, error)) *types.KeyAttributes {
	t.Helper()
	prevGenerate, prevRead := ctxGenerateQuantumKeyPair, ctxReadPublicValue
	prevType, prevFactory := quantumFamilyMLDSA.keyType, signerFactories[pkcs11.CKK_EC]
	prevVerifier := quantumVerifier
	quantumVerifier = p256Verifier
	t.Cleanup(func() {
		quantumVerifier = prevVerifier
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
	ctxGenerateQuantumKeyPair = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, _ []*pkcs11.Mechanism, public, _ []*pkcs11.Attribute) (pkcs11.ObjectHandle, pkcs11.ObjectHandle, error) {
		id, stored := []byte(createQuantumKeyID(attrs)), true
		for _, attribute := range public {
			if attribute.Type == pkcs11.CKA_TOKEN {
				stored = attribute.Value[0] != 0
			}
		}
		p256, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
		require.NoError(t, err)
		return ctx.GenerateKeyPair(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)},
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, stored),
				pkcs11.NewAttribute(pkcs11.CKA_ID, id),
				pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, p256),
			},
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, stored),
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

// p256Verifier is quantumVerifier for the value of a stand-in key: readPoint's
// EC point, and the token's r and s side by side. ECDSA has no context string.
func p256Verifier(value []byte) (func(message, signature []byte, contextString string) error, error) {
	var point []byte
	if _, err := asn1.Unmarshal(value, &point); err != nil {
		return nil, err
	}
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, err
	}
	return func(message, signature []byte, _ string) error {
		half := len(signature) / 2
		if !ecdsa.Verify(public, message, new(big.Int).SetBytes(signature[:half]), new(big.Int).SetBytes(signature[half:])) {
			return errToken
		}
		return nil
	}, nil
}

// signWithECDSA has the token sign with a stand-in key for real.
func signWithECDSA(t *testing.T) {
	t.Helper()
	prev := ctxSignInit
	ctxSignInit = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, _ []*pkcs11.Mechanism, key pkcs11.ObjectHandle) error {
		return ctx.SignInit(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}, key)
	}
	t.Cleanup(func() { ctxSignInit = prev })
}

// valueIsPoint has the token give the EC point of a public key as its value.
func valueIsPoint(t *testing.T) {
	t.Helper()
	prev, prevVerifier := ctxReadPublicValue, quantumVerifier
	quantumVerifier = p256Verifier
	ctxReadPublicValue = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, public pkcs11.ObjectHandle) ([]*pkcs11.Attribute, error) {
		value, err := readPoint(ctx, session, public)
		return []*pkcs11.Attribute{{Type: pkcs11.CKA_VALUE, Value: value}}, err
	}
	t.Cleanup(func() { ctxReadPublicValue, quantumVerifier = prev, prevVerifier })
}

// pointOf returns the value valueIsPoint gives the public key with the CKA_ID
// id, and its handle.
func pointOf(t *testing.T, b *Backend, id []byte) (value []byte, public pkcs11.ObjectHandle) {
	t.Helper()
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		held, err := b.findObjectsByClassAndID(session, pkcs11.CKO_PUBLIC_KEY, id)
		require.NoError(t, err)
		require.Len(t, held, 1)
		public = held[0]
		value, err = readPoint(b.p11ctx, session, public)
		return err
	}))
	return value, public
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

// recordSignInitKeys fails each C_SignInit with errToken and returns the keys it
// was asked for.
func recordSignInitKeys(t *testing.T) *[]pkcs11.ObjectHandle {
	t.Helper()
	used, prev := new([]pkcs11.ObjectHandle), ctxSignInit
	ctxSignInit = func(_ *pkcs11.Ctx, _ pkcs11.SessionHandle, _ []*pkcs11.Mechanism, key pkcs11.ObjectHandle) error {
		*used = append(*used, key)
		return errToken
	}
	t.Cleanup(func() { ctxSignInit = prev })
	return used
}

// TestQuantumSigner_NoPublicValueDoesNotSign replaces the pair of a retained
// signer on a token that omits CKA_VALUE, or gives an empty one. The two pairs
// cannot be told apart, so neither the old signer nor a new one signs.
func TestQuantumSigner_NoPublicValueDoesNotSign(t *testing.T) {
	for name, read := range map[string]func(*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) ([]byte, error){
		"omitted": func(*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) ([]byte, error) {
			return nil, pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID)
		},
		"empty": func(*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) ([]byte, error) {
			return []byte{}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			b := loginTo(t, provisionMLDSATokens(t, "mldsa-1952-1952")[0])
			assertDeclaredSets(t, b, types.QuantumAlgorithmMLDSA65)
			attrs := standInMLDSA(t, b, read)
			used := recordSignInitKeys(t)

			_, err := b.GenerateKey(ctx, attrs)
			requireUndeclaredSet(t, err, types.QuantumAlgorithmMLDSA65)
			assert.Empty(t, pairObjects(t, b, attrs), "the pair that cannot sign must not stay")
			assertDeclaredSets(t, b)

			addPair(t, b)
			retained, err := b.Signer(ctx, attrs)
			require.NoError(t, err)
			require.NoError(t, b.DeleteKey(ctx, attrs))
			addPair(t, b)
			current, err := b.Signer(ctx, attrs)
			require.NoError(t, err)

			for _, signer := range []crypto.Signer{retained, current} {
				_, err = signer.Sign(nil, []byte("message"), crypto.Hash(0))
				require.ErrorIs(t, err, backend.ErrKeyNotFound)
				require.ErrorIs(t, err, backend.ErrNotSupported)
			}
			assert.Empty(t, *used)
		})
	}
}

// TestProbe_PublicKeyDecides logs in to a token that lists ML-DSA-65. The set
// is declared unless a key shows that the token does not give public keys. The
// key is one the token holds or a session pair, which does not stay.
func TestProbe_PublicKeyDecides(t *testing.T) {
	const set = types.QuantumAlgorithmMLDSA65
	omitted := func(*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) ([]byte, error) {
		return nil, pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID)
	}
	noKey := func(*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) ([]byte, error) {
		return []byte("not a key"), nil
	}
	tests := map[string]struct {
		read               func(*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) ([]byte, error)
		held               bool // the token has a pair already
		refuses, undeleted bool // C_GenerateKeyPair or C_DestroyObject fails
		asked              int  // the session pairs asked for
		want               []types.QuantumAlgorithm
	}{
		"a new key gives it":                 {read: readPoint, asked: 1, want: []types.QuantumAlgorithm{set}},
		"a new key omits it":                 {read: omitted, asked: 1},
		"a new key gives no key":             {read: noKey, asked: 1},
		"a new key is not destroyed":         {read: readPoint, undeleted: true, asked: 1},
		"a held key gives it":                {read: readPoint, held: true, want: []types.QuantumAlgorithm{set}},
		"a held key omits it, no new key":    {read: omitted, held: true, refuses: true, asked: 1},
		"no key at all, the list is trusted": {read: omitted, refuses: true, asked: 1, want: []types.QuantumAlgorithm{set}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			b := loginTo(t, provisionMLDSATokens(t, "mldsa-1952-1952")[0])
			attrs := standInMLDSA(t, b, tt.read)
			if tt.held {
				addPair(t, b)
			}
			before := pairObjects(t, b, attrs)
			generate, asked := ctxGenerateQuantumKeyPair, 0
			ctxGenerateQuantumKeyPair = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, mech []*pkcs11.Mechanism, public, private []*pkcs11.Attribute) (pkcs11.ObjectHandle, pkcs11.ObjectHandle, error) {
				asked++
				assert.Contains(t, public, pkcs11.NewAttribute(ckaParameterSet, uint(2)))
				assert.Contains(t, public, pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false))
				assert.Contains(t, private, pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false))
				if tt.refuses {
					return 0, 0, pkcs11.Error(pkcs11.CKR_SESSION_READ_ONLY)
				}
				return generate(ctx, session, mech, public, private)
			}
			if tt.undeleted {
				onDestroy(t, func(int, *pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) error { return errToken })
			}

			b.mu.Lock()
			b.probeQuantumMechanisms()
			b.mu.Unlock()

			assertDeclaredSets(t, b, tt.want...)
			assert.Equal(t, len(tt.want) > 0, b.supportsMLDSA)
			assert.Equal(t, tt.asked, asked)
			if !tt.undeleted {
				assert.ElementsMatch(t, before, pairObjects(t, b, attrs))
			}
		})
	}
}

// addPair puts a stand-in pair on the token, as another program would.
func addPair(t *testing.T, b *Backend) (public, private pkcs11.ObjectHandle) {
	t.Helper()
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) (err error) {
		public, private, err = ctxGenerateQuantumKeyPair(b.p11ctx, session, nil, nil, nil)
		return err
	}))
	return public, private
}

// addSecondPair puts another pair with the CKA_ID of attrs on the token, and
// returns its public and its private half.
func addSecondPair(t *testing.T, b *Backend, attrs *types.KeyAttributes) (public, private pkcs11.ObjectHandle) {
	t.Helper()
	public, private = addPair(t, b)
	require.Len(t, pairObjects(t, b, attrs), 4)
	return public, private
}

// destroyObject destroys an object of the token.
func destroyObject(t *testing.T, b *Backend, object pkcs11.ObjectHandle) {
	t.Helper()
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		return b.p11ctx.DestroyObject(session, object)
	}))
}

// TestQuantumSigner_TwoPairsWithOneID puts a second pair, or one half of it,
// beside the signer's under the same CKA_ID. The private key found need not be
// the one of the public key found, so nothing is signed.
func TestQuantumSigner_TwoPairsWithOneID(t *testing.T) {
	ctx := context.Background()
	b := newProvisionedBackend(t, "quantum-two-pairs")
	attrs := standInMLDSA(t, b, readPoint)
	used := recordSignInitKeys(t)
	_, err := b.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	signer, err := b.Signer(ctx, attrs)
	require.NoError(t, err)
	refused := func(what string) {
		t.Helper()
		_, err := signer.Sign(nil, []byte("message"), crypto.Hash(0))
		require.ErrorIs(t, err, errSeveralObjects, what)
		assert.Empty(t, *used, what)
	}

	public, private := addSecondPair(t, b, attrs)
	refused("two pairs")
	destroyObject(t, b, public)
	refused("two private keys")
	destroyObject(t, b, private)
	_, err = signer.Sign(nil, []byte("message"), crypto.Hash(0))
	require.ErrorIs(t, err, errToken, "one pair signs again")
	*used = nil

	_, private = addSecondPair(t, b, attrs)
	destroyObject(t, b, private)
	refused("two public keys")
}

// TestQuantumSigner_HalvesOfTwoPairs leaves one public and one private key
// under the CKA_ID, each from another pair. Both searches find one object and
// the public value is the one the signer shows, so only the signature tells
// that the private key is another.
func TestQuantumSigner_HalvesOfTwoPairs(t *testing.T) {
	ctx := context.Background()
	b := newProvisionedBackend(t, "quantum-halves")
	attrs := standInMLDSA(t, b, readPoint)
	signWithECDSA(t)
	message := []byte("message")
	sign := func(signer crypto.Signer) ([]byte, error) { return signer.Sign(nil, message, crypto.Hash(0)) }

	generated, err := b.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	first, ok := generated.(*pkcs11MLDSASigner)
	require.True(t, ok)
	signature, err := sign(first)
	require.NoError(t, err)
	verify, err := p256Verifier(first.publicValue)
	require.NoError(t, err)
	require.NoError(t, verify(message, signature, ""))

	public, _ := addSecondPair(t, b, attrs)
	destroyObject(t, b, public)
	destroyObject(t, b, first.privateHandle)
	require.Len(t, pairObjects(t, b, attrs), 2)
	found, err := b.Signer(ctx, attrs)
	require.NoError(t, err)
	for name, signer := range map[string]crypto.Signer{"retained": first, "found": found} {
		signature, err = sign(signer)
		require.ErrorIs(t, err, backend.ErrKeyNotFound, name)
		assert.Nil(t, signature, name)
	}
}

// TestMLDSAVerifier checks a signature under its own key of each parameter
// set, and refuses another key, another message, another context string and a
// value that is no key.
func TestMLDSAVerifier(t *testing.T) {
	message := []byte("message")
	for _, set := range mldsaParameterSets {
		t.Run(string(set.algorithm), func(t *testing.T) {
			key, err := mldsa.GenerateKey(set.parameters())
			require.NoError(t, err)
			other, err := mldsa.GenerateKey(set.parameters())
			require.NoError(t, err)
			signature, err := key.Sign(nil, message, crypto.Hash(0))
			require.NoError(t, err)
			value := key.PublicKey().Bytes()
			require.Len(t, value, int(set.publicKeySize))

			verify, err := quantumVerifier(value)
			require.NoError(t, err)
			require.NoError(t, verify(message, signature, ""))
			require.Error(t, verify(message, signature, "context"))
			require.Error(t, verify([]byte("another"), signature, ""))
			withContext, err := key.Sign(nil, message, &mldsa.Options{Context: "context"})
			require.NoError(t, err)
			require.NoError(t, verify(message, withContext, "context"))
			require.Error(t, verify(message, withContext, ""))
			verify, err = quantumVerifier(other.PublicKey().Bytes())
			require.NoError(t, err)
			require.Error(t, verify(message, signature, ""))
			_, err = quantumVerifier(value[1:])
			require.Error(t, err)
		})
	}
	_, err := quantumVerifier(nil)
	require.Error(t, err)
}

// TestVerifyQuantum_VerifiesWithTheKeyItShows verifies through a public key
// whose handle is from another session, and through one whose pair was
// replaced, has a second one beside it, or no longer gives its value. Only the
// object with the value the key shows is used, by the handle of the session
// that verifies.
func TestVerifyQuantum_VerifiesWithTheKeyItShows(t *testing.T) {
	ctx := context.Background()
	b := newProvisionedBackend(t, "quantum-verify")
	attrs := standInMLDSA(t, b, readPoint)
	var used []pkcs11.ObjectHandle
	prev := ctxVerifyInit
	ctxVerifyInit = func(_ *pkcs11.Ctx, _ pkcs11.SessionHandle, _ []*pkcs11.Mechanism, key pkcs11.ObjectHandle) error {
		used = append(used, key)
		return errToken
	}
	t.Cleanup(func() { ctxVerifyInit = prev })
	shown := func() *pkcs11QuantumPublicKey {
		signer, err := b.Signer(ctx, attrs)
		require.NoError(t, err)
		public, ok := signer.Public().(*pkcs11MLDSAPublicKey)
		require.True(t, ok)
		return &public.pkcs11QuantumPublicKey
	}
	verify := func(public *pkcs11QuantumPublicKey) error {
		return verifyQuantum(public, []byte("message"), []byte("signature"))
	}

	_, err := b.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	public := shown()
	current := public.handle
	public.handle = 9002
	require.ErrorIs(t, verify(public), errToken)
	assert.Equal(t, []pkcs11.ObjectHandle{current}, used, "the handle must be the verifying session's")
	require.ErrorIs(t, b.Verify(attrs, []byte("message"), []byte("signature")), errToken)

	used = nil
	require.NoError(t, b.DeleteKey(ctx, attrs))
	require.ErrorIs(t, verify(public), backend.ErrKeyNotFound)
	_, err = b.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	require.ErrorIs(t, verify(public), backend.ErrKeyNotFound, "the pair was replaced")

	public = shown()
	second, _ := addSecondPair(t, b, attrs)
	require.ErrorIs(t, verify(public), errSeveralObjects)
	destroyObject(t, b, second)
	ctxReadPublicValue = func(*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) ([]*pkcs11.Attribute, error) {
		return nil, pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID)
	}
	require.ErrorIs(t, verify(shown()), backend.ErrKeyNotFound, "the token gives no value")
	assert.Empty(t, used)
}

// TestMLDSAPublicKey_ConvertsTheKeyItShows converts a public key whose handle
// is from another session, and refuses one whose pair was replaced, or that has
// no value.
func TestMLDSAPublicKey_ConvertsTheKeyItShows(t *testing.T) {
	ctx := context.Background()
	b := newProvisionedBackend(t, "quantum-convert")
	private, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	value := private.PublicKey().Bytes()
	attrs := standInMLDSA(t, b, func(*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle) ([]byte, error) {
		return value, nil
	})
	// The value is a real ML-DSA key here, so the real check reads it;
	// standInMLDSA's cleanup puts the variable back.
	quantumVerifier = mldsaVerifier
	_, err = b.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	signer, err := b.Signer(ctx, attrs)
	require.NoError(t, err)
	public, ok := signer.Public().(*pkcs11MLDSAPublicKey)
	require.True(t, ok)
	public.handle = 9002
	converted, err := public.MLDSA()
	require.NoError(t, err)
	assert.Equal(t, value, converted.Bytes())

	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	value = other.PublicKey().Bytes()
	_, err = public.MLDSA()
	require.ErrorIs(t, err, backend.ErrKeyNotFound, "the pair was replaced")

	public.value = nil
	_, err = public.MLDSA()
	require.ErrorIs(t, err, ErrInvalidKeyAttributes)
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
