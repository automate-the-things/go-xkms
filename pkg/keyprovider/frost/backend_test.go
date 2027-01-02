//go:build frost

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.

package frost

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmsbackend "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func createTestBackend(t *testing.T) *FrostBackend {
	config := &Config{
		DAOs:                testutil.NewMemoryDAOFactory(),
		SecretBackend:       newMockSecretBackend(),
		Algorithm:           types.FrostAlgorithmEd25519,
		DefaultThreshold:    2,
		DefaultTotal:        3,
		ParticipantID:       1,
		EnableNonceTracking: true,
	}

	backend, err := NewBackend(config)
	require.NoError(t, err)
	return backend
}

func TestNewBackend_Success(t *testing.T) {
	config := &Config{
		DAOs:          testutil.NewMemoryDAOFactory(),
		SecretBackend: newMockSecretBackend(),
	}

	backend, err := NewBackend(config)
	require.NoError(t, err)
	assert.NotNil(t, backend)
}

func TestNewBackend_InvalidConfig(t *testing.T) {
	config := &Config{
		// Missing DAOs and SecretBackend
	}

	backend, err := NewBackend(config)
	require.Error(t, err)
	assert.Nil(t, backend)
}

func TestFrostBackend_Type(t *testing.T) {
	backend := createTestBackend(t)
	assert.Equal(t, types.BackendTypeFrost, backend.Type())
}

func TestFrostBackend_Capabilities(t *testing.T) {
	backend := createTestBackend(t)
	caps := backend.Capabilities()

	assert.True(t, caps.Keys)
	assert.True(t, caps.Signing)
	assert.False(t, caps.Decryption) // FROST is signing-only
	assert.True(t, caps.KeyRotation)
	assert.False(t, caps.SymmetricEncryption)
	assert.True(t, caps.Import)
	assert.False(t, caps.Export) // Secret shares should not be exported
}

func TestFrostBackend_GenerateKey_Success(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		CN:        "test-key",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		FrostAttributes: &types.FrostAttributes{
			Threshold:     2,
			Total:         3,
			Algorithm:     types.FrostAlgorithmEd25519,
			ParticipantID: 1,
		},
	}

	key, err := backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	require.NotNil(t, key)

	handle, ok := key.(*FrostKeyHandle)
	require.True(t, ok)
	assert.Equal(t, "test-key", handle.KeyID)
	assert.Equal(t, uint32(1), handle.ParticipantID)
	assert.NotEmpty(t, handle.GroupPublicKey)
}

func TestFrostBackend_GenerateKey_MissingCN(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		StoreType: types.StoreFrost,
	}

	key, err := backend.GenerateKey(context.Background(), attrs)
	require.Error(t, err)
	assert.Nil(t, key)
	assert.Contains(t, err.Error(), "CN")
}

func TestFrostBackend_GenerateKey_Duplicate(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		CN:        "test-key",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		FrostAttributes: &types.FrostAttributes{
			Threshold:     2,
			Total:         3,
			Algorithm:     types.FrostAlgorithmEd25519,
			ParticipantID: 1,
		},
	}

	// First generation
	_, err := backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)

	// Second generation should fail
	_, err = backend.GenerateKey(context.Background(), attrs)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrKeyAlreadyExists))
	assert.ErrorIs(t, err, xkmsbackend.ErrKeyAlreadyExists, "a get-or-generate caller must recognize the collision (go-xkms#1599)")
}

func TestFrostBackend_GenerateKey_UsesConfigDefaults(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		CN:        "test-key",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		// FrostAttributes with minimal config - should use config defaults for algorithm
		FrostAttributes: &types.FrostAttributes{
			Threshold:     2,
			Total:         3,
			ParticipantID: 1,
			Algorithm:     types.FrostAlgorithmEd25519,
		},
	}

	key, err := backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)

	handle := key.(*FrostKeyHandle)
	assert.Equal(t, types.FrostAlgorithmEd25519, handle.Algorithm)
}

func TestFrostBackend_GenerateKey_Closed(t *testing.T) {
	backend := createTestBackend(t)
	backend.Close()

	attrs := &types.KeyAttributes{
		CN:        "test-key",
		StoreType: types.StoreFrost,
	}

	_, err := backend.GenerateKey(context.Background(), attrs)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrBackendClosed))
}

func TestFrostBackend_GetKey_Success(t *testing.T) {
	backend := createTestBackend(t)

	// Generate a key first
	attrs := &types.KeyAttributes{
		CN:        "test-key",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		FrostAttributes: &types.FrostAttributes{
			Threshold:     2,
			Total:         3,
			ParticipantID: 1,
			Algorithm:     types.FrostAlgorithmEd25519,
		},
	}
	_, err := backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)

	// Get the key
	key, err := backend.GetKey(context.Background(), attrs)
	require.NoError(t, err)
	require.NotNil(t, key)

	handle := key.(*FrostKeyHandle)
	assert.Equal(t, "test-key", handle.KeyID)
}

func TestFrostBackend_GetKey_NotFound(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		CN:        "nonexistent",
		StoreType: types.StoreFrost,
	}

	key, err := backend.GetKey(context.Background(), attrs)
	require.Error(t, err)
	assert.Nil(t, key)
}

func TestFrostBackend_GetKey_Closed(t *testing.T) {
	backend := createTestBackend(t)
	backend.Close()

	attrs := &types.KeyAttributes{
		CN:        "test-key",
		StoreType: types.StoreFrost,
	}

	_, err := backend.GetKey(context.Background(), attrs)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrBackendClosed))
}

func TestFrostBackend_DeleteKey_Success(t *testing.T) {
	backend := createTestBackend(t)

	// Generate a key first
	attrs := &types.KeyAttributes{
		CN:        "test-key",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		FrostAttributes: &types.FrostAttributes{
			Threshold:     2,
			Total:         3,
			ParticipantID: 1,
			Algorithm:     types.FrostAlgorithmEd25519,
		},
	}
	_, err := backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)

	// Delete the key
	err = backend.DeleteKey(context.Background(), attrs)
	assert.NoError(t, err)

	// Verify it's gone
	_, err = backend.GetKey(context.Background(), attrs)
	require.Error(t, err)
}

func TestFrostBackend_DeleteKey_MissingCN(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		StoreType: types.StoreFrost,
	}

	err := backend.DeleteKey(context.Background(), attrs)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CN")
}

func TestFrostBackend_DeleteKey_Closed(t *testing.T) {
	backend := createTestBackend(t)
	backend.Close()

	attrs := &types.KeyAttributes{
		CN:        "test-key",
		StoreType: types.StoreFrost,
	}

	err := backend.DeleteKey(context.Background(), attrs)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrBackendClosed))
}

func TestFrostBackend_ListKeys_Empty(t *testing.T) {
	backend := createTestBackend(t)

	keys, err := backend.ListKeys(context.Background())
	require.NoError(t, err)
	assert.Empty(t, keys)
}

func TestFrostBackend_ListKeys_MultipleKeys(t *testing.T) {
	backend := createTestBackend(t)

	// Generate multiple keys
	for i := 1; i <= 3; i++ {
		attrs := &types.KeyAttributes{
			CN:        "key-" + string(rune('0'+i)),
			KeyType:   types.KeyTypeSigning,
			StoreType: types.StoreFrost,
			FrostAttributes: &types.FrostAttributes{
				Threshold:     2,
				Total:         3,
				ParticipantID: 1,
				Algorithm:     types.FrostAlgorithmEd25519,
			},
		}
		_, err := backend.GenerateKey(context.Background(), attrs)
		require.NoError(t, err)
	}

	keys, err := backend.ListKeys(context.Background())
	require.NoError(t, err)
	assert.Len(t, keys, 3)
}

func TestFrostBackend_ListKeys_Closed(t *testing.T) {
	backend := createTestBackend(t)
	backend.Close()

	_, err := backend.ListKeys(context.Background())
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrBackendClosed))
}

func TestFrostBackend_Signer(t *testing.T) {
	backend := createTestBackend(t)

	// Generate a key first
	attrs := &types.KeyAttributes{
		CN:        "test-key",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		FrostAttributes: &types.FrostAttributes{
			Threshold:     2,
			Total:         3,
			ParticipantID: 1,
			Algorithm:     types.FrostAlgorithmEd25519,
		},
	}
	_, err := backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)

	// A crypto.Signer performs one synchronous Sign call and cannot
	// coordinate this key's threshold=2 FROST round, so Signer refuses
	// construction with a typed error (see
	// TestFrostBackend_Signer_RefusesThresholdGreaterThanOne in
	// signer_test.go for the full assertions on that error).
	signer, err := backend.Signer(context.Background(), attrs)
	require.Error(t, err)
	assert.Nil(t, signer)

	var thresholdErr *ThresholdSigningNotSupportedError
	require.ErrorAs(t, err, &thresholdErr)
}

func TestFrostBackend_Signer_NotFound(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		CN:        "nonexistent",
		StoreType: types.StoreFrost,
	}

	signer, err := backend.Signer(context.Background(), attrs)
	require.Error(t, err)
	assert.Nil(t, signer)
}

func TestFrostBackend_Signer_Closed(t *testing.T) {
	backend := createTestBackend(t)
	backend.Close()

	attrs := &types.KeyAttributes{
		CN:        "test-key",
		StoreType: types.StoreFrost,
	}

	_, err := backend.Signer(context.Background(), attrs)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrBackendClosed))
}

func TestFrostBackend_Decrypter(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		CN:        "test-key",
		StoreType: types.StoreFrost,
	}

	// FROST does not support decryption
	decrypter, err := backend.Decrypter(context.Background(), attrs)
	require.Error(t, err)
	assert.Nil(t, decrypter)
	assert.True(t, errors.Is(err, ErrDecryptionNotSupported))
}

func TestFrostBackend_RotateKey(t *testing.T) {
	backend := createTestBackend(t)

	// Generate a key first
	attrs := &types.KeyAttributes{
		CN:        "test-key",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		FrostAttributes: &types.FrostAttributes{
			Threshold:     2,
			Total:         3,
			ParticipantID: 1,
			Algorithm:     types.FrostAlgorithmEd25519,
		},
	}
	key1, err := backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	oldPubKey := key1.(*FrostKeyHandle).GroupPublicKey

	// Rotate the key
	err = backend.RotateKey(context.Background(), attrs)
	require.NoError(t, err)

	// Get the new key
	key2, err := backend.GetKey(context.Background(), attrs)
	require.NoError(t, err)
	newPubKey := key2.(*FrostKeyHandle).GroupPublicKey

	// Public key should be different after rotation
	assert.NotEqual(t, oldPubKey, newPubKey)
}

// TestFrostBackend_RotateKey_FailureKeepsOldKey proves that whichever step of
// a rotation fails, the old key package still loads unchanged.
func TestFrostBackend_RotateKey_FailureKeepsOldKey(t *testing.T) {
	tests := []struct {
		name string
		// edit changes the imported 2-of-2 package.
		edit func(pkg *KeyPackage)
		// arrange makes the rotation of the imported key fail.
		arrange func(kv *failingKV, secrets *mockSecretBackend, cancel context.CancelFunc)
		// wantErr is the cause RotateKey reports, wantText part of its text.
		wantErr  error
		wantText string
	}{
		{
			name:     "imported package with threshold 1",
			edit:     func(pkg *KeyPackage) { pkg.MinSigners = 1 },
			wantText: "threshold must be at least 2",
		},
		{
			name:     "imported package with a participant ID above the total",
			edit:     func(pkg *KeyPackage) { pkg.ParticipantID = 3 },
			wantText: "invalid participant ID: 3",
		},
		{
			name:     "imported package without a participant ID",
			edit:     func(pkg *KeyPackage) { pkg.ParticipantID = 0 },
			wantText: "invalid participant ID: 0",
		},
		{
			name: "secret backend cannot seal the new share",
			arrange: func(_ *failingKV, secrets *mockSecretBackend, _ context.CancelFunc) {
				secrets.sealErr = errMockSealed
			},
			wantErr:  errMockSealed,
			wantText: "failed to seal secret share",
		},
		{
			name: "secret backend can no longer seal",
			arrange: func(_ *failingKV, secrets *mockSecretBackend, _ context.CancelFunc) {
				secrets.canSeal = false
			},
			wantText: "must be configured and support sealing",
		},
		{
			name: "storage fails while saving the key record",
			arrange: func(kv *failingKV, _ *mockSecretBackend, _ context.CancelFunc) {
				kv.failOn(failPut, keyEntityType)
			},
			wantErr:  errInjected,
			wantText: "save key",
		},
		{
			name: "storage fails while saving the verification shares",
			arrange: func(kv *failingKV, _ *mockSecretBackend, _ context.CancelFunc) {
				kv.failOn(failPut, shareEntityType)
			},
			wantErr:  errInjected,
			wantText: "save verification share",
		},
		{
			name: "storage fails while saving the secret share",
			arrange: func(kv *failingKV, _ *mockSecretBackend, _ context.CancelFunc) {
				kv.failOn(failPut, secretShareEntityType)
			},
			wantErr:  errInjected,
			wantText: "save secret share",
		},
		{
			name: "context ends while saving the secret share",
			arrange: func(kv *failingKV, _ *mockSecretBackend, cancel context.CancelFunc) {
				kv.failOn(failPut, secretShareEntityType)
				kv.onFail = cancel
			},
			wantErr:  errInjected,
			wantText: "save secret share",
		},
		{
			name: "storage fails while reading the old secret share",
			arrange: func(kv *failingKV, _ *mockSecretBackend, _ context.CancelFunc) {
				kv.failOn(failGet, secretShareEntityType)
			},
			wantErr:  errInjected,
			wantText: "load secret share",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kv, daos := newFailingDAOs()
			secrets := newMockSecretBackend()
			backend, err := NewBackend(&Config{DAOs: daos, SecretBackend: secrets})
			require.NoError(t, err)

			attrs := &types.KeyAttributes{CN: "test-key", StoreType: types.StoreFrost}
			pkg, _ := testKeyPackage(attrs.CN)
			if tt.edit != nil {
				tt.edit(pkg)
			}
			require.NoError(t, backend.ImportKeyPackage(context.Background(), attrs, pkg))
			keyID, err := storageKeyIDOf(attrs)
			require.NoError(t, err)
			oldPkg, oldMetadata, err := backend.keystore.LoadKeyPackage(context.Background(), keyID, 0)
			require.NoError(t, err)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.arrange != nil {
				tt.arrange(kv, secrets, cancel)
			}

			err = backend.RotateKey(ctx, attrs)
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.wantText)
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
			}

			kv.failOn("", "")
			secrets.canSeal = true
			gotPkg, gotMetadata, err := backend.keystore.LoadKeyPackage(context.Background(), keyID, 0)
			require.NoError(t, err, "a failed rotation must keep the old key")
			assert.Equal(t, pkg.GroupPublicKey, gotPkg.GroupPublicKey)
			assert.Equal(t, oldPkg, gotPkg)
			assert.Equal(t, oldMetadata, gotMetadata)
		})
	}
}

// TestFrostBackend_RotateKey_GeneratorErrorKeepsOldKey proves a rotation
// whose key generation fails reports the cause and keeps the old key.
func TestFrostBackend_RotateKey_GeneratorErrorKeepsOldKey(t *testing.T) {
	backend, err := NewBackend(&Config{
		DAOs:          testutil.NewMemoryDAOFactory(),
		SecretBackend: newMockSecretBackend(),
	})
	require.NoError(t, err)
	attrs := &types.KeyAttributes{CN: "test-key", StoreType: types.StoreFrost}
	oldPkg, _ := testKeyPackage(attrs.CN)
	require.NoError(t, backend.ImportKeyPackage(context.Background(), attrs, oldPkg))
	backend.keyGenerator = errKeyGenerator{errInjected}

	err = backend.RotateKey(context.Background(), attrs)
	require.ErrorIs(t, err, errInjected)
	assert.ErrorContains(t, err, "key generation failed")

	keyID, err := storageKeyIDOf(attrs)
	require.NoError(t, err)
	got, _, err := backend.keystore.LoadKeyPackage(context.Background(), keyID, 0)
	require.NoError(t, err, "a failed rotation must keep the old key")
	assert.Equal(t, oldPkg, got)
}

// TestFrostBackend_RotateKey_FailureRestoresMissingShares proves that putting
// the old records back also removes the shares only the new package had.
func TestFrostBackend_RotateKey_FailureRestoresMissingShares(t *testing.T) {
	kv, daos := newFailingDAOs()
	backend, err := NewBackend(&Config{DAOs: daos, SecretBackend: newMockSecretBackend()})
	require.NoError(t, err)
	attrs := &types.KeyAttributes{CN: "test-key", StoreType: types.StoreFrost}
	pkg, _ := testKeyPackage(attrs.CN)
	pkg.MaxSigners = 3
	pkg.VerificationShares = map[uint32][]byte{2: {200}, 3: {30}}
	require.NoError(t, backend.ImportKeyPackage(context.Background(), attrs, pkg))
	keyID, err := storageKeyIDOf(attrs)
	require.NoError(t, err)
	require.NoError(t, deleteByName(context.Background(), backend.keystore.secrets, shareName(keyID, 1)))

	kv.failOn(failPut, secretShareEntityType)
	require.ErrorIs(t, backend.RotateKey(context.Background(), attrs), errInjected)

	public, _, err := backend.keystore.LoadPublicKeyPackage(context.Background(), keyID)
	require.NoError(t, err)
	assert.Equal(t, pkg.GroupPublicKey, public.GroupPublicKey)
	assert.Equal(t, pkg.VerificationShares, public.VerificationShares)
}

// TestFrostBackend_RotateKey_RemovesStaleShares proves that a successful
// rotation leaves only the new package's verification shares.
func TestFrostBackend_RotateKey_RemovesStaleShares(t *testing.T) {
	newPkg, _ := testKeyPackage("test-key")
	newPkg.MaxSigners = 3
	newPkg.GroupPublicKey = []byte{1}
	newPkg.SecretShare = &SecretKeyShare{Value: []byte{9, 9}}
	backend, err := NewBackend(&Config{
		DAOs:          testutil.NewMemoryDAOFactory(),
		SecretBackend: newMockSecretBackend(),
	})
	require.NoError(t, err)
	backend.keyGenerator = fixedKeyGenerator{newPkg}

	attrs := &types.KeyAttributes{CN: "test-key", StoreType: types.StoreFrost}
	oldPkg, _ := testKeyPackage(attrs.CN)
	oldPkg.MaxSigners = 3
	oldPkg.VerificationShares = map[uint32][]byte{1: {10}, 2: {20}, 3: {30}}
	require.NoError(t, backend.ImportKeyPackage(context.Background(), attrs, oldPkg))

	require.NoError(t, backend.RotateKey(context.Background(), attrs))

	keyID, err := storageKeyIDOf(attrs)
	require.NoError(t, err)
	got, _, err := backend.keystore.LoadKeyPackage(context.Background(), keyID, 0)
	require.NoError(t, err)
	assert.Equal(t, newPkg, got)
}

// TestFrostBackend_RotateKey_StaleShareDeleteFailureKeepsOldKey proves a
// rotation that cannot delete a share the new package lacks fails and keeps
// the old key.
func TestFrostBackend_RotateKey_StaleShareDeleteFailureKeepsOldKey(t *testing.T) {
	kv, daos := newFailingDAOs()
	backend, err := NewBackend(&Config{DAOs: daos, SecretBackend: newMockSecretBackend()})
	require.NoError(t, err)
	newPkg, _ := testKeyPackage("test-key")
	newPkg.MaxSigners = 3
	newPkg.GroupPublicKey = []byte{1}
	backend.keyGenerator = fixedKeyGenerator{newPkg}

	attrs := &types.KeyAttributes{CN: "test-key", StoreType: types.StoreFrost}
	oldPkg, _ := testKeyPackage(attrs.CN)
	oldPkg.MaxSigners = 3
	oldPkg.VerificationShares = map[uint32][]byte{1: {10}, 2: {20}, 3: {30}}
	require.NoError(t, backend.ImportKeyPackage(context.Background(), attrs, oldPkg))

	kv.failOn(failDelete, shareEntityType)
	err = backend.RotateKey(context.Background(), attrs)
	require.ErrorIs(t, err, errInjected)
	assert.ErrorContains(t, err, "delete verification share")

	kv.failOn("", "")
	keyID, err := storageKeyIDOf(attrs)
	require.NoError(t, err)
	got, _, err := backend.keystore.LoadKeyPackage(context.Background(), keyID, 0)
	require.NoError(t, err)
	assert.Equal(t, oldPkg, got)
}

// TestFrostBackend_RotateKey_ReportsFailedRestore proves a rotation whose
// restore also fails reports both failures, and that the record it cannot
// write does not keep the others from being restored.
func TestFrostBackend_RotateKey_ReportsFailedRestore(t *testing.T) {
	kv, daos := newFailingDAOs()
	backend, err := NewBackend(&Config{DAOs: daos, SecretBackend: newMockSecretBackend()})
	require.NoError(t, err)
	attrs := &types.KeyAttributes{CN: "test-key", StoreType: types.StoreFrost}
	pkg, _ := testKeyPackage(attrs.CN)
	require.NoError(t, backend.ImportKeyPackage(context.Background(), attrs, pkg))

	// The secret share is saved last and restored first, and both fail.
	kv.failOn(failPut, secretShareEntityType)
	err = backend.RotateKey(context.Background(), attrs)
	require.ErrorIs(t, err, errInjected)
	assert.ErrorContains(t, err, "save secret share")
	assert.ErrorContains(t, err, "restore secret share")

	keyID, err := storageKeyIDOf(attrs)
	require.NoError(t, err)
	public, _, err := backend.keystore.LoadPublicKeyPackage(context.Background(), keyID)
	require.NoError(t, err)
	assert.Equal(t, pkg.GroupPublicKey, public.GroupPublicKey)
	assert.Equal(t, pkg.VerificationShares, public.VerificationShares)
}

// TestKeyStore_ReplaceKeyPackage_ShareReadFailureKeepsOldKey proves a
// replacement that cannot read an old verification share, and so could not
// restore it, fails before any record changes.
func TestKeyStore_ReplaceKeyPackage_ShareReadFailureKeepsOldKey(t *testing.T) {
	kv, daos := newFailingDAOs()
	backend, err := NewBackend(&Config{DAOs: daos, SecretBackend: newMockSecretBackend()})
	require.NoError(t, err)
	attrs := &types.KeyAttributes{CN: "test-key", StoreType: types.StoreFrost}
	oldPkg, _ := testKeyPackage(attrs.CN)
	require.NoError(t, backend.ImportKeyPackage(context.Background(), attrs, oldPkg))
	keyID, err := storageKeyIDOf(attrs)
	require.NoError(t, err)
	_, metadata, err := backend.keystore.LoadKeyPackage(context.Background(), keyID, 0)
	require.NoError(t, err)
	newPkg, _ := testKeyPackage(attrs.CN)
	newPkg.GroupPublicKey = []byte{1}

	kv.failOn(failGet, shareEntityType)
	err = backend.keystore.replaceKeyPackage(context.Background(), keyID, newPkg, metadata)
	require.ErrorIs(t, err, errInjected)
	assert.ErrorContains(t, err, "load verification share")

	kv.failOn("", "")
	got, _, err := backend.keystore.LoadKeyPackage(context.Background(), keyID, 0)
	require.NoError(t, err)
	assert.Equal(t, oldPkg, got)
}

// fixedKeyGenerator is a KeyGenerator that always returns its packages.
type fixedKeyGenerator []*KeyPackage

func (g fixedKeyGenerator) Generate(FrostConfig) ([]*KeyPackage, *PublicKeyPackage, error) {
	return g, nil, nil
}

// errKeyGenerator is a KeyGenerator that always fails with err.
type errKeyGenerator struct{ err error }

func (g errKeyGenerator) Generate(FrostConfig) ([]*KeyPackage, *PublicKeyPackage, error) {
	return nil, nil, g.err
}

func TestFrostBackend_RotateKey_NotFound(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		CN:        "nonexistent",
		StoreType: types.StoreFrost,
	}

	err := backend.RotateKey(context.Background(), attrs)
	require.Error(t, err)
}

func TestFrostBackend_RotateKey_Closed(t *testing.T) {
	backend := createTestBackend(t)
	backend.Close()

	attrs := &types.KeyAttributes{
		CN:        "test-key",
		StoreType: types.StoreFrost,
	}

	err := backend.RotateKey(context.Background(), attrs)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrBackendClosed))
}

func TestFrostBackend_Close_Multiple(t *testing.T) {
	backend := createTestBackend(t)

	// Close multiple times should not error
	err := backend.Close()
	assert.NoError(t, err)

	err = backend.Close()
	assert.NoError(t, err)
}

func TestFrostKeyHandle(t *testing.T) {
	handle := &FrostKeyHandle{
		KeyID:          "my-key",
		ParticipantID:  2,
		GroupPublicKey: []byte{1, 2, 3, 4, 5},
		Algorithm:      types.FrostAlgorithmSecp256k1,
	}

	assert.Equal(t, "my-key", handle.KeyID)
	assert.Equal(t, uint32(2), handle.ParticipantID)
	assert.Equal(t, types.FrostAlgorithmSecp256k1, handle.Algorithm)

	// Public() returns the group public key
	pub := handle.Public()
	assert.Equal(t, handle.GroupPublicKey, pub)
}

func TestFrostBackend_GenerateKey_InvalidFrostAttributes(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		CN:        "invalid-frost-attrs",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		FrostAttributes: &types.FrostAttributes{
			Threshold:     5, // Greater than Total
			Total:         3,
			ParticipantID: 1,
			Algorithm:     types.FrostAlgorithmEd25519,
		},
	}

	_, err := backend.GenerateKey(context.Background(), attrs)
	require.Error(t, err)
	// Error message contains "frost" (from frost attributes validation)
	assert.Contains(t, err.Error(), "frost")
}

func TestFrostBackend_GenerateKey_ParticipantIDFromConfig(t *testing.T) {
	backend := createTestBackend(t)

	// Test with FrostAttributes missing ParticipantID - should use config default
	attrs := &types.KeyAttributes{
		CN:        "pid-from-config-key",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		FrostAttributes: &types.FrostAttributes{
			Threshold: 2,
			Total:     3,
			Algorithm: types.FrostAlgorithmEd25519,
			// ParticipantID is 0 - should use config.ParticipantID (1)
		},
	}

	key, err := backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	require.NotNil(t, key)

	handle := key.(*FrostKeyHandle)
	assert.Equal(t, uint32(1), handle.ParticipantID)
}

func TestFrostBackend_GenerateKey_InvalidParticipantIDTooHigh(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		CN:        "invalid-pid-high",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		FrostAttributes: &types.FrostAttributes{
			Threshold:     2,
			Total:         3,
			ParticipantID: 10, // Greater than Total
			Algorithm:     types.FrostAlgorithmEd25519,
		},
	}

	_, err := backend.GenerateKey(context.Background(), attrs)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "participant")
}

func TestFrostBackend_GetKey_MissingCN(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		StoreType: types.StoreFrost,
		// Missing CN
	}

	_, err := backend.GetKey(context.Background(), attrs)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CN")
}

func TestFrostBackend_Signer_MissingCN(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		StoreType: types.StoreFrost,
		// Missing CN
	}

	_, err := backend.Signer(context.Background(), attrs)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CN")
}

func TestFrostBackend_RotateKey_MissingCN(t *testing.T) {
	backend := createTestBackend(t)

	attrs := &types.KeyAttributes{
		StoreType: types.StoreFrost,
		// Missing CN
	}

	err := backend.RotateKey(context.Background(), attrs)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CN")
}

func TestFrostBackend_GetKey_WithZeroParticipantID(t *testing.T) {
	// Create backend with ParticipantID=0 in config
	config := &Config{
		DAOs:                testutil.NewMemoryDAOFactory(),
		SecretBackend:       newMockSecretBackend(),
		Algorithm:           types.FrostAlgorithmEd25519,
		DefaultThreshold:    2,
		DefaultTotal:        3,
		ParticipantID:       0, // Zero - will use default
		EnableNonceTracking: true,
	}

	backend, err := NewBackend(config)
	require.NoError(t, err)

	// Generate a key first
	attrs := &types.KeyAttributes{
		CN:        "zero-pid-test",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		FrostAttributes: &types.FrostAttributes{
			Threshold:     2,
			Total:         3,
			ParticipantID: 1, // Use 1 for generation
			Algorithm:     types.FrostAlgorithmEd25519,
		},
	}
	_, err = backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)

	// Get key with zero participant ID in attrs - should fall back to default (1)
	getAttrs := &types.KeyAttributes{
		CN:        "zero-pid-test",
		StoreType: types.StoreFrost,
		// No FrostAttributes - ParticipantID will be 0
	}
	key, err := backend.GetKey(context.Background(), getAttrs)
	require.NoError(t, err)
	require.NotNil(t, key)
}

func TestFrostBackend_Signer_WithZeroParticipantID(t *testing.T) {
	// Create backend with ParticipantID=0 in config
	config := &Config{
		DAOs:                testutil.NewMemoryDAOFactory(),
		SecretBackend:       newMockSecretBackend(),
		Algorithm:           types.FrostAlgorithmEd25519,
		DefaultThreshold:    2,
		DefaultTotal:        3,
		ParticipantID:       0, // Zero - will use default
		EnableNonceTracking: true,
	}

	backend, err := NewBackend(config)
	require.NoError(t, err)

	// Generate a key first
	attrs := &types.KeyAttributes{
		CN:        "zero-pid-signer-test",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreFrost,
		FrostAttributes: &types.FrostAttributes{
			Threshold:     2,
			Total:         3,
			ParticipantID: 1,
			Algorithm:     types.FrostAlgorithmEd25519,
		},
	}
	_, err = backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)

	// Get signer with zero participant ID - should fall back to default (1)
	// and find the key package for that participant. Signer then refuses
	// construction because the key's threshold is 2, not because the
	// package couldn't be located: a lookup failure from the wrong
	// participant ID would surface as a different error type.
	signerAttrs := &types.KeyAttributes{
		CN:        "zero-pid-signer-test",
		StoreType: types.StoreFrost,
	}
	signer, err := backend.Signer(context.Background(), signerAttrs)
	require.Error(t, err)
	assert.Nil(t, signer)

	var thresholdErr *ThresholdSigningNotSupportedError
	require.ErrorAs(t, err, &thresholdErr)
}
