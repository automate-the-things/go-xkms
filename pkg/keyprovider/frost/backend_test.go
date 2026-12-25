//go:build frost

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.

package frost

import (
	"context"
	"errors"
	"fmt"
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

// rotateTestPackage returns participant 1's package of a fresh 2-of-3 key.
func rotateTestPackage(t *testing.T) *KeyPackage {
	t.Helper()
	packages, _, err := NewTrustedDealer().Generate(FrostConfig{
		Threshold: 2, Total: 3, Algorithm: types.FrostAlgorithmEd25519, ParticipantID: 1,
	})
	require.NoError(t, err)
	return packages[0]
}

// TestFrostBackend_RotateKey_FailureKeepsOldKey proves a rotation that fails
// at any step returns an error and leaves the old key package usable: its
// group public key, verification shares and secret share all still load.
func TestFrostBackend_RotateKey_FailureKeepsOldKey(t *testing.T) {
	tests := []struct {
		name string
		// threshold replaces the imported package's threshold when set.
		threshold uint32
		// breakBackend makes the next rotation fail.
		breakBackend func(kv *failingKV, secrets *mockSecretBackend)
		wantIs       error
	}{
		{
			name:         "threshold generation refuses",
			threshold:    1,
			breakBackend: func(*failingKV, *mockSecretBackend) {},
		},
		{
			name:         "seal fails",
			breakBackend: func(_ *failingKV, secrets *mockSecretBackend) { secrets.sealErr = errInjected },
			wantIs:       errInjected,
		},
		{
			name:         "saving a verification share fails",
			breakBackend: func(kv *failingKV, _ *mockSecretBackend) { kv.failOn(failPut, shareEntityType) },
			wantIs:       errInjected,
		},
		{
			name:         "saving the secret share fails",
			breakBackend: func(kv *failingKV, _ *mockSecretBackend) { kv.failOn(failPut, secretShareEntityType) },
			wantIs:       errInjected,
		},
		{
			name:         "saving the key record fails",
			breakBackend: func(kv *failingKV, _ *mockSecretBackend) { kv.failOn(failPut, keyEntityType) },
			wantIs:       errInjected,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			kv, daos := newFailingDAOs()
			secrets := newMockSecretBackend()
			backend, err := NewBackend(&Config{
				DAOs:             daos,
				SecretBackend:    secrets,
				Algorithm:        types.FrostAlgorithmEd25519,
				DefaultThreshold: 2,
				DefaultTotal:     3,
				ParticipantID:    1,
			})
			require.NoError(t, err)

			old := rotateTestPackage(t)
			if tt.threshold != 0 {
				old.MinSigners = tt.threshold
			}
			attrs := tenantKeyAttrs("tenant-a", "k1")
			require.NoError(t, backend.ImportKeyPackage(ctx, attrs, old))

			tt.breakBackend(kv, secrets)
			err = backend.RotateKey(ctx, attrs)
			require.Error(t, err)
			if tt.wantIs != nil {
				assert.ErrorIs(t, err, tt.wantIs)
			}

			keyID, err := storageKeyIDOf(attrs)
			require.NoError(t, err)
			loaded, _, err := backend.keystore.LoadKeyPackage(ctx, keyID, 0)
			require.NoError(t, err, "the old key must survive a failed rotation")
			assert.Equal(t, old.GroupPublicKey, loaded.GroupPublicKey)
			assert.Equal(t, old.VerificationShares, loaded.VerificationShares)
			assert.Equal(t, old.SecretShare.Value, loaded.SecretShare.Value)
		})
	}
}

// TestFrostBackend_ParticipantIDOutOfRange proves a participant ID outside
// 1..Total is refused before anything changes: by an import, which keeps the
// key already stored under the name, and by a rotation of a key whose stored
// metadata carries one.
func TestFrostBackend_ParticipantIDOutOfRange(t *testing.T) {
	for _, participantID := range []uint32{0, 4, 1<<32 - 1} {
		t.Run(fmt.Sprintf("import %d", participantID), func(t *testing.T) {
			ctx := context.Background()
			backend := createTestBackend(t)
			attrs := tenantKeyAttrs("tenant-a", "k1")
			old := rotateTestPackage(t)
			require.NoError(t, backend.ImportKeyPackage(ctx, attrs, old))

			next := rotateTestPackage(t)
			next.ParticipantID = participantID
			err := backend.ImportKeyPackage(ctx, attrs, next)
			assert.ErrorIs(t, err, ErrInvalidParticipant)
			assert.ErrorIs(t, err, ErrInvalidAttributes)

			public, _, err := backend.PublicKeyPackage(ctx, attrs)
			require.NoError(t, err)
			assert.Equal(t, old.GroupPublicKey, public.GroupPublicKey)
		})
		t.Run(fmt.Sprintf("rotate %d", participantID), func(t *testing.T) {
			ctx := context.Background()
			backend := createTestBackend(t)
			attrs := tenantKeyAttrs("tenant-a", "k1")
			keyID, err := storageKeyIDOf(attrs)
			require.NoError(t, err)
			old := rotateTestPackage(t)
			require.NoError(t, backend.keystore.StoreKeyPackage(ctx, keyID, old, &KeyMetadata{
				KeyID: "k1", TenantID: "tenant-a", Algorithm: old.Algorithm,
				Threshold: 2, Total: 3, ParticipantID: participantID,
			}))

			require.NotPanics(t, func() { err = backend.RotateKey(ctx, attrs) })
			assert.ErrorIs(t, err, ErrInvalidParticipant)

			loaded, _, err := backend.keystore.LoadKeyPackage(ctx, keyID, 0)
			require.NoError(t, err)
			assert.Equal(t, old.GroupPublicKey, loaded.GroupPublicKey)
			assert.Equal(t, old.SecretShare.Value, loaded.SecretShare.Value)
		})
	}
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
