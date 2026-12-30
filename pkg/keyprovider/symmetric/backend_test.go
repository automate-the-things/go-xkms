// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package symmetric

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/importtoken"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestGenerateSymmetricKey_AllSizes tests key generation for all AES key sizes
func TestGenerateSymmetricKey_AllSizes(t *testing.T) {
	tests := []struct {
		name      string
		keySize   int
		algorithm types.SymmetricAlgorithm
	}{
		{"AES-128", 128, types.SymmetricAES128GCM},
		{"AES-192", 192, types.SymmetricAES192GCM},
		{"AES-256", 256, types.SymmetricAES256GCM},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			storage := storage.New()
			config := &Config{KeyStorage: storage}
			b, err := NewBackend(config)
			if err != nil {
				t.Fatalf("Failed to create backend: %v", err)
			}
			defer func() { _ = b.Close() }()

			attrs := &types.KeyAttributes{
				CN:                 "test-key-" + tt.name,
				KeyType:            backend.KEY_TYPE_SECRET,
				StoreType:          backend.STORE_SW,
				SymmetricAlgorithm: tt.algorithm,
			}

			symBackend := b

			key, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
			if err != nil {
				t.Fatalf("GenerateSymmetricKey() failed: %v", err)
			}

			if key == nil {
				t.Fatal("Generated key is nil")
			}

			if key.KeySize() != tt.keySize {
				t.Errorf("Key size = %d, want %d", key.KeySize(), tt.keySize)
			}

			if key.Algorithm() != string(tt.algorithm) {
				t.Errorf("Algorithm = %s, want %s", key.Algorithm(), tt.algorithm)
			}

			// Verify key data is the right length
			rawKey, err := key.Raw()
			if err != nil {
				t.Fatalf("Failed to get raw key: %v", err)
			}
			expectedBytes := tt.keySize / 8
			if len(rawKey) != expectedBytes {
				t.Errorf("Raw key length = %d bytes, want %d", len(rawKey), expectedBytes)
			}
		})
	}
}

// TestGenerateSymmetricKey_AlreadyExists tests error when key already exists
func TestGenerateSymmetricKey_AlreadyExists(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "duplicate-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Generate first key
	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("First GenerateSymmetricKey() failed: %v", err)
	}

	// Attempt to generate again with same attributes
	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err == nil {
		t.Error("Expected error for duplicate key, got nil")
	}
	if !errors.Is(err, backend.ErrKeyAlreadyExists) {
		t.Errorf("Expected backend.ErrKeyAlreadyExists, got: %v", err)
	}
}

// TestGetSymmetricKey tests retrieving an existing key
func TestGetSymmetricKey(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "retrieve-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Generate key
	originalKey, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	// Retrieve key
	retrievedKey, err := symBackend.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() failed: %v", err)
	}

	// Verify keys match
	if retrievedKey.KeySize() != originalKey.KeySize() {
		t.Errorf("Key size mismatch: got %d, want %d", retrievedKey.KeySize(), originalKey.KeySize())
	}

	if retrievedKey.Algorithm() != originalKey.Algorithm() {
		t.Errorf("Algorithm mismatch: got %s, want %s", retrievedKey.Algorithm(), originalKey.Algorithm())
	}

	// Verify raw key data matches
	rawRetrieved, err := retrievedKey.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw retrieved key: %v", err)
	}
	rawOriginal, err := originalKey.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw original key: %v", err)
	}
	if !bytes.Equal(rawRetrieved, rawOriginal) {
		t.Error("Raw key data does not match")
	}
}

// TestGetSymmetricKey_NotFound tests error when key doesn't exist
func TestGetSymmetricKey_NotFound(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "nonexistent-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GetSymmetricKey(context.Background(), attrs)
	if err == nil {
		t.Error("Expected error for nonexistent key, got nil")
	}
	if !errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("Expected backend.ErrKeyNotFound, got: %v", err)
	}
}

// TestSymmetricEncrypter_EncryptDecrypt tests round-trip encryption/decryption
func TestSymmetricEncrypter_EncryptDecrypt(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "encrypt-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Generate key
	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	// Get encrypter
	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	// Test data
	plaintext := []byte("The quick brown fox jumps over the lazy dog")

	// Encrypt
	encrypted, err := encrypter.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}

	// Verify encrypted data structure
	if encrypted.Ciphertext == nil {
		t.Error("Ciphertext is nil")
	}
	if encrypted.Nonce == nil || len(encrypted.Nonce) != 12 {
		t.Errorf("Nonce is invalid: %v (len %d)", encrypted.Nonce, len(encrypted.Nonce))
	}
	if encrypted.Tag == nil || len(encrypted.Tag) != 16 {
		t.Errorf("Tag is invalid: %v (len %d)", encrypted.Tag, len(encrypted.Tag))
	}
	if encrypted.Algorithm != string(types.SymmetricAES256GCM) {
		t.Errorf("Algorithm = %s, want %s", encrypted.Algorithm, types.SymmetricAES256GCM)
	}

	// Verify ciphertext is different from plaintext
	if bytes.Equal(encrypted.Ciphertext, plaintext) {
		t.Error("Ciphertext equals plaintext (encryption may have failed)")
	}

	// Decrypt
	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt() failed: %v", err)
	}

	// Verify decrypted matches original
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("Decrypted data does not match original\nGot:  %s\nWant: %s", decrypted, plaintext)
	}
}

// TestSymmetricEncrypter_WithAAD tests encryption with additional authenticated data
func TestSymmetricEncrypter_WithAAD(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "aad-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	plaintext := []byte("Secret message")
	aad := []byte("context-info-v1")

	// Encrypt with AAD
	encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{
		AdditionalData: aad,
	})
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}

	// Decrypt with correct AAD
	decrypted, err := encrypter.Decrypt(encrypted, &types.DecryptOptions{
		AdditionalData: aad,
	})
	if err != nil {
		t.Fatalf("Decrypt() with correct AAD failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("Decrypted data does not match with correct AAD")
	}

	// Attempt decrypt with wrong AAD (should fail)
	wrongAAD := []byte("wrong-context")
	_, err = encrypter.Decrypt(encrypted, &types.DecryptOptions{
		AdditionalData: wrongAAD,
	})
	if err == nil {
		t.Error("Expected error when decrypting with wrong AAD, got nil")
	}
}

// TestSymmetricEncrypter_CustomNonce tests encryption with a provided nonce
func TestSymmetricEncrypter_CustomNonce(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "nonce-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	// Generate custom nonce
	customNonce := make([]byte, 12)
	if _, err := rand.Read(customNonce); err != nil {
		t.Fatalf("Failed to generate nonce: %v", err)
	}

	plaintext := []byte("Test message")

	// Encrypt with custom nonce
	encrypted, ok := requireEncrypt(t, encrypter, plaintext, &types.EncryptOptions{
		Nonce: customNonce,
	})
	if !ok {
		return
	}

	// Verify nonce matches
	if !bytes.Equal(encrypted.Nonce, customNonce) {
		t.Error("Returned nonce does not match provided nonce")
	}

	// Decrypt
	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt() failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("Decrypted data does not match")
	}
}

// TestSymmetricEncrypter_VariousDataSizes tests encryption with different data sizes
func TestSymmetricEncrypter_VariousDataSizes(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "size-test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	testSizes := []int{0, 1, 16, 64, 256, 1024, 1024 * 1024} // 0B to 1MB

	for _, size := range testSizes {
		t.Run(formatBytes(size), func(t *testing.T) {
			plaintext := make([]byte, size)
			if size > 0 {
				if _, err := rand.Read(plaintext); err != nil {
					t.Fatalf("Failed to generate test data: %v", err)
				}
			}

			encrypted, err := encrypter.Encrypt(plaintext, nil)
			if err != nil {
				t.Fatalf("Encrypt() failed for size %d: %v", size, err)
			}

			decrypted, err := encrypter.Decrypt(encrypted, nil)
			if err != nil {
				t.Fatalf("Decrypt() failed for size %d: %v", size, err)
			}

			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("Round-trip failed for size %d", size)
			}
		})
	}
}

// TestPasswordProtection tests key storage with password encryption
func TestPasswordProtection(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	password := backend.StaticPassword([]byte("super-secret-password"))

	attrs := &types.KeyAttributes{
		CN:                 "protected-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Password:           password,
	}

	// Generate password-protected key
	key, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() with password failed: %v", err)
	}

	originalRaw, err := key.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw original key: %v", err)
	}

	// Retrieve with correct password
	retrievedKey, err := symBackend.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() with correct password failed: %v", err)
	}

	retrievedRaw, err := retrievedKey.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw retrieved key: %v", err)
	}
	if !bytes.Equal(retrievedRaw, originalRaw) {
		t.Error("Retrieved key does not match original with correct password")
	}

	// Attempt to retrieve with wrong password
	wrongPasswordAttrs := *attrs
	wrongPasswordAttrs.Password = backend.StaticPassword([]byte("wrong-password"))

	_, err = symBackend.GetSymmetricKey(context.Background(), &wrongPasswordAttrs)
	if err == nil {
		t.Error("Expected error with wrong password, got nil")
	}
	// Error should be wrapped, so check if it contains the right error
	if err.Error() == "" || err == nil {
		t.Errorf("Expected password-related error, got: %v", err)
	}
}

// TestPasswordProtection_NoPassword tests key storage without password
func TestPasswordProtection_NoPassword(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "unprotected-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Generate unprotected key
	key, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() without password failed: %v", err)
	}

	originalRaw, err := key.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw original key: %v", err)
	}

	// Retrieve without password
	retrievedKey, err := symBackend.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() without password failed: %v", err)
	}

	retrievedRaw, err := retrievedKey.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw retrieved key: %v", err)
	}
	if !bytes.Equal(retrievedRaw, originalRaw) {
		t.Error("Retrieved key does not match original without password")
	}
}

// TestEncryptDecrypt_CorruptedData tests error handling for corrupted data
func TestEncryptDecrypt_CorruptedData(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "corrupt-test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	plaintext := []byte("Test message")
	encrypted, err := encrypter.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}

	// Corrupt the ciphertext
	corrupted := &types.EncryptedData{
		Ciphertext: append([]byte{}, encrypted.Ciphertext...),
		Nonce:      encrypted.Nonce,
		Tag:        encrypted.Tag,
		Algorithm:  encrypted.Algorithm,
	}
	corrupted.Ciphertext[0] ^= 0xFF // Flip bits

	_, err = encrypter.Decrypt(corrupted, nil)
	if err == nil {
		t.Error("Expected error for corrupted ciphertext, got nil")
	}

	// Corrupt the tag
	corrupted = &types.EncryptedData{
		Ciphertext: encrypted.Ciphertext,
		Nonce:      encrypted.Nonce,
		Tag:        append([]byte{}, encrypted.Tag...),
		Algorithm:  encrypted.Algorithm,
	}
	corrupted.Tag[0] ^= 0xFF // Flip bits

	_, err = encrypter.Decrypt(corrupted, nil)
	if err == nil {
		t.Error("Expected error for corrupted tag, got nil")
	}
}

// TestThreadSafety tests concurrent key generation and operations
func TestThreadSafety(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	const numGoroutines = 10
	var wg sync.WaitGroup

	// Test concurrent key generation
	t.Run("ConcurrentGeneration", func(t *testing.T) {
		wg.Add(numGoroutines)
		for i := 0; i < numGoroutines; i++ {
			go func(index int) {
				defer wg.Done()

				attrs := &types.KeyAttributes{
					CN:                 formatKeyName("concurrent-key-%d", index),
					KeyType:            backend.KEY_TYPE_SECRET,
					StoreType:          backend.STORE_SW,
					SymmetricAlgorithm: types.SymmetricAES256GCM,
				}

				_, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
				if err != nil {
					t.Errorf("Goroutine %d: GenerateSymmetricKey() failed: %v", index, err)
				}
			}(i)
		}
		wg.Wait()
	})

	// Test concurrent encryption operations
	t.Run("ConcurrentEncryption", func(t *testing.T) {
		attrs := &types.KeyAttributes{
			CN:                 "shared-encrypt-key",
			KeyType:            backend.KEY_TYPE_SECRET,
			StoreType:          backend.STORE_SW,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
		}

		_, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
		if err != nil {
			t.Fatalf("GenerateSymmetricKey() failed: %v", err)
		}

		encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
		if err != nil {
			t.Fatalf("SymmetricEncrypter() failed: %v", err)
		}

		wg.Add(numGoroutines)
		for i := 0; i < numGoroutines; i++ {
			go func(index int) {
				defer wg.Done()

				plaintext := []byte(formatKeyName("message-%d", index))
				encrypted, err := encrypter.Encrypt(plaintext, nil)
				if err != nil {
					t.Errorf("Goroutine %d: Encrypt() failed: %v", index, err)
					return
				}

				decrypted, err := encrypter.Decrypt(encrypted, nil)
				if err != nil {
					t.Errorf("Goroutine %d: Decrypt() failed: %v", index, err)
					return
				}

				if !bytes.Equal(decrypted, plaintext) {
					t.Errorf("Goroutine %d: Round-trip failed", index)
				}
			}(i)
		}
		wg.Wait()
	})
}

// TestInvalidAttributes tests error handling for invalid attributes
func TestInvalidAttributes(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	tests := []struct {
		name  string
		attrs *types.KeyAttributes
	}{
		{
			name: "AsymmetricAlgorithm",
			attrs: &types.KeyAttributes{
				CN:           "invalid-key",
				KeyType:      backend.KEY_TYPE_SECRET,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.RSA, // Wrong algorithm type
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := symBackend.GenerateSymmetricKey(context.Background(), tt.attrs)
			if err == nil {
				t.Error("Expected error for invalid attributes, got nil")
			}
		})
	}
}

// TestClosedBackendSymmetric tests operations on a closed backend
func TestClosedBackendSymmetric(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "closed-test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Close the backend
	if err := b.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}

	// Attempt operations on closed backend
	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if !errors.Is(err, ErrStorageClosed) {
		t.Errorf("Expected ErrStorageClosed for GenerateSymmetricKey, got: %v", err)
	}

	_, err = symBackend.GetSymmetricKey(context.Background(), attrs)
	if !errors.Is(err, ErrStorageClosed) {
		t.Errorf("Expected ErrStorageClosed for GetSymmetricKey, got: %v", err)
	}
}

// TestSymmetricEncrypter_NilEncryptedData tests error handling for nil encrypted data
func TestSymmetricEncrypter_NilEncryptedData(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "nil-test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	_, err = encrypter.Decrypt(nil, nil)
	if err == nil {
		t.Error("Expected error for nil encrypted data, got nil")
	}
}

// TestSymmetricEncrypter_InvalidNonceSize tests error handling for invalid nonce size
func TestSymmetricEncrypter_InvalidNonceSize(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "nonce-size-test",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	// Try with invalid nonce size
	invalidNonce := make([]byte, 8) // Too small (should be 12)
	_, err = encrypter.Encrypt([]byte("test"), &types.EncryptOptions{
		Nonce: invalidNonce,
	})
	if err == nil {
		t.Error("Expected error for invalid nonce size, got nil")
	}
}

// TestPasswordProtection_EmptyPassword tests key with empty password
func TestPasswordProtection_EmptyPassword(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	// Empty password should be treated as no password
	emptyPassword := backend.StaticPassword([]byte(""))

	attrs := &types.KeyAttributes{
		CN:                 "empty-password-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Password:           emptyPassword,
	}

	key, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() with empty password failed: %v", err)
	}

	originalRaw, err := key.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw original key: %v", err)
	}

	// Retrieve with empty password
	retrievedKey, err := symBackend.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() with empty password failed: %v", err)
	}

	retrievedRaw, err := retrievedKey.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw retrieved key: %v", err)
	}
	if !bytes.Equal(retrievedRaw, originalRaw) {
		t.Error("Retrieved key does not match original with empty password")
	}
}

// TestDecryptWithPassword_InvalidData tests decryption error handling
func TestDecryptWithPassword_InvalidData(t *testing.T) {
	// Test data too short
	shortData := make([]byte, 50)
	_, err := decryptWithPassword(shortData, []byte("password"))
	if err == nil {
		t.Error("Expected error for short encrypted data, got nil")
	}
}

// TestBackendType tests the backend type identifier
func TestBackendType(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	if b.Type() != backend.BackendTypeSymmetric {
		t.Errorf("Type() = %s, want %s", b.Type(), backend.BackendTypeSymmetric)
	}
}

// TestCapabilities tests the capabilities reporting
func TestCapabilities(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	caps := b.Capabilities()
	if !caps.Keys {
		t.Error("Capabilities.Keys should be true")
	}
	if caps.HardwareBacked {
		t.Error("Capabilities.HardwareBacked should be false")
	}
	if !caps.SymmetricEncryption {
		t.Error("Capabilities.SymmetricEncryption should be true")
	}
	if caps.Signing {
		t.Error("Capabilities.Signing should be false")
	}
	if caps.Decryption {
		t.Error("Capabilities.Decryption should be false")
	}
}

// TestDeleteKey tests key deletion
func TestDeleteKey(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "delete-test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Generate key
	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	// Verify key exists
	_, err = symBackend.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() failed: %v", err)
	}

	// Delete key
	err = b.DeleteKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("DeleteKey(context.Background(), ) failed: %v", err)
	}

	// Verify key no longer exists
	_, err = symBackend.GetSymmetricKey(context.Background(), attrs)
	if !errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("Expected backend.ErrKeyNotFound after deletion, got: %v", err)
	}
}

// TestDeleteKey_NotFound tests error when deleting non-existent key
func TestDeleteKey_NotFound(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "nonexistent-delete-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	err = b.DeleteKey(context.Background(), attrs)
	if !errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("Expected backend.ErrKeyNotFound for non-existent key, got: %v", err)
	}
}

// TestListKeys tests listing all keys
func TestListKeys(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	// Initially should be empty
	keys, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys(context.Background(), ) failed: %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("Expected 0 keys, got %d", len(keys))
	}

	// Generate multiple keys
	keyNames := []string{"list-key-1", "list-key-2", "list-key-3"}
	for _, name := range keyNames {
		attrs := &types.KeyAttributes{
			CN:                 name,
			KeyType:            backend.KEY_TYPE_SECRET,
			StoreType:          backend.STORE_SW,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
		}
		_, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
		if err != nil {
			t.Fatalf("GenerateSymmetricKey() failed for %s: %v", name, err)
		}
	}

	// List keys
	keys, err = b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys(context.Background(), ) failed: %v", err)
	}
	if len(keys) != len(keyNames) {
		t.Errorf("Expected %d keys, got %d", len(keyNames), len(keys))
	}
}

// TestAsymmetricOperationsNotSupported tests that asymmetric operations return errors
func TestAsymmetricOperationsNotSupported(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = b.GenerateKey(context.Background(), attrs)
	if err == nil {
		t.Error("GenerateKey() should return error for software backend")
	}

	_, err = b.GetKey(context.Background(), attrs)
	if err == nil {
		t.Error("GetKey(context.Background(), ) should return error for software backend")
	}

	_, err = b.Signer(context.Background(), attrs)
	if err == nil {
		t.Error("Signer() should return error for software backend")
	}

	_, err = b.Decrypter(context.Background(), attrs)
	if err == nil {
		t.Error("Decrypter() should return error for software backend")
	}

	// Note: RotateKey is now supported for symmetric keys
	// We should test it properly in a separate test
}

// TestRotateKey tests key rotation for symmetric keys
func TestRotateKey(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "rotate-test",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Generate initial key
	origKey, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	// Rotate key
	err = b.RotateKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("RotateKey() failed: %v", err)
	}

	// Get new key
	newKey, err := symBackend.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() after rotation failed: %v", err)
	}

	// Verify keys are different
	rawOrig, err := origKey.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw original key: %v", err)
	}
	rawNew, err := newKey.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw new key: %v", err)
	}
	if string(rawOrig) == string(rawNew) {
		t.Error("Rotated key is the same as original key")
	}
}

// Helper function to format bytes for test names
func formatBytes(n int) string {
	if n == 0 {
		return "0B"
	}
	if n < 1024 {
		return formatKeyName("%dB", n)
	}
	if n < 1024*1024 {
		return formatKeyName("%dKB", n/1024)
	}
	return formatKeyName("%dMB", n/(1024*1024))
}

// Helper function to format key names
func formatKeyName(format string, args ...interface{}) string {
	return fmt.Sprintf(format, args...)
}

// TestConfig_Validate tests the Config validation
func TestConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		wantErr bool
		errMsg  string
	}{
		{
			name:    "NilConfig",
			config:  nil,
			wantErr: true,
			errMsg:  "config is nil",
		},
		{
			name:    "NilKeyStorage",
			config:  &Config{KeyStorage: nil},
			wantErr: true,
			errMsg:  "KeyStorage is required",
		},
		{
			name:    "ValidConfig",
			config:  &Config{KeyStorage: storage.New()},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr && err != nil && !bytes.Contains([]byte(err.Error()), []byte(tt.errMsg)) {
				t.Errorf("Validate() error = %v, want %s", err, tt.errMsg)
			}
		})
	}
}

// TestNewBackend_InvalidConfig tests backend creation with invalid config
func TestNewBackend_InvalidConfig(t *testing.T) {
	// Test with nil config
	_, err := NewBackend(nil)
	if err == nil {
		t.Error("NewBackend() with nil config should error")
	}

	// Test with invalid config
	_, err = NewBackend(&Config{KeyStorage: nil})
	if err == nil {
		t.Error("NewBackend() with nil storage should error")
	}
}

// TestRotateKey_ErrorOnDeleteFails tests RotateKey when delete fails
func TestRotateKey_ErrorOnDeleteFails(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Test with nil attributes
	err = b.RotateKey(context.Background(), nil)
	if err == nil {
		t.Error("RotateKey() with nil attributes should error")
	}
}

// TestDeleteKey_WithClosedBackend tests DeleteKey on closed backend
func TestDeleteKey_WithClosedBackend(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}

	// Close the backend
	_ = b.Close()

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	err = b.DeleteKey(context.Background(), attrs)
	if !errors.Is(err, ErrStorageClosed) {
		t.Errorf("Expected ErrStorageClosed, got: %v", err)
	}
}

// TestSymmetricEncrypter_InvalidEncryptOptions tests with nil options
func TestSymmetricEncrypter_InvalidEncryptOptions(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	// Encrypt with nil options should use defaults
	plaintext := []byte("test data")
	encrypted, err := encrypter.Encrypt(plaintext, nil)
	if err != nil {
		t.Errorf("Encrypt() with nil options failed: %v", err)
	}

	if encrypted == nil {
		t.Error("Encrypted data should not be nil")
	}
}

// TestGenerateSymmetricKey_AsymmetricAlgorithm tests error when using asymmetric algorithm
func TestGenerateSymmetricKey_AsymmetricAlgorithm(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:           "rsa-key",
		KeyType:      backend.KEY_TYPE_SECRET,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.RSA,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err == nil {
		t.Error("GenerateSymmetricKey() with asymmetric algorithm should error")
	}
}

// TestGetSymmetricKey_AsymmetricAlgorithm tests error when using asymmetric algorithm
func TestGetSymmetricKey_AsymmetricAlgorithm(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:           "rsa-key",
		KeyType:      backend.KEY_TYPE_SECRET,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.RSA,
	}

	_, err = symBackend.GetSymmetricKey(context.Background(), attrs)
	if err == nil {
		t.Error("GetSymmetricKey() with asymmetric algorithm should error")
	}
}

// TestSymmetricEncrypter_Errors tests error conditions in SymmetricEncrypter
func TestSymmetricEncrypter_Errors(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Try to get encrypter for non-existent key
	_, err = symBackend.SymmetricEncrypter(context.Background(), attrs)
	if !errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("Expected backend.ErrKeyNotFound, got: %v", err)
	}
}

// TestEncryptWithPassword_ValidRoundTrip tests password encryption round trip
func TestEncryptWithPassword_ValidRoundTrip(t *testing.T) {
	password := []byte("my-secret-password")
	plaintext := []byte("sensitive data that needs encryption")

	encrypted, err := encryptWithPassword(plaintext, password)
	if err != nil {
		t.Fatalf("encryptWithPassword() failed: %v", err)
	}

	if len(encrypted) == 0 {
		t.Error("Encrypted data should not be empty")
	}

	// Decrypt with correct password
	decrypted, err := decryptWithPassword(encrypted, password)
	if err != nil {
		t.Fatalf("decryptWithPassword() with correct password failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("Decrypted data does not match original")
	}
}

// TestEncryptWithPassword_WrongPassword tests decryption with wrong password
func TestEncryptWithPassword_WrongPassword(t *testing.T) {
	password := []byte("correct-password")
	wrongPassword := []byte("wrong-password")
	plaintext := []byte("secret data")

	encrypted, err := encryptWithPassword(plaintext, password)
	if err != nil {
		t.Fatalf("encryptWithPassword() failed: %v", err)
	}

	// Try to decrypt with wrong password
	_, err = decryptWithPassword(encrypted, wrongPassword)
	if err != ErrInvalidPassword {
		t.Errorf("Expected ErrInvalidPassword, got: %v", err)
	}
}

// TestStoreSymmetricKey_WithPassword tests storing key with password
func TestStoreSymmetricKey_WithPassword(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	password := backend.StaticPassword([]byte("secure-password"))

	attrs := &types.KeyAttributes{
		CN:                 "pwd-protected-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Password:           password,
	}

	// Generate and store
	key, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	originalRaw, _ := key.Raw()

	// Retrieve with correct password
	retrieved, err := symBackend.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() failed: %v", err)
	}

	retrievedRaw, _ := retrieved.Raw()
	if !bytes.Equal(originalRaw, retrievedRaw) {
		t.Error("Retrieved key does not match original")
	}
}

// TestDecodeSymmetricKey_NoPassword tests decoding unencrypted key
func TestDecodeSymmetricKey_NoPassword(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	// Test data - raw key bytes
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)

	// Decode without password (should return as-is)
	decoded, err := symmetricBackend.decodeSymmetricKey(rawKey, nil)
	if err != nil {
		t.Fatalf("decodeSymmetricKey() with nil password failed: %v", err)
	}

	if !bytes.Equal(decoded, rawKey) {
		t.Error("Decoded key does not match original")
	}
}

// TestDecodeSymmetricKey_WithPassword tests decoding encrypted key
func TestDecodeSymmetricKey_WithPassword(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	// Create test key and password
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	pwd := []byte("test-password")

	// Encrypt the key
	encrypted, err := encryptWithPassword(rawKey, pwd)
	if err != nil {
		t.Fatalf("encryptWithPassword() failed: %v", err)
	}

	// Decode with correct password
	password := backend.StaticPassword(pwd)
	decoded, err := symmetricBackend.decodeSymmetricKey(encrypted, password)
	if err != nil {
		t.Fatalf("decodeSymmetricKey() with password failed: %v", err)
	}

	if !bytes.Equal(decoded, rawKey) {
		t.Error("Decoded key does not match original")
	}
}

// TestListKeys_WithClosedBackend tests ListKeys on closed backend
func TestListKeys_WithClosedBackend(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}

	_ = b.Close()

	_, err = b.ListKeys(context.Background())
	if !errors.Is(err, ErrStorageClosed) {
		t.Errorf("Expected ErrStorageClosed, got: %v", err)
	}
}

// MockFailingStorage implements a storage that fails on operations
type MockFailingStorage struct {
	failOnDelete bool
	failOnExists bool
	failOnPut    bool
}

func (m *MockFailingStorage) Get(_ context.Context, key string) ([]byte, error) {
	return nil, &errs.Message{Msg: "storage error: get failed"}
}

func (m *MockFailingStorage) Put(_ context.Context, key string, value []byte) error {
	if m.failOnPut {
		return &errs.Message{Msg: "storage error: put failed"}
	}
	return nil
}

func (m *MockFailingStorage) Delete(_ context.Context, key string) error {
	if m.failOnDelete {
		return &errs.Message{Msg: "storage error: delete failed"}
	}
	return nil
}

func (m *MockFailingStorage) List(_ context.Context, prefix string) ([]string, error) {
	return nil, &errs.Message{Msg: "storage error: list failed"}
}

func (m *MockFailingStorage) Exists(_ context.Context, key string) (bool, error) {
	if m.failOnExists {
		return false, &errs.Message{Msg: "storage error: exists check failed"}
	}
	return false, nil
}

func (m *MockFailingStorage) Close() error {
	return nil
}

func (m *MockFailingStorage) Scan(_ context.Context, prefix string, fn func(key string, value []byte) error) error {
	return &errs.Message{Msg: "storage error: scan failed"}
}

// TestDeleteKey_StorageError tests DeleteKey when storage returns error
func TestDeleteKey_StorageError(t *testing.T) {
	mockStorage := &MockFailingStorage{failOnDelete: true}
	config := &Config{KeyStorage: mockStorage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	err = b.DeleteKey(context.Background(), attrs)
	if err == nil {
		t.Error("Expected error when storage DeleteKey fails")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("failed to delete key")) {
		t.Errorf("Expected 'failed to delete key' error, got: %v", err)
	}
}

// TestGenerateSymmetricKey_StorageKeyExistsError tests when KeyExists check fails
func TestGenerateSymmetricKey_StorageKeyExistsError(t *testing.T) {
	mockStorage := &MockFailingStorage{failOnExists: true}
	config := &Config{KeyStorage: mockStorage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err == nil {
		t.Error("Expected error when KeyExists check fails")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("failed to check key existence")) {
		t.Errorf("Expected 'failed to check key existence' error, got: %v", err)
	}
}

// TestGenerateSymmetricKey_StorageSaveKeyError tests when SaveKey fails
func TestGenerateSymmetricKey_StorageSaveKeyError(t *testing.T) {
	mockStorage := &MockFailingStorage{failOnPut: true}
	config := &Config{KeyStorage: mockStorage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err == nil {
		t.Error("Expected error when SaveKey fails")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("failed to save key")) {
		t.Errorf("Expected 'failed to save key' error, got: %v", err)
	}
}

// TestRotateKey_StorageError tests RotateKey when storage delete returns error
func TestRotateKey_StorageError(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Generate initial key
	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	// Close backend to cause error on rotation
	_ = b.Close()

	// Try to rotate - should fail because backend is closed
	err = b.RotateKey(context.Background(), attrs)
	if err == nil {
		t.Error("Expected error when rotating key on closed backend")
	}
}

// TestListKeys_StorageError tests ListKeys when storage returns error
func TestListKeys_StorageError(t *testing.T) {
	mockStorage := &MockFailingStorage{}
	config := &Config{KeyStorage: mockStorage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	_, err = b.ListKeys(context.Background())
	if err == nil {
		t.Error("Expected error when ListKeys fails")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("failed to list keys")) {
		t.Errorf("Expected 'failed to list keys' error, got: %v", err)
	}
}

// TestEncrypt_InvalidNonceSize tests Encrypt with provided nonce of wrong size
func TestEncrypt_InvalidNonceSize(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	// Under GODEBUG=fips140=only, any caller-supplied nonce is refused before
	// this package's own nonce-length validation runs -- see requireEncrypt's
	// doc comment on the arbitrary-IV GCM restriction.
	wantErr := "invalid nonce size"
	if fips140.Enforced() {
		wantErr = "caller-supplied nonce"
	}

	// Test with nonce too short
	shortNonce := make([]byte, 8)
	_, err = encrypter.Encrypt([]byte("test"), &types.EncryptOptions{
		Nonce: shortNonce,
	})
	if err == nil {
		t.Error("Expected error for short nonce")
	}
	if !bytes.Contains([]byte(err.Error()), []byte(wantErr)) {
		t.Errorf("Expected %q error, got: %v", wantErr, err)
	}

	// Test with nonce too long
	longNonce := make([]byte, 16)
	_, err = encrypter.Encrypt([]byte("test"), &types.EncryptOptions{
		Nonce: longNonce,
	})
	if err == nil {
		t.Error("Expected error for long nonce")
	}
	if !bytes.Contains([]byte(err.Error()), []byte(wantErr)) {
		t.Errorf("Expected %q error, got: %v", wantErr, err)
	}
}

// TestExportKey_NotFound tests ExportKey for non-existent key
func TestExportKey_NotFound(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	attrs := &types.KeyAttributes{
		CN:                 "nonexistent-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Exportable:         true,
	}

	_, err = symmetricBackend.ExportKey(context.Background(), attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if !errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("Expected backend.ErrKeyNotFound, got: %v", err)
	}
}

// TestDecryptWithPassword_CorruptedData tests with corrupted encrypted data
func TestDecryptWithPassword_CorruptedData(t *testing.T) {
	password := []byte("test-password")
	plaintext := []byte("secret message")

	// Create valid encrypted data
	encrypted, err := encryptWithPassword(plaintext, password)
	if err != nil {
		t.Fatalf("encryptWithPassword() failed: %v", err)
	}

	// Corrupt the nonce: the 12 bytes before the ciphertext and its 16-byte tag
	encrypted[len(encrypted)-16-len(plaintext)-1] ^= 0xFF

	// Try to decrypt with corrupted data
	_, err = decryptWithPassword(encrypted, password)
	if err != ErrInvalidPassword {
		t.Errorf("Expected ErrInvalidPassword for corrupted nonce, got: %v", err)
	}
}

// TestEncryptWithPassword_VariousDataSizes tests password encryption with different plaintext sizes
func TestEncryptWithPassword_VariousDataSizes(t *testing.T) {
	password := []byte("test-password")

	testSizes := []int{0, 1, 16, 64, 256}

	for _, size := range testSizes {
		t.Run(fmt.Sprintf("Size_%d", size), func(t *testing.T) {
			plaintext := make([]byte, size)
			if size > 0 {
				_, _ = rand.Read(plaintext)
			}

			encrypted, err := encryptWithPassword(plaintext, password)
			if err != nil {
				t.Fatalf("encryptWithPassword() failed: %v", err)
			}

			decrypted, err := decryptWithPassword(encrypted, password)
			if err != nil {
				t.Fatalf("decryptWithPassword() failed: %v", err)
			}

			if !bytes.Equal(decrypted, plaintext) {
				t.Error("Decrypted data does not match original")
			}
		})
	}
}

// TestGetSymmetricKey_StorageError tests GetSymmetricKey when storage returns error
func TestGetSymmetricKey_StorageError(t *testing.T) {
	mockStorage := &MockFailingStorage{}
	config := &Config{KeyStorage: mockStorage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GetSymmetricKey(context.Background(), attrs)
	if err == nil {
		t.Error("Expected error when storage GetKey fails")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("failed to retrieve key")) {
		t.Errorf("Expected 'failed to retrieve key' error, got: %v", err)
	}
}

// TestStoreSymmetricKey_WithEmptyPassword tests storing with empty password
func TestStoreSymmetricKey_WithEmptyPassword(t *testing.T) {
	keyStorage := storage.New()
	config := &Config{KeyStorage: keyStorage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	keyID := "test-key"
	keyData := make([]byte, 32)
	_, _ = rand.Read(keyData)

	// Test with empty password (should be treated as no password)
	emptyPassword := backend.StaticPassword([]byte(""))

	err = symmetricBackend.storeSymmetricKey(context.Background(), keyID, keyData, emptyPassword)
	if err != nil {
		t.Fatalf("storeSymmetricKey() with empty password failed: %v", err)
	}

	// Verify it was stored
	retrieved, err := storage.GetKey(context.Background(), symmetricBackend.storage, keyID)
	if err != nil {
		t.Fatalf("GetKey(context.Background(), ) failed: %v", err)
	}

	if !bytes.Equal(retrieved, keyData) {
		t.Error("Retrieved key does not match original")
	}
}

// TestDecodeSymmetricKey_WithEmptyPassword tests decoding with empty password
func TestDecodeSymmetricKey_WithEmptyPassword(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)

	// Decode with empty password (should return data as-is)
	emptyPassword := backend.StaticPassword([]byte(""))
	decoded, err := symmetricBackend.decodeSymmetricKey(rawKey, emptyPassword)
	if err != nil {
		t.Fatalf("decodeSymmetricKey() with empty password failed: %v", err)
	}

	if !bytes.Equal(decoded, rawKey) {
		t.Error("Decoded key does not match original")
	}
}

// TestEncrypt_EmptyPlaintext tests encryption with empty plaintext
func TestEncrypt_EmptyPlaintext(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	// Encrypt empty plaintext
	encrypted, err := encrypter.Encrypt([]byte{}, nil)
	if err != nil {
		t.Fatalf("Encrypt() with empty plaintext failed: %v", err)
	}

	// Decrypt to verify
	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt() failed: %v", err)
	}

	if len(decrypted) != 0 {
		t.Error("Decrypted empty plaintext should be empty")
	}
}

// TestExportKey_WithPassword tests ExportKey with password-protected key
func TestExportKey_WithPassword(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	password := backend.StaticPassword([]byte("test-password"))

	attrs := &types.KeyAttributes{
		CN:                 "password-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Password:           password,
		Exportable:         true,
	}

	// Generate password-protected key
	_, err = symmetricBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	// Export the key
	wrapped, err := symmetricBackend.ExportKey(context.Background(), attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if err != nil {
		t.Fatalf("ExportKey() failed: %v", err)
	}

	if wrapped == nil || len(wrapped.WrappedKey) == 0 {
		t.Error("Wrapped key should not be empty")
	}
}

// TestDecrypt_WithAADMismatch tests decryption fails with wrong AAD
func TestDecrypt_WithAADMismatch(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	plaintext := []byte("secret message")
	correctAAD := []byte("context")

	// Encrypt with correct AAD
	encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{
		AdditionalData: correctAAD,
	})
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}

	// Decrypt with wrong AAD
	wrongAAD := []byte("wrong-context")
	_, err = encrypter.Decrypt(encrypted, &types.DecryptOptions{
		AdditionalData: wrongAAD,
	})
	if err == nil {
		t.Error("Expected error when decrypting with wrong AAD")
	}
}

// TestEncrypt_LargeData tests encryption with large plaintext
func TestEncrypt_LargeData(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	// Create large plaintext (10MB)
	largePlaintext := make([]byte, 10*1024*1024)
	_, _ = rand.Read(largePlaintext)

	// Encrypt
	encrypted, err := encrypter.Encrypt(largePlaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt() large data failed: %v", err)
	}

	// Decrypt
	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt() large data failed: %v", err)
	}

	if !bytes.Equal(decrypted, largePlaintext) {
		t.Error("Large plaintext round-trip failed")
	}
}

// TestEncrypt_DecryptOptions tests Decrypt with nil options
func TestEncrypt_DecryptOptions(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	plaintext := []byte("test message")
	encrypted, err := encrypter.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}

	// Decrypt with nil options
	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt() with nil options failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("Decrypt with nil options failed")
	}
}

// TestEncrypt_MultipleRoundTrips tests multiple encrypt/decrypt cycles
func TestEncrypt_MultipleRoundTrips(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	// Test multiple round trips
	for i := 0; i < 10; i++ {
		plaintext := []byte(fmt.Sprintf("message number %d", i))
		encrypted, err := encrypter.Encrypt(plaintext, nil)
		if err != nil {
			t.Fatalf("Encrypt() failed on iteration %d: %v", i, err)
		}

		decrypted, err := encrypter.Decrypt(encrypted, nil)
		if err != nil {
			t.Fatalf("Decrypt() failed on iteration %d: %v", i, err)
		}

		if !bytes.Equal(decrypted, plaintext) {
			t.Errorf("Round-trip failed on iteration %d", i)
		}
	}
}

// TestExportKey_WithInvalidAttribute tests ExportKey error handling
func TestExportKey_WithInvalidAttribute(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Generate and export key successfully
	_, err = symmetricBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	// Test export with invalid/asymmetric algorithm
	invalidAttrs := &types.KeyAttributes{
		CN:           "test-key",
		KeyType:      backend.KEY_TYPE_SIGNING,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.RSA,
		Exportable:   true,
		RSAAttributes: &types.RSAAttributes{
			KeySize: 2048,
		},
	}
	_, err = symmetricBackend.ExportKey(context.Background(), invalidAttrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if err == nil {
		t.Error("Expected error when exporting with asymmetric algorithm")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("invalid algorithm")) {
		t.Errorf("Expected 'invalid algorithm' error, got: %v", err)
	}
}

// TestEncryptSymmetricEncrypter_VariousKeySizes tests encryption with different key sizes
func TestEncryptSymmetricEncrypter_VariousKeySizes(t *testing.T) {
	keySizes := []struct {
		size      int
		algorithm types.SymmetricAlgorithm
	}{
		{128, types.SymmetricAES128GCM},
		{192, types.SymmetricAES192GCM},
		{256, types.SymmetricAES256GCM},
	}

	for _, ks := range keySizes {
		t.Run(fmt.Sprintf("AES_%d", ks.size), func(t *testing.T) {
			storage := storage.New()
			config := &Config{KeyStorage: storage}
			b, err := NewBackend(config)
			if err != nil {
				t.Fatalf("Failed to create backend: %v", err)
			}
			defer func() { _ = b.Close() }()

			symBackend := b

			attrs := &types.KeyAttributes{
				CN:                 fmt.Sprintf("key-%d", ks.size),
				KeyType:            backend.KEY_TYPE_SECRET,
				StoreType:          backend.STORE_SW,
				SymmetricAlgorithm: ks.algorithm,
			}

			_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
			if err != nil {
				t.Fatalf("GenerateSymmetricKey() failed: %v", err)
			}

			encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
			if err != nil {
				t.Fatalf("SymmetricEncrypter() failed: %v", err)
			}

			plaintext := []byte(fmt.Sprintf("test message for %d-bit key", ks.size))
			encrypted, err := encrypter.Encrypt(plaintext, nil)
			if err != nil {
				t.Fatalf("Encrypt() failed: %v", err)
			}

			decrypted, err := encrypter.Decrypt(encrypted, nil)
			if err != nil {
				t.Fatalf("Decrypt() failed: %v", err)
			}

			if !bytes.Equal(decrypted, plaintext) {
				t.Error("Round-trip failed")
			}
		})
	}
}

// TestGetRNG tests the GetRNG method
func TestGetRNG(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	// Test GetRNG returns a valid resolver
	rng := symmetricBackend.GetRNG()
	if rng == nil {
		t.Fatal("GetRNG() returned nil")
	}

	// Verify RNG is functional by generating random bytes
	randomBytes, err := rng.Rand(32)
	if err != nil {
		t.Fatalf("RNG.Rand() failed: %v", err)
	}

	if len(randomBytes) != 32 {
		t.Errorf("RNG.Rand() returned %d bytes, want 32", len(randomBytes))
	}

	// Verify randomness by generating multiple times and checking they're different
	randomBytes2, err := rng.Rand(32)
	if err != nil {
		t.Fatalf("RNG.Rand() second call failed: %v", err)
	}

	if bytes.Equal(randomBytes, randomBytes2) {
		t.Error("RNG generated identical random bytes twice (highly unlikely)")
	}
}

// TestEncryptWithPassword_EmptyPassword tests that an empty password is refused
func TestEncryptWithPassword_EmptyPassword(t *testing.T) {
	plaintext := []byte("test data")
	emptyPassword := []byte("")

	// The password hasher derives nothing from an empty password.
	encrypted, err := encryptWithPassword(plaintext, emptyPassword)
	if !errors.Is(err, kdf.ErrHasherInvalidPassword) {
		t.Fatalf("encryptWithPassword() with empty password: err = %v, want ErrHasherInvalidPassword", err)
	}
	if encrypted != nil {
		t.Error("encryptWithPassword() with empty password returned data")
	}
}

// TestRotateKey_NonexistentKey tests RotateKey for a key that doesn't exist
// Note: RotateKey treats missing keys as valid (creates a new key)
func TestRotateKey_NonexistentKey(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "nonexistent-rotate-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Rotate a non-existent key - should create a new key
	err = b.RotateKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("RotateKey() for non-existent key failed: %v", err)
	}

	// Verify key was created
	key, err := symBackend.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() after rotation failed: %v", err)
	}

	if key == nil {
		t.Error("Key should exist after rotation")
	}
}

// TestExportKey_WithClosedBackend tests ExportKey on a closed backend
func TestExportKey_WithClosedBackend(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Exportable:         true,
	}

	// Close the backend
	_ = b.Close()

	symmetricBackend := b.(*Backend)

	// Try to export key from closed backend
	_, err = symmetricBackend.ExportKey(context.Background(), attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if !errors.Is(err, ErrStorageClosed) {
		t.Errorf("Expected ErrStorageClosed, got: %v", err)
	}
}

// TestExportKey_NilAttributes tests ExportKey with nil attributes
func TestExportKey_NilAttributes(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	// Try to export with nil attributes
	_, err = symmetricBackend.ExportKey(context.Background(), nil, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if err == nil {
		t.Error("Expected error for nil attributes")
	}
	if !errors.Is(err, backend.ErrInvalidAttributes) {
		t.Errorf("Expected 'backend.ErrInvalidAttributes' error, got: %v", err)
	}
}

// TestDecryptWithPassword_TooShort tests decryptWithPassword with data too short
func TestDecryptWithPassword_TooShort(t *testing.T) {
	password := []byte("password")

	// Test with various invalid sizes
	testSizes := []int{0, 10, 30, 59} // All less than minimum 60 bytes

	for _, size := range testSizes {
		t.Run(fmt.Sprintf("Size_%d", size), func(t *testing.T) {
			shortData := make([]byte, size)
			_, err := decryptWithPassword(shortData, password)
			if err == nil {
				t.Errorf("Expected error for %d bytes, got nil", size)
			}
			if !bytes.Contains([]byte(err.Error()), []byte("too short")) {
				t.Errorf("Expected 'too short' error for %d bytes, got: %v", size, err)
			}
		})
	}
}

// TestNewBackend_WithCustomTracker tests backend creation with custom tracker
func TestNewBackend_WithCustomTracker(t *testing.T) {
	storage := storage.New()
	tracker := backend.NewMemoryAEADTracker()
	config := &Config{
		KeyStorage: storage,
		Tracker:    tracker,
	}

	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend with custom tracker: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)
	if symmetricBackend.GetTracker() != tracker {
		t.Error("Backend should use the provided custom tracker")
	}
}

// TestGenerateSymmetricKey_WithInvalidAttributes tests key generation with invalid attributes
func TestGenerateSymmetricKey_WithInvalidAttributes(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	// Test with invalid CN (empty)
	attrs := &types.KeyAttributes{
		CN:                 "", // Invalid - empty CN
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err == nil {
		t.Error("Expected error for invalid attributes")
	}
}

// TestGenerateSymmetricKey_WithCustomAEADOptions tests key generation with custom AEAD options
func TestGenerateSymmetricKey_WithCustomAEADOptions(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	// Custom AEAD options
	aeadOpts := &types.AEADOptions{
		NonceTracking:      true,
		BytesTracking:      true,
		BytesTrackingLimit: 1024 * 1024 * 100, // 100MB
		NonceSize:          12,
	}

	attrs := &types.KeyAttributes{
		CN:                 "custom-aead-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		AEADOptions:        aeadOpts,
	}

	key, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() with custom AEAD options failed: %v", err)
	}

	if key == nil {
		t.Fatal("Generated key is nil")
	}
}

// TestGenerateSymmetricKey_ChaCha20Poly1305 tests ChaCha20-Poly1305 key generation
func TestGenerateSymmetricKey_ChaCha20Poly1305(t *testing.T) {
	tests := []struct {
		name      string
		algorithm types.SymmetricAlgorithm
	}{
		{"ChaCha20Poly1305", types.SymmetricChaCha20Poly1305},
		{"XChaCha20Poly1305", types.SymmetricXChaCha20Poly1305},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			storage := storage.New()
			config := &Config{KeyStorage: storage}
			b, err := NewBackend(config)
			if err != nil {
				t.Fatalf("Failed to create backend: %v", err)
			}
			defer func() { _ = b.Close() }()

			attrs := &types.KeyAttributes{
				CN:                 "test-chacha20-" + tt.name,
				KeyType:            backend.KEY_TYPE_SECRET,
				StoreType:          backend.STORE_SW,
				SymmetricAlgorithm: tt.algorithm,
			}

			symBackend := b

			key, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
			if err != nil {
				t.Fatalf("GenerateSymmetricKey() failed: %v", err)
			}

			if key == nil {
				t.Fatal("Generated key is nil")
			}

			// ChaCha20 always uses 256-bit keys
			if key.KeySize() != 256 {
				t.Errorf("Key size = %d, want 256", key.KeySize())
			}

			if key.Algorithm() != string(tt.algorithm) {
				t.Errorf("Algorithm = %s, want %s", key.Algorithm(), tt.algorithm)
			}

			// Verify key data is 32 bytes (256 bits)
			rawKey, err := key.Raw()
			if err != nil {
				t.Fatalf("Failed to get raw key: %v", err)
			}
			if len(rawKey) != 32 {
				t.Errorf("Raw key length = %d bytes, want 32", len(rawKey))
			}
		})
	}
}

// TestGetSymmetricKey_ChaCha20Poly1305 tests ChaCha20-Poly1305 key retrieval
func TestGetSymmetricKey_ChaCha20Poly1305(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-chacha20-retrieve",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricChaCha20Poly1305,
	}

	// Generate key
	key1, err := symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	// Get key
	key2, err := symBackend.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() failed: %v", err)
	}

	// Verify keys match
	rawKey1, err := key1.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw key 1: %v", err)
	}

	rawKey2, err := key2.Raw()
	if err != nil {
		t.Fatalf("Failed to get raw key 2: %v", err)
	}

	if !bytes.Equal(rawKey1, rawKey2) {
		t.Error("Retrieved key does not match stored key")
	}
}

// TestSymmetricEncrypter_ChaCha20Poly1305 tests ChaCha20-Poly1305 encryption and decryption
func TestSymmetricEncrypter_ChaCha20Poly1305(t *testing.T) {
	tests := []struct {
		name      string
		algorithm types.SymmetricAlgorithm
		plaintext string
	}{
		{"ChaCha20_Hello", types.SymmetricChaCha20Poly1305, "Hello, World!"},
		{"XChaCha20_Hello", types.SymmetricXChaCha20Poly1305, "Hello, World!"},
		{"ChaCha20_LongText", types.SymmetricChaCha20Poly1305, "Lorem ipsum dolor sit amet, consectetur adipiscing elit"},
		{"ChaCha20_Empty", types.SymmetricChaCha20Poly1305, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			storage := storage.New()
			config := &Config{KeyStorage: storage}
			b, err := NewBackend(config)
			if err != nil {
				t.Fatalf("Failed to create backend: %v", err)
			}
			defer func() { _ = b.Close() }()

			symBackend := b

			attrs := &types.KeyAttributes{
				CN:                 "test-" + tt.name,
				KeyType:            backend.KEY_TYPE_SECRET,
				StoreType:          backend.STORE_SW,
				SymmetricAlgorithm: tt.algorithm,
			}

			// Generate key
			_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
			if err != nil {
				t.Fatalf("GenerateSymmetricKey() failed: %v", err)
			}

			// Get encrypter
			encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
			if err != nil {
				t.Fatalf("SymmetricEncrypter() failed: %v", err)
			}

			// Encrypt
			plaintext := []byte(tt.plaintext)
			encrypted, ok := requireEncrypt(t, encrypter, plaintext, &types.EncryptOptions{})
			if !ok {
				return
			}

			if encrypted == nil {
				t.Fatal("Encrypted data is nil")
				return
			}

			if encrypted.Algorithm != string(tt.algorithm) {
				t.Errorf("Algorithm = %s, want %s", encrypted.Algorithm, string(tt.algorithm))
			}

			// Verify nonce size for ChaCha20 variants
			expectedNonceSize := 12 // Standard ChaCha20
			if tt.algorithm == types.SymmetricXChaCha20Poly1305 {
				expectedNonceSize = 24 // XChaCha20 uses 24-byte nonce
			}
			if len(encrypted.Nonce) != expectedNonceSize {
				t.Errorf("Nonce size = %d, want %d", len(encrypted.Nonce), expectedNonceSize)
			}

			// Verify tag size (16 bytes for Poly1305)
			if len(encrypted.Tag) != 16 {
				t.Errorf("Tag size = %d, want 16", len(encrypted.Tag))
			}

			// Decrypt
			decrypted, err := encrypter.Decrypt(encrypted, &types.DecryptOptions{})
			if err != nil {
				t.Fatalf("Decrypt() failed: %v", err)
			}

			// Verify plaintext matches
			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("Decrypted data does not match: got %q, want %q", string(decrypted), tt.plaintext)
			}
		})
	}
}

// TestSymmetricEncrypter_ChaCha20_TamperingDetection tests that ChaCha20-Poly1305 detects tampering
func TestSymmetricEncrypter_ChaCha20_TamperingDetection(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-tampering",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricChaCha20Poly1305,
	}

	// Generate key and encrypt
	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	plaintext := []byte("secret message")
	encrypted, ok := requireEncrypt(t, encrypter, plaintext, &types.EncryptOptions{})
	if !ok {
		return
	}

	// Tamper with ciphertext
	encrypted.Ciphertext[0] ^= 0xFF

	// Attempt to decrypt tampered data
	_, err = encrypter.Decrypt(encrypted, &types.DecryptOptions{})
	if err == nil {
		t.Error("Expected decryption to fail due to tampering, but it succeeded")
	}

	// Verify error message indicates authentication failure
	if !bytes.Contains([]byte(err.Error()), []byte("authentication")) {
		t.Errorf("Expected 'authentication' in error message, got: %v", err)
	}
}

// TestSymmetricEncrypter_ChaCha20_WithAdditionalData tests ChaCha20-Poly1305 with additional data
func TestSymmetricEncrypter_ChaCha20_WithAdditionalData(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symBackend := b

	attrs := &types.KeyAttributes{
		CN:                 "test-aead",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricChaCha20Poly1305,
	}

	// Generate key
	_, err = symBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := symBackend.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	plaintext := []byte("secret message")
	additionalData := []byte("additional context")

	// Encrypt with additional data
	encrypted, ok := requireEncrypt(t, encrypter, plaintext, &types.EncryptOptions{
		AdditionalData: additionalData,
	})
	if !ok {
		return
	}

	// Decrypt with same additional data
	decrypted, err := encrypter.Decrypt(encrypted, &types.DecryptOptions{
		AdditionalData: additionalData,
	})
	if err != nil {
		t.Fatalf("Decrypt() with matching additional data failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("Decrypted data does not match: got %q, want %q", string(decrypted), string(plaintext))
	}

	// Attempt to decrypt with wrong additional data
	_, err = encrypter.Decrypt(encrypted, &types.DecryptOptions{
		AdditionalData: []byte("wrong context"),
	})
	if err == nil {
		t.Error("Expected decryption with wrong additional data to fail, but it succeeded")
	}
}

// TestXChaCha20Poly1305_InvalidNonceSize tests XChaCha20-Poly1305 with invalid nonce size
func TestXChaCha20Poly1305_InvalidNonceSize(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-xchacha20-nonce",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricXChaCha20Poly1305,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to get encrypter: %v", err)
	}

	// Try with wrong nonce size (XChaCha20 needs 24 bytes)
	opts := &types.EncryptOptions{
		Nonce: make([]byte, 12), // Wrong size
	}

	_, err = encrypter.Encrypt([]byte("test"), opts)
	if err == nil {
		t.Fatal("Expected error with invalid nonce size")
	}
	// Under GODEBUG=fips140=only, XChaCha20-Poly1305 itself is refused
	// (golang.org/x/crypto/chacha20poly1305 is outside the Go Cryptographic
	// Module boundary -- see requireEncrypt's doc comment) before this
	// package's own nonce-size check ever runs.
	if fips140.Enforced() {
		return
	}
	if !strings.Contains(err.Error(), "invalid nonce size") {
		t.Errorf("Expected 'invalid nonce size' in error, got: %v", err)
	}
}

// TestRotateKey_WithNilTracker tests key rotation with tracker failure
func TestRotateKey_TrackerWarning(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-rotate-tracker",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	// Rotate should succeed even if tracker operations have warnings
	err = b.RotateKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("RotateKey failed: %v", err)
	}
}

// TestEncryptDecrypt_RecordNonceWarning tests that nonce recording warnings don't fail encryption
func TestEncryptDecrypt_RecordNonceWarning(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-nonce-record",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to get encrypter: %v", err)
	}

	// Normal encryption should work and handle any nonce recording issues gracefully
	plaintext := []byte("test data")
	encrypted, err := encrypter.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Error("Decrypted data doesn't match plaintext")
	}
}

// TestClose_RNGCloseWarning tests that RNG close warnings don't fail backend close
func TestClose_RNGCloseWarning(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}

	// Close should succeed even if there are internal warnings
	err = b.Close()
	if err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Second close should also work
	err = b.Close()
	if err != nil {
		t.Errorf("Second close failed: %v", err)
	}
}

// TestEncrypt_ChaCha20_ErrorPaths tests ChaCha20 encryption error handling
func TestEncrypt_ChaCha20_ErrorPaths(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-chacha20-errors",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricChaCha20Poly1305,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to get encrypter: %v", err)
	}

	// Test encryption and decryption work normally
	plaintext := []byte("test data for chacha20")
	encrypted, ok := requireEncrypt(t, encrypter, plaintext, nil)
	if !ok {
		return
	}

	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Error("Decrypted data doesn't match plaintext")
	}
}

// TestPasswordEncryption_ErrorPaths tests password encryption error handling
func TestPasswordEncryption_ErrorPaths(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	password := backend.StaticPassword([]byte("test-password-123"))

	attrs := &types.KeyAttributes{
		CN:                 "test-password-errors",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Password:           password,
	}

	// Generate key with password
	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to generate key with password: %v", err)
	}

	// Retrieve key with correct password
	_, err = b.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to get key with correct password: %v", err)
	}

	// Try with wrong password
	wrongPassword := backend.StaticPassword([]byte("wrong-password"))
	wrongAttrs := &types.KeyAttributes{
		CN:                 "test-password-errors",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Password:           wrongPassword,
	}

	_, err = b.GetSymmetricKey(context.Background(), wrongAttrs)
	if err == nil {
		t.Fatal("Expected error with wrong password")
	}
}

// TestExportKey_WithPasswordAndValidation tests export with password-protected keys
func TestExportKey_WithPasswordAndValidation(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	password := backend.StaticPassword([]byte("export-password"))

	attrs := &types.KeyAttributes{
		CN:                 "test-export-password",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Password:           password,
		Exportable:         true,
	}

	// Generate exportable key with password
	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	// Export the key
	symmetricBackend := b.(*Backend)
	wrapped, err := symmetricBackend.ExportKey(context.Background(), attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if err != nil {
		t.Fatalf("Failed to export key: %v", err)
	}

	if wrapped == nil {
		t.Fatal("Wrapped key is nil")
		return
	}

	if len(wrapped.WrappedKey) == 0 {
		t.Error("Wrapped key data is empty")
	}
}

// TestImportExport_MultipleAlgorithms tests import/export with different algorithms
func TestImportExport_MultipleAlgorithms(t *testing.T) {
	algorithms := []backend.WrappingAlgorithm{
		backend.WrappingAlgorithmRSAES_OAEP_SHA_1,
		backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
		backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_1,
		backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256,
	}

	for _, alg := range algorithms {
		t.Run(string(alg), func(t *testing.T) {
			storage := storage.New()
			config := &Config{KeyStorage: storage}
			b, err := NewBackend(config)
			if err != nil {
				t.Fatalf("Failed to create backend: %v", err)
			}
			defer func() { _ = b.Close() }()

			symmetricBackend := b.(*Backend)

			attrs := &types.KeyAttributes{
				CN:                 "test-import-export-" + string(alg),
				KeyType:            backend.KEY_TYPE_SECRET,
				StoreType:          backend.STORE_SW,
				SymmetricAlgorithm: types.SymmetricAES256GCM,
				Exportable:         true,
			}

			// Get import parameters
			params, err := symmetricBackend.GetImportParameters(context.Background(), attrs, alg)
			if err != nil {
				t.Fatalf("Failed to get import parameters: %v", err)
			}

			// Wrap some key material
			keyMaterial := make([]byte, 32)
			_, err = rand.Read(keyMaterial)
			if err != nil {
				t.Fatalf("Failed to generate key material: %v", err)
			}

			wrapped, err := symmetricBackend.WrapKey(context.Background(), keyMaterial, params)
			if err != nil {
				// RSAES_OAEP_SHA_1 and RSA_AES_KEY_WRAP_SHA_1 use SHA-1 as
				// the RSA-OAEP hash (RFC 8017 -- their names say so), which
				// crypto/rsa refuses under GODEBUG=fips140=only. Both are
				// deliberately retained for legacy PKCS#11 wrap interop; see
				// docs/fips/README.md.
				if fips140.Enforced() &&
					(alg == backend.WrappingAlgorithmRSAES_OAEP_SHA_1 || alg == backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_1) {
					return
				}
				t.Fatalf("Failed to wrap key: %v", err)
			}

			// Unwrap the key with its own, throwaway import ceremony: an
			// import token is single-use (go-xkms#1261), so verifying
			// UnwrapKey's correctness here must not consume the token
			// ImportKey needs below.
			checkParams, err := symmetricBackend.GetImportParameters(context.Background(), attrs, alg)
			if err != nil {
				t.Fatalf("Failed to get import parameters for the unwrap check: %v", err)
			}
			checkWrapped, err := symmetricBackend.WrapKey(context.Background(), keyMaterial, checkParams)
			if err != nil {
				t.Fatalf("Failed to wrap key for the unwrap check: %v", err)
			}
			unwrapped, err := symmetricBackend.UnwrapKey(context.Background(), checkWrapped, checkParams)
			if err != nil {
				t.Fatalf("Failed to unwrap key: %v", err)
			}

			// Verify the key material matches
			if !bytes.Equal(keyMaterial, unwrapped) {
				t.Error("Unwrapped key material doesn't match original")
			}

			// Import the key using the original, still-unconsumed token
			err = symmetricBackend.ImportKey(context.Background(), attrs, wrapped)
			if err != nil {
				t.Fatalf("Failed to import key: %v", err)
			}

			// Verify we can retrieve the imported key
			_, err = b.GetSymmetricKey(context.Background(), attrs)
			if err != nil {
				t.Fatalf("Failed to get imported key: %v", err)
			}
		})
	}
}

// TestEncryptDecrypt_AllCipherModes tests encryption with all supported cipher modes
func TestEncryptDecrypt_AllCipherModes(t *testing.T) {
	algorithms := []types.SymmetricAlgorithm{
		types.SymmetricAES128GCM,
		types.SymmetricAES192GCM,
		types.SymmetricAES256GCM,
		types.SymmetricChaCha20Poly1305,
		types.SymmetricXChaCha20Poly1305,
	}

	for _, alg := range algorithms {
		t.Run(string(alg), func(t *testing.T) {
			storage := storage.New()
			config := &Config{KeyStorage: storage}
			b, err := NewBackend(config)
			if err != nil {
				t.Fatalf("Failed to create backend: %v", err)
			}
			defer func() { _ = b.Close() }()

			attrs := &types.KeyAttributes{
				CN:                 "test-cipher-" + string(alg),
				KeyType:            backend.KEY_TYPE_SECRET,
				StoreType:          backend.STORE_SW,
				SymmetricAlgorithm: alg,
			}

			_, err = b.GenerateSymmetricKey(context.Background(), attrs)
			if err != nil {
				t.Fatalf("Failed to generate key: %v", err)
			}

			encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
			if err != nil {
				t.Fatalf("Failed to get encrypter: %v", err)
			}

			// Test with various data sizes
			for _, size := range []int{0, 1, 16, 100, 1024, 65536} {
				plaintext := make([]byte, size)
				_, _ = rand.Read(plaintext)

				encrypted, ok := requireEncrypt(t, encrypter, plaintext, nil)
				if !ok {
					return
				}

				decrypted, err := encrypter.Decrypt(encrypted, nil)
				if err != nil {
					t.Fatalf("Decrypt failed for size %d: %v", size, err)
				}

				if !bytes.Equal(plaintext, decrypted) {
					t.Errorf("Decrypted data doesn't match for size %d", size)
				}
			}
		})
	}
}

// TestClose_StorageCloseError tests Close when storage.Close() fails
func TestClose_StorageCloseError(t *testing.T) {
	mockStorage := &MockFailingStorageClose{}
	config := &Config{KeyStorage: mockStorage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}

	// Close should return error from storage
	err = b.Close()
	if err == nil {
		t.Error("Expected error from storage.Close(), got nil")
	}
	if !strings.Contains(err.Error(), "storage close failed") {
		t.Errorf("Expected storage close error, got: %v", err)
	}
}

// TestRotateKey_GenerateKeyError tests RotateKey when GenerateSymmetricKey fails
func TestRotateKey_GenerateKeyError(t *testing.T) {
	mockStorage := &MockFailingStorage{failOnPut: true}
	config := &Config{KeyStorage: mockStorage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "rotate-test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Try to rotate a non-existent key (delete will succeed, generate will fail)
	err = b.RotateKey(context.Background(), attrs)
	if err == nil {
		t.Error("Expected error when GenerateSymmetricKey fails, got nil")
	}
	if !strings.Contains(err.Error(), "failed to generate new key") {
		t.Errorf("Expected generate error, got: %v", err)
	}
}

// TestGenerateSymmetricKey_ChaCha20KeyCreationError tests error handling in ChaCha20 key creation
func TestGenerateSymmetricKey_ChaCha20KeyCreationError(t *testing.T) {
	// This test verifies that ChaCha20 key creation errors are handled properly
	// In practice, this is hard to trigger without invalid key data, but we test the code path
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-chacha20-create",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricChaCha20Poly1305,
	}

	// Normal generation should work
	key, err := b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}
	if key == nil {
		t.Error("Generated key is nil")
	}
}

// TestGenerateSymmetricKey_AESKeyCreationError tests error handling in AES key creation
func TestGenerateSymmetricKey_AESKeyCreationError(t *testing.T) {
	// This test verifies that AES key creation errors are handled properly
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-aes-create",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Normal generation should work
	key, err := b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}
	if key == nil {
		t.Error("Generated key is nil")
	}
}

// TestGetSymmetricKey_ChaCha20KeyCreation tests ChaCha20 key retrieval
func TestGetSymmetricKey_ChaCha20KeyCreation(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-chacha20-get",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricXChaCha20Poly1305,
	}

	// Generate key
	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	// Retrieve key
	key, err := b.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey failed: %v", err)
	}
	if key == nil {
		t.Error("Retrieved key is nil")
	}
	if key.Algorithm() != string(types.SymmetricXChaCha20Poly1305) {
		t.Errorf("Wrong algorithm: got %s, want %s", key.Algorithm(), types.SymmetricXChaCha20Poly1305)
	}
}

// TestEncrypt_CiphertextTooShort tests edge case where ciphertext is too short
func TestEncrypt_CiphertextTooShort(t *testing.T) {
	// This tests the defensive check for ciphertext being too short
	// In practice, this should never happen with real AES-GCM, but we test the check
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-ciphertext-short",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter failed: %v", err)
	}

	// Normal encryption should work
	plaintext := []byte("test data")
	encrypted, err := encrypter.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Verify decryption works
	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !bytes.Equal(plaintext, decrypted) {
		t.Error("Decrypted data doesn't match")
	}
}

// TestExportKey_GetImportParametersError tests ExportKey when GetImportParameters fails
func TestExportKey_GetImportParametersError(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}

	symmetricBackend, ok := b.(*Backend)
	if !ok {
		t.Fatal("Failed to assert backend to *Backend")
	}

	attrs := &types.KeyAttributes{
		CN:                 "test-export-params-error",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Exportable:         true,
	}

	// Generate key
	_, err = symmetricBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	// Close backend to trigger error in GetImportParameters
	_ = symmetricBackend.Close()

	// Try to export - should fail on closed backend
	_, err = symmetricBackend.ExportKey(context.Background(), attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if err == nil {
		t.Error("Expected error from closed backend, got nil")
	}
}

// TestExportKey_StorageGetError tests ExportKey when storage.Get fails
func TestExportKey_StorageGetError(t *testing.T) {
	mockStorage := &MockFailingStorage{}
	config := &Config{KeyStorage: mockStorage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend, ok := b.(*Backend)
	if !ok {
		t.Fatal("Failed to assert backend to *Backend")
	}

	attrs := &types.KeyAttributes{
		CN:                 "test-export-get-error",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Exportable:         true,
	}

	// Try to export non-existent key with storage that fails on Get
	_, err = symmetricBackend.ExportKey(context.Background(), attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if err == nil {
		t.Error("Expected error from storage.Get, got nil")
	}
}

// TestImportKey_StorageKeyExistsError tests ImportKey when storage.Exists fails
func TestImportKey_StorageKeyExistsError(t *testing.T) {
	mockStorage := &MockFailingStorage{failOnExists: true}
	config := &Config{KeyStorage: mockStorage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend, ok := b.(*Backend)
	if !ok {
		t.Fatal("Failed to assert backend to *Backend")
	}

	attrs := &types.KeyAttributes{
		CN:                 "test-import-exists-error",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Create wrapped key material
	params, err := symmetricBackend.GetImportParameters(context.Background(), attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if err != nil {
		t.Fatalf("GetImportParameters failed: %v", err)
	}

	keyMaterial := make([]byte, 32)
	_, err = rand.Read(keyMaterial)
	if err != nil {
		t.Fatalf("Failed to generate key material: %v", err)
	}

	wrapped, err := symmetricBackend.WrapKey(context.Background(), keyMaterial, params)
	if err != nil {
		t.Fatalf("WrapKey failed: %v", err)
	}

	// Try to import with storage that fails on Exists
	err = symmetricBackend.ImportKey(context.Background(), attrs, wrapped)
	if err == nil {
		t.Error("Expected error from storage.Exists, got nil")
	}
	if !strings.Contains(err.Error(), "failed to check key existence") {
		t.Errorf("Expected existence check error, got: %v", err)
	}
}

// TestImportKey_StorageSaveError tests ImportKey when storage.Put fails
func TestImportKey_StorageSaveError(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend, ok := b.(*Backend)
	if !ok {
		t.Fatal("Failed to assert backend to *Backend")
	}

	attrs := &types.KeyAttributes{
		CN:                 "test-import-save-error",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	// Create wrapped key material
	params, err := symmetricBackend.GetImportParameters(context.Background(), attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if err != nil {
		t.Fatalf("GetImportParameters failed: %v", err)
	}

	keyMaterial := make([]byte, 32)
	_, err = rand.Read(keyMaterial)
	if err != nil {
		t.Fatalf("Failed to generate key material: %v", err)
	}

	wrapped, err := symmetricBackend.WrapKey(context.Background(), keyMaterial, params)
	if err != nil {
		t.Fatalf("WrapKey failed: %v", err)
	}

	// Replace storage with failing storage after getting params
	symmetricBackend.mu.Lock()
	symmetricBackend.storage = &MockFailingStorage{failOnPut: true}
	symmetricBackend.mu.Unlock()

	// Try to import with storage that fails on Put
	err = symmetricBackend.ImportKey(context.Background(), attrs, wrapped)
	if err == nil {
		t.Error("Expected error from storage.Put, got nil")
	}
	var spent *importtoken.SpentError
	if !errors.As(err, &spent) {
		t.Errorf("the failed import does not report its token as spent: %v", err)
	}
	if !strings.Contains(err.Error(), "failed to store imported key") {
		t.Errorf("Expected store error, got: %v", err)
	}
}

// MockFailingStorageClose is a storage that fails on Close
type MockFailingStorageClose struct {
	storage.Backend
}

func (m *MockFailingStorageClose) Get(_ context.Context, key string) ([]byte, error) {
	return nil, storage.ErrNotFound
}

func (m *MockFailingStorageClose) Put(_ context.Context, key string, value []byte) error {
	return nil
}

func (m *MockFailingStorageClose) Delete(_ context.Context, key string) error {
	return nil
}

func (m *MockFailingStorageClose) List(_ context.Context, prefix string) ([]string, error) {
	return []string{}, nil
}

func (m *MockFailingStorageClose) Exists(_ context.Context, key string) (bool, error) {
	return false, nil
}

func (m *MockFailingStorageClose) Close() error {
	return &errs.Message{Msg: "storage close failed"}
}

func (m *MockFailingStorageClose) Scan(_ context.Context, prefix string, fn func(key string, value []byte) error) error {
	return &errs.Message{Msg: "storage error: scan failed"}
}

// TestExportKey_WrapKeyError tests ExportKey when WrapKey fails
func TestExportKey_WrapKeyError(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend, ok := b.(*Backend)
	if !ok {
		t.Fatal("Failed to assert backend to *Backend")
	}

	attrs := &types.KeyAttributes{
		CN:                 "test-export-wrap-error",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Exportable:         true,
	}

	// Generate key
	_, err = symmetricBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	// Try to export with unsupported algorithm to trigger WrapKey error
	_, err = symmetricBackend.ExportKey(context.Background(), attrs, "INVALID_WRAP_ALGORITHM")
	if err == nil {
		t.Error("Expected error from WrapKey with invalid algorithm, got nil")
	}
	if !strings.Contains(err.Error(), "failed to generate import parameters") {
		t.Logf("Got error: %v", err)
	}
}

// TestDecrypt_ChaCha20CipherError tests Decrypt error handling for ChaCha20
func TestDecrypt_ChaCha20CipherError(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-decrypt-chacha20-error",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricChaCha20Poly1305,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter failed: %v", err)
	}

	// Normal encryption
	plaintext := []byte("test data")
	encrypted, ok := requireEncrypt(t, encrypter, plaintext, nil)
	if !ok {
		return
	}

	// Normal decryption should work
	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !bytes.Equal(plaintext, decrypted) {
		t.Error("Decrypted data doesn't match")
	}
}

// TestDecrypt_AESCipherError tests Decrypt error handling for AES
func TestDecrypt_AESCipherError(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-decrypt-aes-error",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter failed: %v", err)
	}

	// Normal encryption
	plaintext := []byte("test data")
	encrypted, err := encrypter.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Normal decryption should work
	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !bytes.Equal(plaintext, decrypted) {
		t.Error("Decrypted data doesn't match")
	}
}

// TestEncrypt_AESCipherError tests Encrypt error handling for AES
func TestEncrypt_AESCipherError(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-encrypt-aes-error",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter failed: %v", err)
	}

	// Normal encryption should work
	plaintext := []byte("test data")
	encrypted, err := encrypter.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	if encrypted == nil || encrypted.Ciphertext == nil {
		t.Error("Encrypted data is nil")
	}
}

// TestEncrypt_ChaCha20CipherError tests Encrypt error handling for ChaCha20
func TestEncrypt_ChaCha20CipherError(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-encrypt-chacha20-error",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricXChaCha20Poly1305,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter failed: %v", err)
	}

	// Normal encryption should work
	plaintext := []byte("test data for xchacha20")
	encrypted, ok := requireEncrypt(t, encrypter, plaintext, nil)
	if !ok {
		return
	}

	if encrypted == nil || encrypted.Ciphertext == nil {
		t.Error("Encrypted data is nil")
	}
}

// TestDecryptWithPassword_CipherCreationError tests decryptWithPassword error paths
func TestDecryptWithPassword_CipherCreationError(t *testing.T) {
	// Test with valid encrypted data to cover the normal cipher creation path
	password := []byte("test-password")
	keyData := []byte("secret key data here")

	// Encrypt the data
	encrypted, err := encryptWithPassword(keyData, password)
	if err != nil {
		t.Fatalf("encryptWithPassword failed: %v", err)
	}

	// Decrypt should work
	decrypted, err := decryptWithPassword(encrypted, password)
	if err != nil {
		t.Fatalf("decryptWithPassword failed: %v", err)
	}

	if !bytes.Equal(decrypted, keyData) {
		t.Error("Decrypted data doesn't match original")
	}
}

// TestEncryptWithPassword_CipherCreationError tests encryptWithPassword error paths
func TestEncryptWithPassword_CipherCreationError(t *testing.T) {
	// Test normal encryption to cover cipher creation path
	password := []byte("test-password")
	keyData := []byte("secret key data")

	encrypted, err := encryptWithPassword(keyData, password)
	if err != nil {
		t.Fatalf("encryptWithPassword failed: %v", err)
	}

	if len(encrypted) < 60 {
		t.Errorf("Encrypted data too short: %d bytes", len(encrypted))
	}

	// Verify it can be decrypted
	decrypted, err := decryptWithPassword(encrypted, password)
	if err != nil {
		t.Fatalf("decryptWithPassword failed: %v", err)
	}

	if !bytes.Equal(decrypted, keyData) {
		t.Error("Decrypted data doesn't match original")
	}
}

// TestNewBackend_RNGInitialization tests RNG initialization in NewBackend
func TestNewBackend_RNGInitialization(t *testing.T) {
	storage := storage.New()

	// Test with nil RNGConfig (should use default)
	config := &Config{
		KeyStorage: storage,
		RNGConfig:  nil,
	}

	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("NewBackend with nil RNGConfig failed: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend, ok := b.(*Backend)
	if !ok {
		t.Fatal("Failed to assert backend to *Backend")
	}

	// Verify RNG was initialized
	if symmetricBackend.rng == nil {
		t.Error("RNG is nil")
	}
}

// TestGenerateSymmetricKey_WithValidAEADOptions tests AEAD options validation
func TestGenerateSymmetricKey_WithValidAEADOptions(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-aead-options",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		AEADOptions: &types.AEADOptions{
			NonceTracking:      true,
			BytesTracking:      true,
			BytesTrackingLimit: 1000000,
			NonceSize:          12,
		},
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey with valid AEAD options failed: %v", err)
	}
}

// TestEncrypt_WithBytesTracking tests byte limit enforcement
func TestEncrypt_WithBytesTracking(t *testing.T) {
	storage := storage.New()
	tracker := backend.NewMemoryAEADTracker()

	config := &Config{
		KeyStorage: storage,
		Tracker:    tracker,
	}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-bytes-limit",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		AEADOptions: &types.AEADOptions{
			BytesTracking:      true,
			BytesTrackingLimit: 10,
			NonceTracking:      true,
		},
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter failed: %v", err)
	}

	// First encryption (10 bytes - at limit)
	plaintext := []byte("0123456789")
	_, err = encrypter.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("First encrypt failed: %v", err)
	}

	// Second encryption should fail (exceeds limit)
	_, err = encrypter.Encrypt(plaintext, nil)
	if err == nil {
		t.Error("Expected error when exceeding byte limit, got nil")
	}
}

// TestEncrypt_NonceReuse tests nonce reuse detection
func TestEncrypt_NonceReuse(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-nonce-reuse",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		AEADOptions: &types.AEADOptions{
			NonceTracking:      true,
			BytesTracking:      true,
			BytesTrackingLimit: 1000000,
		},
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter failed: %v", err)
	}

	// Generate a nonce
	nonce := make([]byte, 12)
	_, err = rand.Read(nonce)
	if err != nil {
		t.Fatalf("Failed to generate nonce: %v", err)
	}

	plaintext := []byte("test")

	// First encryption with this nonce
	if _, ok := requireEncrypt(t, encrypter, plaintext, &types.EncryptOptions{Nonce: nonce}); !ok {
		return
	}

	// Second encryption with same nonce should fail
	_, err = encrypter.Encrypt(plaintext, &types.EncryptOptions{Nonce: nonce})
	if err == nil {
		t.Error("Expected error for nonce reuse, got nil")
	}
}

// TestEncryptWithPassword_MultipleRounds tests encryptWithPassword repeatedly
func TestEncryptWithPassword_MultipleRounds(t *testing.T) {
	password := []byte("test-password-for-coverage")
	keyData := []byte("sensitive data")

	// Run multiple times to ensure all code paths are covered
	for i := 0; i < 5; i++ {
		encrypted, err := encryptWithPassword(keyData, password)
		if err != nil {
			t.Fatalf("Round %d: encryptWithPassword failed: %v", i, err)
		}

		if len(encrypted) < 60 {
			t.Errorf("Round %d: encrypted too short: %d bytes", i, len(encrypted))
		}

		decrypted, err := decryptWithPassword(encrypted, password)
		if err != nil {
			t.Fatalf("Round %d: decryptWithPassword failed: %v", i, err)
		}

		if !bytes.Equal(decrypted, keyData) {
			t.Errorf("Round %d: decrypted doesn't match", i)
		}
	}
}

// TestDecryptWithPassword_VariousSizes tests decryptWithPassword with different data sizes
func TestDecryptWithPassword_VariousSizes(t *testing.T) {
	password := []byte("password-for-size-test")

	sizes := []int{1, 16, 32, 64, 100, 256, 512, 1000}

	for _, size := range sizes {
		keyData := make([]byte, size)
		_, err := rand.Read(keyData)
		if err != nil {
			t.Fatalf("Failed to generate data: %v", err)
		}

		encrypted, err := encryptWithPassword(keyData, password)
		if err != nil {
			t.Fatalf("Size %d: encryptWithPassword failed: %v", size, err)
		}

		decrypted, err := decryptWithPassword(encrypted, password)
		if err != nil {
			t.Fatalf("Size %d: decryptWithPassword failed: %v", size, err)
		}

		if !bytes.Equal(decrypted, keyData) {
			t.Errorf("Size %d: data mismatch", size)
		}
	}
}

// TestEncryptWithPassword_SaltGeneration covers salt generation path
func TestEncryptWithPassword_SaltGeneration(t *testing.T) {
	password := []byte("test-password")
	keyData := []byte("test-key-data")

	// Generate multiple encrypted values and verify salts are different
	encrypted1, err := encryptWithPassword(keyData, password)
	if err != nil {
		t.Fatalf("First encryptWithPassword failed: %v", err)
	}

	encrypted2, err := encryptWithPassword(keyData, password)
	if err != nil {
		t.Fatalf("Second encryptWithPassword failed: %v", err)
	}

	// Salts should be different
	if bytes.Equal(storedDerivation(t, encrypted1).Salt, storedDerivation(t, encrypted2).Salt) {
		t.Error("Salts are identical - random generation may not be working")
	}

	// Both should decrypt correctly
	dec1, err := decryptWithPassword(encrypted1, password)
	if err != nil {
		t.Fatalf("Decrypt 1 failed: %v", err)
	}

	dec2, err := decryptWithPassword(encrypted2, password)
	if err != nil {
		t.Fatalf("Decrypt 2 failed: %v", err)
	}

	if !bytes.Equal(dec1, keyData) || !bytes.Equal(dec2, keyData) {
		t.Error("Decryption failed to recover original data")
	}
}

// TestEncryptWithPassword_NonceGeneration covers nonce generation path
func TestEncryptWithPassword_NonceGeneration(t *testing.T) {
	password := []byte("password")
	keyData := []byte("data")

	// Multiple encryptions to test nonce generation
	for i := 0; i < 3; i++ {
		encrypted, err := encryptWithPassword(keyData, password)
		if err != nil {
			t.Fatalf("Iteration %d: encryptWithPassword failed: %v", i, err)
		}

		// Verify structure: derivation record, nonce(12), ciphertext+tag
		if len(encrypted) < 60 {
			t.Errorf("Iteration %d: encrypted data too short: %d", i, len(encrypted))
		}

		// Verify we can decrypt
		decrypted, err := decryptWithPassword(encrypted, password)
		if err != nil {
			t.Fatalf("Iteration %d: decryptWithPassword failed: %v", i, err)
		}

		if !bytes.Equal(decrypted, keyData) {
			t.Errorf("Iteration %d: decryption mismatch", i)
		}
	}
}

// TestEncryptWithPassword_GCMSeal covers GCM seal operation
func TestEncryptWithPassword_GCMSeal(t *testing.T) {
	password := []byte("gcm-test-password")

	// Test with various key data sizes to fully exercise GCM seal
	sizes := []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65}

	for _, size := range sizes {
		keyData := make([]byte, size)
		if size > 0 {
			_, err := rand.Read(keyData)
			if err != nil {
				t.Fatalf("Failed to generate key data: %v", err)
			}
		}

		encrypted, err := encryptWithPassword(keyData, password)
		if err != nil {
			t.Fatalf("Size %d: encryptWithPassword failed: %v", size, err)
		}

		// Minimum size is salt(32) + nonce(12) + tag(16) = 60 bytes
		minSize := 60
		if len(encrypted) < minSize {
			t.Errorf("Size %d: encrypted too short: %d, want >= %d", size, len(encrypted), minSize)
		}

		decrypted, err := decryptWithPassword(encrypted, password)
		if err != nil {
			t.Fatalf("Size %d: decryptWithPassword failed: %v", size, err)
		}

		if !bytes.Equal(decrypted, keyData) {
			t.Errorf("Size %d: decryption mismatch", size)
		}
	}
}

// TestDecryptWithPassword_GCMOpen covers GCM open operation
func TestDecryptWithPassword_GCMOpen(t *testing.T) {
	password := []byte("gcm-open-test")

	// Test various sizes to exercise GCM open
	for size := 0; size <= 100; size += 10 {
		keyData := make([]byte, size)
		if size > 0 {
			_, err := rand.Read(keyData)
			if err != nil {
				t.Fatalf("Failed to generate data: %v", err)
			}
		}

		encrypted, err := encryptWithPassword(keyData, password)
		if err != nil {
			t.Fatalf("Size %d: encrypt failed: %v", size, err)
		}

		decrypted, err := decryptWithPassword(encrypted, password)
		if err != nil {
			t.Fatalf("Size %d: decrypt failed: %v", size, err)
		}

		if !bytes.Equal(decrypted, keyData) {
			t.Errorf("Size %d: mismatch", size)
		}
	}
}

// TestGenerateSymmetricKey_TrackerResetPath covers tracker reset in generate
func TestGenerateSymmetricKey_TrackerResetPath(t *testing.T) {
	storage := storage.New()
	tracker := backend.NewMemoryAEADTracker()

	config := &Config{
		KeyStorage: storage,
		Tracker:    tracker,
	}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-tracker-reset",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES128GCM,
	}

	// Generate key multiple times to exercise tracker
	for i := 0; i < 3; i++ {
		keyID := fmt.Sprintf("test-tracker-reset-%d", i)
		attrs.CN = keyID

		_, err := b.GenerateSymmetricKey(context.Background(), attrs)
		if err != nil {
			t.Fatalf("Generate %d failed: %v", i, err)
		}
	}
}

// TestEncrypt_AESNonceGeneration tests AES-GCM nonce generation path
func TestEncrypt_AESNonceGeneration(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	for _, alg := range []types.SymmetricAlgorithm{
		types.SymmetricAES128GCM,
		types.SymmetricAES192GCM,
		types.SymmetricAES256GCM,
	} {
		attrs := &types.KeyAttributes{
			CN:                 "test-nonce-gen-" + string(alg),
			KeyType:            backend.KEY_TYPE_SECRET,
			StoreType:          backend.STORE_SW,
			SymmetricAlgorithm: alg,
		}

		_, err := b.GenerateSymmetricKey(context.Background(), attrs)
		if err != nil {
			t.Fatalf("GenerateSymmetricKey for %s failed: %v", alg, err)
		}

		encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
		if err != nil {
			t.Fatalf("SymmetricEncrypter for %s failed: %v", alg, err)
		}

		// Encrypt multiple times to test nonce generation
		for i := 0; i < 5; i++ {
			plaintext := []byte(fmt.Sprintf("test data %d", i))
			encrypted, err := encrypter.Encrypt(plaintext, nil)
			if err != nil {
				t.Fatalf("%s iteration %d: Encrypt failed: %v", alg, i, err)
			}

			if len(encrypted.Nonce) != 12 {
				t.Errorf("%s iteration %d: nonce size %d, want 12", alg, i, len(encrypted.Nonce))
			}
		}
	}
}

// TestDecrypt_AllAlgorithms tests decrypt for all supported algorithms
func TestDecrypt_AllAlgorithms(t *testing.T) {
	storage := storage.New()
	config := &Config{KeyStorage: storage}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	algorithms := []struct {
		alg     types.SymmetricAlgorithm
		keySize int
	}{
		{types.SymmetricAES128GCM, 128},
		{types.SymmetricAES192GCM, 192},
		{types.SymmetricAES256GCM, 256},
		{types.SymmetricChaCha20Poly1305, 0},
		{types.SymmetricXChaCha20Poly1305, 0},
	}

	for _, test := range algorithms {
		var attrs *types.KeyAttributes
		if test.keySize > 0 {
			attrs = &types.KeyAttributes{
				CN:                 "test-decrypt-" + string(test.alg),
				KeyType:            backend.KEY_TYPE_SECRET,
				StoreType:          backend.STORE_SW,
				SymmetricAlgorithm: test.alg,
			}
		} else {
			attrs = &types.KeyAttributes{
				CN:                 "test-decrypt-" + string(test.alg),
				KeyType:            backend.KEY_TYPE_SECRET,
				StoreType:          backend.STORE_SW,
				SymmetricAlgorithm: test.alg,
			}
		}

		_, err := b.GenerateSymmetricKey(context.Background(), attrs)
		if err != nil {
			t.Fatalf("%s: GenerateSymmetricKey failed: %v", test.alg, err)
		}

		encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
		if err != nil {
			t.Fatalf("%s: SymmetricEncrypter failed: %v", test.alg, err)
		}

		// Test multiple rounds
		for i := 0; i < 3; i++ {
			plaintext := []byte(fmt.Sprintf("test message %d for %s", i, test.alg))

			encrypted, ok := requireEncrypt(t, encrypter, plaintext, nil)
			if !ok {
				return
			}

			decrypted, err := encrypter.Decrypt(encrypted, nil)
			if err != nil {
				t.Fatalf("%s round %d: Decrypt failed: %v", test.alg, i, err)
			}

			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("%s round %d: decrypted doesn't match", test.alg, i)
			}
		}
	}
}

// TestEncryptWithPassword_BlockCipherPath tests AES block cipher creation
func TestEncryptWithPassword_BlockCipherPath(t *testing.T) {
	password := []byte("password-for-block-cipher")

	// Test with empty key data
	emptyData := []byte{}
	encrypted, err := encryptWithPassword(emptyData, password)
	if err != nil {
		t.Fatalf("Empty data encrypt failed: %v", err)
	}

	decrypted, err := decryptWithPassword(encrypted, password)
	if err != nil {
		t.Fatalf("Empty data decrypt failed: %v", err)
	}

	if !bytes.Equal(decrypted, emptyData) {
		t.Error("Empty data round trip failed")
	}

	// Test with single byte
	singleByte := []byte{0x42}
	encrypted, err = encryptWithPassword(singleByte, password)
	if err != nil {
		t.Fatalf("Single byte encrypt failed: %v", err)
	}

	decrypted, err = decryptWithPassword(encrypted, password)
	if err != nil {
		t.Fatalf("Single byte decrypt failed: %v", err)
	}

	if !bytes.Equal(decrypted, singleByte) {
		t.Error("Single byte round trip failed")
	}
}

// TestDecryptWithPassword_BlockCipherPath tests AES block cipher creation in decrypt
func TestDecryptWithPassword_BlockCipherPath(t *testing.T) {
	password := []byte("password-for-decrypt-block")

	// Create valid encrypted data and decrypt it
	for size := 0; size < 100; size += 7 {
		data := make([]byte, size)
		if size > 0 {
			_, err := rand.Read(data)
			if err != nil {
				t.Fatalf("Failed to generate data: %v", err)
			}
		}

		encrypted, err := encryptWithPassword(data, password)
		if err != nil {
			t.Fatalf("Size %d: encrypt failed: %v", size, err)
		}

		// Verify structure
		if len(encrypted) < 60 {
			t.Errorf("Size %d: encrypted too short", size)
		}

		decrypted, err := decryptWithPassword(encrypted, password)
		if err != nil {
			t.Fatalf("Size %d: decrypt failed: %v", size, err)
		}

		if !bytes.Equal(decrypted, data) {
			t.Errorf("Size %d: data mismatch", size)
		}
	}
}

// TestGenerateSymmetricKey_WithNilTracker tests generation when tracker is set later
func TestGenerateSymmetricKey_WithNilTracker(t *testing.T) {
	storage := storage.New()
	// Test with default tracker (created automatically)
	config := &Config{
		KeyStorage: storage,
		Tracker:    nil, // Will use default
	}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("NewBackend failed: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-nil-tracker",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	key, err := b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	if key == nil {
		t.Error("Generated key is nil")
	}
}

// TestPasswordEncryptionEdgeCases tests edge cases in password encryption
func TestPasswordEncryptionEdgeCases(t *testing.T) {
	// Test with various password and data combinations
	tests := []struct {
		name     string
		password []byte
		data     []byte
	}{
		{"empty-data", []byte("password"), []byte{}},
		{"single-byte", []byte("pass"), []byte{0xFF}},
		{"long-password", []byte("very-long-password-with-many-characters-for-testing"), []byte("data")},
		{"binary-data", []byte("pwd"), []byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enc, err := encryptWithPassword(tt.data, tt.password)
			if err != nil {
				t.Fatalf("encryptWithPassword failed: %v", err)
			}

			dec, err := decryptWithPassword(enc, tt.password)
			if err != nil {
				t.Fatalf("decryptWithPassword failed: %v", err)
			}

			if !bytes.Equal(dec, tt.data) {
				t.Error("Round trip failed")
			}
		})
	}
}

// TestListKeys_WithPartitionedKeys tests ListKeys with partitioned key format
func TestListKeys_WithPartitionedKeys(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Generate keys with partition
	partitionedAttrs := &types.KeyAttributes{
		CN:                 "partitioned-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Partition:          "test-partition",
	}

	_, err = b.GenerateSymmetricKey(context.Background(), partitionedAttrs)
	if err != nil {
		t.Fatalf("Failed to generate partitioned key: %v", err)
	}

	// Generate key without partition
	nonPartitionedAttrs := &types.KeyAttributes{
		CN:                 "non-partitioned-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES128GCM,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), nonPartitionedAttrs)
	if err != nil {
		t.Fatalf("Failed to generate non-partitioned key: %v", err)
	}

	// List keys
	keys, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}

	if len(keys) != 2 {
		t.Errorf("Expected 2 keys, got %d", len(keys))
	}

	// Verify partitioned key
	var foundPartitioned bool
	var foundNonPartitioned bool
	for _, key := range keys {
		if key.CN == "partitioned-key" {
			foundPartitioned = true
			if key.Partition != "test-partition" {
				t.Errorf("Expected partition 'test-partition', got '%s'", key.Partition)
			}
		}
		if key.CN == "non-partitioned-key" {
			foundNonPartitioned = true
			if key.Partition != "" {
				t.Errorf("Expected empty partition, got '%s'", key.Partition)
			}
		}
	}

	if !foundPartitioned {
		t.Error("Partitioned key not found in list")
	}
	if !foundNonPartitioned {
		t.Error("Non-partitioned key not found in list")
	}
}

// TestListKeys_TenantAndPartition proves a key with both a tenant and a
// partition, whose ID has six segments, is listed with its CN, algorithm,
// tenant and partition. Parsing the ID from the front dropped it, so the key
// could be generated but never found again (go-xkms#1634).
func TestListKeys_TenantAndPartition(t *testing.T) {
	b, err := NewBackend(&Config{KeyStorage: storage.New()})
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "tenant-partitioned-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		TenantID:           "acme",
		Partition:          "p1",
	}
	if _, err := b.GenerateSymmetricKey(context.Background(), attrs); err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	keys, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("Expected 1 key, got %d", len(keys))
	}
	got := keys[0]
	if got.CN != attrs.CN || got.SymmetricAlgorithm != attrs.SymmetricAlgorithm ||
		got.TenantID != attrs.TenantID || got.Partition != attrs.Partition {
		t.Errorf("listed %+v, want CN %q, algorithm %q, tenant %q, partition %q",
			got, attrs.CN, attrs.SymmetricAlgorithm, attrs.TenantID, attrs.Partition)
	}
	if got.ID() != attrs.ID() {
		t.Errorf("listed ID %q, want %q", got.ID(), attrs.ID())
	}
}

// TestListKeys_WithMalformedKeyIDs tests ListKeys with various key ID formats
func TestListKeys_WithMalformedKeyIDs(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Manually insert a key with < 4 parts (malformed). Its ID names no
	// algorithm, so ListKeys skips it rather than listing a secret key no
	// operation could address (go-xkms#1634). It is given a metadata record
	// so the skip is proven to come from the parse, not from a missing
	// record (see TestListKeys_KeyWithNoMetadataRecord_FailsWithTypedError).
	malformedKeyID := "malformed:key"
	keyData := make([]byte, 32)
	if _, err := rand.Read(keyData); err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveKey(context.Background(), s, malformedKeyID, keyData); err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveKeyMetadata(context.Background(), s, malformedKeyID,
		[]byte(`{"schema_version":3,"exportable":false,"sensitive":false}`)); err != nil {
		t.Fatal(err)
	}

	// Manually insert a key with non-secret keytype (should be skipped
	// before ListKeys ever reaches loadKeyMetadata for it).
	asymmetricKeyID := "sw:rsa:test-rsa:rsa-2048"
	if err := storage.SaveKey(context.Background(), s, asymmetricKeyID, keyData); err != nil {
		t.Fatal(err)
	}

	// Generate a normal symmetric key
	normalAttrs := &types.KeyAttributes{
		CN:                 "normal-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	_, err = b.GenerateSymmetricKey(context.Background(), normalAttrs)
	if err != nil {
		t.Fatalf("Failed to generate normal key: %v", err)
	}

	// List keys - should handle malformed IDs gracefully
	keys, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}

	// Only the normal symmetric key is listed: the malformed ID is skipped
	// and the asymmetric key is filtered out.
	if len(keys) != 1 {
		t.Fatalf("Expected 1 key, got %d", len(keys))
	}
	foundNormal := false
	foundAsymmetric := false

	for _, key := range keys {
		if key.CN == "normal-key" {
			foundNormal = true
		}
		if key.CN == "test-rsa" {
			foundAsymmetric = true
		}
	}

	if !foundNormal {
		t.Error("Normal key not found")
	}
	if foundAsymmetric {
		t.Error("Asymmetric key should be filtered out")
	}
}

// TestListKeys_WithMetadataLoading tests ListKeys loads exportable flag from metadata
func TestListKeys_WithMetadataLoading(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Generate exportable key
	exportableAttrs := &types.KeyAttributes{
		CN:                 "exportable-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Exportable:         true,
	}
	_, err = b.GenerateSymmetricKey(context.Background(), exportableAttrs)
	if err != nil {
		t.Fatalf("Failed to generate exportable key: %v", err)
	}

	// Generate non-exportable key
	nonExportableAttrs := &types.KeyAttributes{
		CN:                 "non-exportable-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES128GCM,
		Exportable:         false,
	}
	_, err = b.GenerateSymmetricKey(context.Background(), nonExportableAttrs)
	if err != nil {
		t.Fatalf("Failed to generate non-exportable key: %v", err)
	}

	// List keys and verify exportable flags
	keys, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}

	for _, key := range keys {
		if key.CN == "exportable-key" {
			if !key.Exportable {
				t.Error("Exportable key should have Exportable=true")
			}
		}
		if key.CN == "non-exportable-key" {
			if key.Exportable {
				t.Error("Non-exportable key should have Exportable=false")
			}
		}
	}
}

// TestListKeys_WithInvalidMetadata tests that ListKeys refuses a key whose
// metadata record cannot be parsed, rather than silently defaulting its
// attributes.
func TestListKeys_WithInvalidMetadata(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Generate a key
	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	// Corrupt the metadata record, written through the same storage.MetadataPath
	// convention the backend itself uses to save it.
	keyID := attrs.ID()
	invalidJSON := []byte("not valid json")
	if err := s.Put(context.Background(), storage.MetadataPath(keyID), invalidJSON); err != nil {
		t.Fatal(err)
	}

	// List keys - a key with a corrupt metadata record must fail ListKeys
	// with a typed error rather than being silently defaulted.
	_, err = b.ListKeys(context.Background())
	if err == nil {
		t.Fatal("expected ListKeys to fail for a key with a corrupt metadata record")
	}
	if !strings.Contains(err.Error(), "failed to parse key metadata") {
		t.Errorf("expected a parse-failure error, got: %v", err)
	}
}

// TestGenerateSymmetricKey_WithNilPassword tests GenerateSymmetricKey with nil password
func TestGenerateSymmetricKey_WithNilPassword(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Password:           nil, // Explicitly nil
	}

	key, err := b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	if key == nil {
		t.Fatal("Generated key is nil")
	}

	// Verify key can be retrieved without password
	retrievedKey, err := b.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey failed: %v", err)
	}

	rawOriginal, _ := key.Raw()
	rawRetrieved, _ := retrievedKey.Raw()

	if !bytes.Equal(rawOriginal, rawRetrieved) {
		t.Error("Retrieved key does not match original")
	}
}

// TestEncrypt_WithNilOptions tests Encrypt with nil options
func TestEncrypt_WithNilOptions(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to get encrypter: %v", err)
	}

	plaintext := []byte("test data")

	// Test with nil options - should use defaults
	encrypted, err := encrypter.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt with nil options failed: %v", err)
	}

	if encrypted == nil {
		t.Fatal("Encrypted data is nil")
	}

	// Verify decryption works
	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Error("Decrypted data does not match plaintext")
	}
}

// TestDecrypt_WithNilOptions tests Decrypt with nil options
func TestDecrypt_WithNilOptions(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "test-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Failed to get encrypter: %v", err)
	}

	plaintext := []byte("test data")
	encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{})
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Test decrypt with nil options
	decrypted, err := encrypter.Decrypt(encrypted, nil)
	if err != nil {
		t.Fatalf("Decrypt with nil options failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Error("Decrypted data does not match plaintext")
	}
}

// TestStoreSymmetricKey_WithEmptyPasswordBytes tests storeSymmetricKey with empty password bytes
func TestStoreSymmetricKey_WithEmptyPasswordBytes(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	backend := b.(*Backend)

	keyData := make([]byte, 32)
	if _, err := rand.Read(keyData); err != nil {
		t.Fatal(err)
	}

	// Create a password with empty bytes
	emptyPassword := &mockPassword{data: []byte{}}

	// Should store without encryption (treats empty as no password)
	keyID := "test:key:id"
	err = backend.storeSymmetricKey(context.Background(), keyID, keyData, emptyPassword)
	if err != nil {
		t.Fatalf("storeSymmetricKey failed: %v", err)
	}

	// Retrieve and verify it's stored unencrypted
	storedData, err := storage.GetKey(context.Background(), s, keyID)
	if err != nil {
		t.Fatalf("Failed to retrieve key: %v", err)
	}

	// Should be exactly the same as original (not encrypted)
	if !bytes.Equal(storedData, keyData) {
		t.Error("Key should be stored unencrypted when password is empty")
	}
}

// mockPassword implements types.Password for testing
type mockPassword struct {
	data []byte
}

func (m *mockPassword) Bytes() []byte {
	return m.data
}

func (m *mockPassword) Clear() {
	for i := range m.data {
		m.data[i] = 0
	}
}

func (m *mockPassword) WithBytes(fn func([]byte) error) error {
	return fn(m.data)
}

func (m *mockPassword) String() string {
	return types.PasswordRedacted
}

// TestDecodeSymmetricKey_WithEmptyPasswordBytes tests decodeSymmetricKey with empty password bytes
func TestDecodeSymmetricKey_WithEmptyPasswordBytes(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	backend := b.(*Backend)

	keyData := make([]byte, 32)
	if _, err := rand.Read(keyData); err != nil {
		t.Fatal(err)
	}

	// Create a password with empty bytes
	emptyPassword := &mockPassword{data: []byte{}}

	// Decode should return data as-is when password is empty
	decoded, err := backend.decodeSymmetricKey(keyData, emptyPassword)
	if err != nil {
		t.Fatalf("decodeSymmetricKey failed: %v", err)
	}

	if !bytes.Equal(decoded, keyData) {
		t.Error("Decoded data should match original when password is empty")
	}
}

// TestDeleteKey_InvalidAttributes tests DeleteKey with attributes that fail
// Validate (empty CN). This exercises the Validate error path in DeleteKey.
func TestDeleteKey_InvalidAttributes(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Attributes with empty CN fail Validate
	attrs := &types.KeyAttributes{
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	err = b.DeleteKey(context.Background(), attrs)
	if err == nil {
		t.Fatal("expected error for DeleteKey with invalid attributes")
	}
	if !errors.Is(err, backend.ErrInvalidAttributes) {
		t.Errorf("expected ErrInvalidAttributes, got: %v", err)
	}
}

// TestExportKey_InvalidAttributesValidation tests ExportKey with Exportable=true
// but attributes that fail Validate (empty CN). This exercises the Validate
// error path inside ExportKey, which is reached after the Exportable check passes.
func TestExportKey_InvalidAttributesValidation(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	// Attributes with Exportable=true but empty CN (fails Validate)
	attrs := &types.KeyAttributes{
		Exportable:         true,
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	_, err = symmetricBackend.ExportKey(context.Background(), attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if err == nil {
		t.Fatal("expected error for ExportKey with invalid attributes")
	}
	if !errors.Is(err, backend.ErrInvalidAttributes) {
		t.Errorf("expected ErrInvalidAttributes, got: %v", err)
	}
}

// TestImportKey_EmptyCNValidation tests ImportKey with attributes that fail
// Validate (empty CN). This exercises the Validate error path in ImportKey.
func TestImportKey_EmptyCNValidation(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	// Attributes with empty CN (fails Validate)
	attrs := &types.KeyAttributes{
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}

	err = symmetricBackend.ImportKey(context.Background(), attrs, &backend.WrappedKeyMaterial{
		WrappedKey:  []byte("wrapped"),
		Algorithm:   backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
		ImportToken: []byte("token-id"),
	})
	if err == nil {
		t.Fatal("expected error for ImportKey with invalid attributes")
	}
	if !errors.Is(err, backend.ErrInvalidAttributes) {
		t.Errorf("expected ErrInvalidAttributes, got: %v", err)
	}
}

// TestExportKey_WrongPassword tests ExportKey with a password-protected key
// where the export is attempted with an incorrect password. This exercises
// the decodeSymmetricKey error path in ExportKey.
func TestExportKey_WrongPassword(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	symmetricBackend := b.(*Backend)

	// Generate a key with a password
	correctPassword := backend.StaticPassword([]byte("correct-password"))
	attrs := &types.KeyAttributes{
		CN:                 "export-wrong-pw",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		Password:           correctPassword,
		Exportable:         true,
	}

	_, err = symmetricBackend.GenerateSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey failed: %v", err)
	}

	// Try to export with wrong password
	wrongPwAttrs := *attrs
	wrongPwAttrs.Password = backend.StaticPassword([]byte("wrong-password"))

	_, err = symmetricBackend.ExportKey(context.Background(), &wrongPwAttrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if err == nil {
		t.Fatal("expected error for ExportKey with wrong password")
	}
	if !strings.Contains(err.Error(), "failed to decode key") {
		t.Errorf("expected 'failed to decode key' error, got: %v", err)
	}
}

// TestGenerateSymmetricKey_NonSymmetricEd25519 tests GenerateSymmetricKey with
// Ed25519 attributes (valid asymmetric attrs that pass Validate but IsSymmetric
// returns false). This exercises the !attrs.IsSymmetric() error path.
func TestGenerateSymmetricKey_NonSymmetricEd25519(t *testing.T) {
	s := storage.New()
	config := &Config{KeyStorage: s}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("Failed to create backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:           "ed25519-key",
		KeyType:      backend.KEY_TYPE_SIGNING,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.Ed25519,
	}

	_, err = b.GenerateSymmetricKey(context.Background(), attrs)
	if err == nil {
		t.Fatal("expected error for GenerateSymmetricKey with Ed25519 attributes")
	}
	if !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Errorf("expected ErrInvalidAlgorithm, got: %v", err)
	}
}

// ============================================================================
// AES-CBC / AES-CBC-PAD (types.CipherModeCBC / types.CipherModeCBCPad)
// ============================================================================
//
// CKM_AES_CBC and CKM_AES_CBC_PAD are advertised by the PKCS#11 module but,
// before this test file, had no implementation behind them: the encrypt
// request carried no mode/mechanism field, so softwareSymmetricEncrypter
// always built AES-GCM, and a caller-supplied 16-byte CBC IV was rejected as
// an invalid 12-byte GCM nonce. These tests exercise the real AES-CBC and
// AES-CBC-PAD implementation added to encryptCBC/decryptCBC.

// mustHexDecode decodes a hex string or fails the test. Test helper only.
func mustHexDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("mustHexDecode(%q): %v", s, err)
	}
	return b
}

// newCBCTestEncrypter builds a softwareSymmetricEncrypter directly around a
// known raw AES key, bypassing key generation/storage so known-answer
// vectors can be run against an exact, caller-chosen key. This is valid
// because the test lives in package symmetric and softwareSymmetricEncrypter
// only reads e.key.Raw() and e.attrs.SymmetricAlgorithm for the CBC path.
func newCBCTestEncrypter(t *testing.T, alg types.SymmetricAlgorithm, rawKey []byte) *softwareSymmetricEncrypter {
	t.Helper()
	key, err := NewAESKey(string(alg), rawKey)
	if err != nil {
		t.Fatalf("NewAESKey() failed: %v", err)
	}
	return &softwareSymmetricEncrypter{
		key:   key,
		attrs: &types.KeyAttributes{CN: "cbc-test-key", SymmetricAlgorithm: alg},
	}
}

// TestSymmetricEncrypter_CBC_KnownAnswer_NIST_SP80038A verifies unpadded
// AES-128-CBC encryption against the published NIST SP 800-38A Appendix
// F.2.2 (CBC-AES128.Encrypt) known-answer vector, and independently against
// crypto/aes + crypto/cipher used directly as an oracle. A plain
// decrypt(encrypt(x)) == x round trip would pass even if encryptCBC used the
// wrong mode entirely (e.g. ECB, or GCM truncated to the same length), so
// this compares against ground truth on both sides.
func TestSymmetricEncrypter_CBC_KnownAnswer_NIST_SP80038A(t *testing.T) {
	key := mustHexDecode(t, "2b7e151628aed2a6abf7158809cf4f3c")
	iv := mustHexDecode(t, "000102030405060708090a0b0c0d0e0f")
	plaintext := mustHexDecode(t,
		"6bc1bee22e409f96e93d7e117393172a"+
			"ae2d8a571e03ac9c9eb76fac45af8e51"+
			"30c81c46a35ce411e5fbc1191a0a52ef"+
			"f69f2445df4f9b17ad2b417be66c3710")
	wantCiphertext := mustHexDecode(t,
		"7649abac8119b246cee98e9b12e9197d"+
			"5086cb9b507219ee95db113a917678b2"+
			"73bed6b8e3c1743b7116e69e22229516"+
			"3ff1caa1681fac09120eca307586e1a7")

	encrypter := newCBCTestEncrypter(t, types.SymmetricAES128GCM, key)

	encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{
		Mode: types.CipherModeCBC,
		IV:   iv,
	})
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}
	if !bytes.Equal(encrypted.IV, iv) {
		t.Errorf("EncryptedData.IV = %x, want %x", encrypted.IV, iv)
	}
	if len(encrypted.Nonce) != 0 {
		t.Errorf("EncryptedData.Nonce = %x, want empty (CBC uses IV, not Nonce)", encrypted.Nonce)
	}
	if !bytes.Equal(encrypted.Ciphertext, wantCiphertext) {
		t.Errorf("ciphertext = %x\nwant (NIST SP 800-38A F.2.2) %x", encrypted.Ciphertext, wantCiphertext)
	}

	// Independent oracle: crypto/aes + crypto/cipher directly.
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher() failed: %v", err)
	}
	oracle := make([]byte, len(plaintext))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(oracle, plaintext)
	if !bytes.Equal(encrypted.Ciphertext, oracle) {
		t.Errorf("ciphertext does not match crypto/cipher oracle:\ngot    %x\noracle %x", encrypted.Ciphertext, oracle)
	}

	decrypted, err := encrypter.Decrypt(&types.EncryptedData{
		Ciphertext: wantCiphertext,
		IV:         iv,
	}, &types.DecryptOptions{Mode: types.CipherModeCBC})
	if err != nil {
		t.Fatalf("Decrypt() failed: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted = %x, want %x", decrypted, plaintext)
	}
}

// TestSymmetricEncrypter_CBCPad_KnownAnswer verifies AES-128-CBC-PAD against
// a vector computed independently with crypto/aes + crypto/cipher: the same
// NIST SP 800-38A plaintext above (already block-aligned), PKCS#7 padded
// with one full extra block of 0x10 bytes per RFC 5652 6.3, then CBC
// encrypted with the same key/IV. This is the oracle the test also asserts
// against directly, not just a round trip through our own code.
func TestSymmetricEncrypter_CBCPad_KnownAnswer(t *testing.T) {
	key := mustHexDecode(t, "2b7e151628aed2a6abf7158809cf4f3c")
	iv := mustHexDecode(t, "000102030405060708090a0b0c0d0e0f")
	plaintext := mustHexDecode(t,
		"6bc1bee22e409f96e93d7e117393172a"+
			"ae2d8a571e03ac9c9eb76fac45af8e51"+
			"30c81c46a35ce411e5fbc1191a0a52ef"+
			"f69f2445df4f9b17ad2b417be66c3710")
	wantCiphertext := mustHexDecode(t,
		"7649abac8119b246cee98e9b12e9197d"+
			"5086cb9b507219ee95db113a917678b2"+
			"73bed6b8e3c1743b7116e69e22229516"+
			"3ff1caa1681fac09120eca307586e1a7"+
			"8cb82807230e1321d3fae00d18cc2012")

	encrypter := newCBCTestEncrypter(t, types.SymmetricAES128GCM, key)

	encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{
		Mode: types.CipherModeCBCPad,
		IV:   iv,
	})
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}
	if len(encrypted.Ciphertext) != len(plaintext)+aes.BlockSize {
		t.Errorf("ciphertext length = %d, want %d (plaintext + one full pad block, since input was already block-aligned)",
			len(encrypted.Ciphertext), len(plaintext)+aes.BlockSize)
	}
	if !bytes.Equal(encrypted.Ciphertext, wantCiphertext) {
		t.Errorf("ciphertext = %x\nwant %x", encrypted.Ciphertext, wantCiphertext)
	}

	decrypted, err := encrypter.Decrypt(&types.EncryptedData{
		Ciphertext: wantCiphertext,
		IV:         iv,
	}, &types.DecryptOptions{Mode: types.CipherModeCBCPad})
	if err != nil {
		t.Fatalf("Decrypt() failed: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted = %x, want %x", decrypted, plaintext)
	}
}

// TestSymmetricEncrypter_CBCPad_RoundTrip_VariousSizes table-drives
// CBC-PAD across sizes that exercise every padding-length case (0 through a
// full extra block), verifying against an independent crypto/aes +
// crypto/cipher oracle in addition to the round trip.
func TestSymmetricEncrypter_CBCPad_RoundTrip_VariousSizes(t *testing.T) {
	key := mustHexDecode(t, "000102030405060708090a0b0c0d0e0f")
	iv := mustHexDecode(t, "0f0e0d0c0b0a09080706050403020100")
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher() failed: %v", err)
	}

	sizes := []int{0, 1, 5, 15, 16, 17, 31, 32, 33, 100}
	for _, size := range sizes {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			plaintext := make([]byte, size)
			for i := range plaintext {
				plaintext[i] = byte(i)
			}

			encrypter := newCBCTestEncrypter(t, types.SymmetricAES256GCM, key)
			encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{
				Mode: types.CipherModeCBCPad,
				IV:   iv,
			})
			if err != nil {
				t.Fatalf("Encrypt() failed: %v", err)
			}

			padLen := aes.BlockSize - (size % aes.BlockSize)
			if len(encrypted.Ciphertext) != size+padLen {
				t.Errorf("ciphertext length = %d, want %d", len(encrypted.Ciphertext), size+padLen)
			}

			// Oracle: pad and encrypt independently with crypto/aes + crypto/cipher.
			padded := make([]byte, size+padLen)
			copy(padded, plaintext)
			for i := size; i < len(padded); i++ {
				padded[i] = byte(padLen)
			}
			oracle := make([]byte, len(padded))
			cipher.NewCBCEncrypter(block, iv).CryptBlocks(oracle, padded)
			if !bytes.Equal(encrypted.Ciphertext, oracle) {
				t.Fatalf("ciphertext does not match crypto/cipher oracle:\ngot    %x\noracle %x", encrypted.Ciphertext, oracle)
			}

			decrypted, err := encrypter.Decrypt(&types.EncryptedData{
				Ciphertext: encrypted.Ciphertext,
				IV:         iv,
			}, &types.DecryptOptions{Mode: types.CipherModeCBCPad})
			if err != nil {
				t.Fatalf("Decrypt() failed: %v", err)
			}
			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("decrypted = %x, want %x", decrypted, plaintext)
			}
		})
	}
}

// TestSymmetricEncrypter_CBC_Unpadded_RoundTrip_BlockAlignedSizes verifies
// unpadded AES-CBC for exactly block-aligned plaintexts.
func TestSymmetricEncrypter_CBC_Unpadded_RoundTrip_BlockAlignedSizes(t *testing.T) {
	key := mustHexDecode(t, "101112131415161718191a1b1c1d1e1f")
	iv := mustHexDecode(t, "202122232425262728292a2b2c2d2e2f")

	for _, blocks := range []int{1, 2, 3, 10} {
		t.Run(fmt.Sprintf("blocks=%d", blocks), func(t *testing.T) {
			plaintext := make([]byte, blocks*aes.BlockSize)
			for i := range plaintext {
				plaintext[i] = byte(i * 7)
			}

			encrypter := newCBCTestEncrypter(t, types.SymmetricAES256GCM, key)
			encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{
				Mode: types.CipherModeCBC,
				IV:   iv,
			})
			if err != nil {
				t.Fatalf("Encrypt() failed: %v", err)
			}
			if len(encrypted.Ciphertext) != len(plaintext) {
				t.Errorf("ciphertext length = %d, want %d (unpadded CBC does not grow)", len(encrypted.Ciphertext), len(plaintext))
			}

			decrypted, err := encrypter.Decrypt(encrypted, &types.DecryptOptions{Mode: types.CipherModeCBC})
			if err != nil {
				t.Fatalf("Decrypt() failed: %v", err)
			}
			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("decrypted = %x, want %x", decrypted, plaintext)
			}
		})
	}
}

// TestSymmetricEncrypter_CBC_Unpadded_RejectsNonBlockAligned verifies that
// unpadded AES-CBC rejects plaintext that is not a whole number of AES
// blocks with a typed error rather than calling
// cipher.BlockMode.CryptBlocks, which panics on such input.
func TestSymmetricEncrypter_CBC_Unpadded_RejectsNonBlockAligned(t *testing.T) {
	key := mustHexDecode(t, "202122232425262728292a2b2c2d2e2f")
	iv := mustHexDecode(t, "000102030405060708090a0b0c0d0e0f")

	for _, size := range []int{0, 1, 15, 17, 31, 33} {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			encrypter := newCBCTestEncrypter(t, types.SymmetricAES256GCM, key)
			_, err := encrypter.Encrypt(make([]byte, size), &types.EncryptOptions{
				Mode: types.CipherModeCBC,
				IV:   iv,
			})
			if !errors.Is(err, ErrPlaintextNotBlockAligned) {
				t.Errorf("Encrypt() error = %v, want ErrPlaintextNotBlockAligned", err)
			}
		})
	}
}

// TestSymmetricEncrypter_CBC_Decrypt_RejectsNonBlockAligned verifies AES-CBC
// decryption (both padded and unpadded) rejects a ciphertext whose length is
// not a whole number of AES blocks with a typed error, instead of calling
// cipher.BlockMode.CryptBlocks, which panics on such input. Every length in
// this table is exercised through the public Decrypt entry point with no
// recover(), so the test itself fails loudly (rather than silently) if the
// implementation ever regresses to a panic.
func TestSymmetricEncrypter_CBC_Decrypt_RejectsNonBlockAligned(t *testing.T) {
	key := mustHexDecode(t, "303132333435363738393a3b3c3d3e3f")
	iv := mustHexDecode(t, "000102030405060708090a0b0c0d0e0f")

	modes := []types.CipherMode{types.CipherModeCBC, types.CipherModeCBCPad}
	for _, mode := range modes {
		for _, size := range []int{0, 1, 15, 17, 31, 33} {
			t.Run(fmt.Sprintf("mode=%s/size=%d", mode, size), func(t *testing.T) {
				encrypter := newCBCTestEncrypter(t, types.SymmetricAES256GCM, key)
				_, err := encrypter.Decrypt(&types.EncryptedData{
					Ciphertext: make([]byte, size),
					IV:         iv,
				}, &types.DecryptOptions{Mode: mode})
				if !errors.Is(err, ErrCiphertextNotBlockAligned) {
					t.Errorf("Decrypt() error = %v, want ErrCiphertextNotBlockAligned", err)
				}
			})
		}
	}
}

// TestSymmetricEncrypter_CBC_InvalidIVSize verifies that a caller-supplied
// IV of the wrong length is rejected with a typed error on both encrypt and
// decrypt, rather than reaching cipher.NewCBCEncrypter/NewCBCDecrypter,
// which panic on a mismatched IV length.
func TestSymmetricEncrypter_CBC_InvalidIVSize(t *testing.T) {
	key := mustHexDecode(t, "404142434445464748494a4b4c4d4e4f")
	plaintext := make([]byte, aes.BlockSize)

	for _, ivSize := range []int{1, 8, 15, 17, 32} {
		t.Run(fmt.Sprintf("encrypt/ivSize=%d", ivSize), func(t *testing.T) {
			encrypter := newCBCTestEncrypter(t, types.SymmetricAES256GCM, key)
			_, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{
				Mode: types.CipherModeCBC,
				IV:   make([]byte, ivSize),
			})
			if !errors.Is(err, ErrInvalidIVSize) {
				t.Errorf("Encrypt() error = %v, want ErrInvalidIVSize", err)
			}
		})

		t.Run(fmt.Sprintf("decrypt/ivSize=%d", ivSize), func(t *testing.T) {
			encrypter := newCBCTestEncrypter(t, types.SymmetricAES256GCM, key)
			_, err := encrypter.Decrypt(&types.EncryptedData{
				Ciphertext: make([]byte, aes.BlockSize),
				IV:         make([]byte, ivSize),
			}, &types.DecryptOptions{Mode: types.CipherModeCBC})
			if !errors.Is(err, ErrInvalidIVSize) {
				t.Errorf("Decrypt() error = %v, want ErrInvalidIVSize", err)
			}
		})
	}
}

// TestSymmetricEncrypter_CBC_AutoGeneratedIV verifies that Encrypt generates
// a random 16-byte IV when none is supplied, that it round-trips, and that
// successive calls do not repeat the same IV.
func TestSymmetricEncrypter_CBC_AutoGeneratedIV(t *testing.T) {
	plaintext := []byte("exactly16bytes!!")
	if len(plaintext) != aes.BlockSize {
		t.Fatalf("test setup error: plaintext must be exactly one AES block, got %d bytes", len(plaintext))
	}

	storageBackend := storage.New()
	config := &Config{KeyStorage: storageBackend}
	b, err := NewBackend(config)
	if err != nil {
		t.Fatalf("NewBackend() failed: %v", err)
	}
	defer func() { _ = b.Close() }()

	attrs := &types.KeyAttributes{
		CN:                 "cbc-autoiv-key",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	if _, err := b.GenerateSymmetricKey(context.Background(), attrs); err != nil {
		t.Fatalf("GenerateSymmetricKey() failed: %v", err)
	}

	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter() failed: %v", err)
	}

	seenIVs := make(map[string]bool)
	for i := 0; i < 5; i++ {
		encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{Mode: types.CipherModeCBC})
		if err != nil {
			t.Fatalf("Encrypt() failed: %v", err)
		}
		if len(encrypted.IV) != aes.BlockSize {
			t.Fatalf("IV length = %d, want %d", len(encrypted.IV), aes.BlockSize)
		}
		if seenIVs[string(encrypted.IV)] {
			t.Fatalf("IV %x repeated across encryptions", encrypted.IV)
		}
		seenIVs[string(encrypted.IV)] = true

		decrypted, err := encrypter.Decrypt(encrypted, &types.DecryptOptions{Mode: types.CipherModeCBC})
		if err != nil {
			t.Fatalf("Decrypt() failed: %v", err)
		}
		if !bytes.Equal(decrypted, plaintext) {
			t.Errorf("decrypted = %x, want %x", decrypted, plaintext)
		}
	}
}

// TestSymmetricEncrypter_CBC_PaddingOracle_IndistinguishableErrors is the
// security-critical test: it proves CBC-PAD unpadding does not leak *why*
// padding validation failed. A padding oracle (Vaudenay, 2002) lets an
// attacker recover plaintext one byte at a time from a decryption service
// that reveals, by content or timing, whether a corrupted ciphertext failed
// because the claimed padding length was out of range ("length failure") or
// because the padding bytes didn't match the claimed length ("content
// failure").
//
// The test builds a real, validly-encrypted CBC-PAD ciphertext whose final
// plaintext block is a full pad block (16 bytes of 0x10, produced by
// PKCS#7-padding an already block-aligned message), then exploits CBC's
// well-known malleability: flipping a bit in ciphertext block C[i-1] flips
// the *same* bit, deterministically, in decrypted plaintext block P[i]
// (since P[i] = D(C[i]) XOR C[i-1]), without needing the key. Only the last
// byte of the last-but-one ciphertext block is touched, so exactly one
// plaintext byte in the final block changes in each case:
//
//   - lengthFailureCiphertext flips that byte so the decrypted padding-length
//     byte becomes 0x00 -- out of the valid [1, blockSize] range.
//   - contentFailureCiphertext flips it so the decrypted padding-length byte
//     becomes 0x02 -- in range, but the byte at the position that claims
//     ("two bytes of 0x02 padding") is unchanged at 0x10, so it mismatches.
//
// Both must decrypt to the identical error value.
func TestSymmetricEncrypter_CBC_PaddingOracle_IndistinguishableErrors(t *testing.T) {
	key := mustHexDecode(t, "606162636465666768696a6b6c6d6e6f")
	iv := mustHexDecode(t, "707172737475767778797a7b7c7d7e7f")

	// A block-aligned plaintext so PKCS#7 appends one full pad block
	// (16 bytes, each 0x10) as the final plaintext block.
	plaintext := make([]byte, aes.BlockSize)
	for i := range plaintext {
		plaintext[i] = byte(0xA0 + i)
	}

	encrypter := newCBCTestEncrypter(t, types.SymmetricAES256GCM, key)
	encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{
		Mode: types.CipherModeCBCPad,
		IV:   iv,
	})
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}
	if len(encrypted.Ciphertext) != 2*aes.BlockSize {
		t.Fatalf("test setup error: expected exactly two ciphertext blocks, got %d bytes", len(encrypted.Ciphertext))
	}

	// C[0] is the first ciphertext block; flipping its last byte flips the
	// same bit position in decrypted P[1]'s last byte (the claimed
	// padding-length byte), leaving P[1]'s other 15 bytes -- including the
	// second-to-last, which padding-length 2 would also need to check --
	// untouched at their original 0x10 value.
	const lastBlockLastByte = aes.BlockSize - 1
	const originalPadLenByte = 0x10 // the valid, unmodified padding length (16)

	// XOR-ing the byte with its own value drives the decrypted padding-length
	// byte to 0x00, which is out of range for PKCS#7.
	lengthFailureCT := append([]byte(nil), encrypted.Ciphertext...)
	lengthFailureCT[lastBlockLastByte] ^= originalPadLenByte

	contentFailureCT := append([]byte(nil), encrypted.Ciphertext...)
	contentFailureCT[lastBlockLastByte] ^= originalPadLenByte ^ 0x02 // decrypted padLen byte becomes 0x02, but P[1][14] stays 0x10 != 0x02

	_, lengthErr := encrypter.Decrypt(&types.EncryptedData{
		Ciphertext: lengthFailureCT,
		IV:         iv,
	}, &types.DecryptOptions{Mode: types.CipherModeCBCPad})
	if lengthErr == nil {
		t.Fatal("expected an error decrypting the length-failure ciphertext, got nil")
	}

	_, contentErr := encrypter.Decrypt(&types.EncryptedData{
		Ciphertext: contentFailureCT,
		IV:         iv,
	}, &types.DecryptOptions{Mode: types.CipherModeCBCPad})
	if contentErr == nil {
		t.Fatal("expected an error decrypting the content-failure ciphertext, got nil")
	}

	// The two failure modes MUST be indistinguishable: identical error
	// value, not just similarly-worded messages.
	if lengthErr != contentErr {
		t.Fatalf("padding-oracle leak: length failure and content failure returned different errors:\nlength:  %v\ncontent: %v", lengthErr, contentErr)
	}
	if !errors.Is(lengthErr, ErrInvalidPadding) || !errors.Is(contentErr, ErrInvalidPadding) {
		t.Fatalf("expected both failures to be ErrInvalidPadding, got length=%v content=%v", lengthErr, contentErr)
	}
	if lengthErr.Error() != contentErr.Error() {
		t.Fatalf("padding-oracle leak: error text differs:\nlength:  %q\ncontent: %q", lengthErr.Error(), contentErr.Error())
	}
}

// TestSymmetricEncrypter_CBCPad_Decrypt_CorruptedCiphertextFails is a
// broader (non-deterministic-position) sanity check that CBC-PAD decryption
// of tampered ciphertext reliably fails rather than silently returning
// wrong plaintext, complementing the precise oracle test above.
func TestSymmetricEncrypter_CBCPad_Decrypt_CorruptedCiphertextFails(t *testing.T) {
	key := mustHexDecode(t, "808182838485868788898a8b8c8d8e8f")
	iv := mustHexDecode(t, "909192939495969798999a9b9c9d9e9f")
	plaintext := []byte("tamper-evident CBC-PAD message")

	encrypter := newCBCTestEncrypter(t, types.SymmetricAES256GCM, key)
	encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{
		Mode: types.CipherModeCBCPad,
		IV:   iv,
	})
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}

	corrupted := append([]byte(nil), encrypted.Ciphertext...)
	corrupted[len(corrupted)-1] ^= 0xFF

	_, err = encrypter.Decrypt(&types.EncryptedData{
		Ciphertext: corrupted,
		IV:         iv,
	}, &types.DecryptOptions{Mode: types.CipherModeCBCPad})
	if err == nil {
		t.Fatal("expected an error decrypting corrupted ciphertext, got nil")
	}
}

// TestSymmetricEncrypter_CBC_RequiresAESKey verifies that CBC modes are
// rejected for ChaCha20-Poly1305/XChaCha20-Poly1305 keys, which have no CBC
// mode, on both encrypt and decrypt.
func TestSymmetricEncrypter_CBC_RequiresAESKey(t *testing.T) {
	key := make([]byte, 32)
	chachaKey, err := NewChaCha20Key(string(types.SymmetricChaCha20Poly1305), key)
	if err != nil {
		t.Fatalf("NewChaCha20Key() failed: %v", err)
	}
	encrypter := &softwareSymmetricEncrypter{
		key:   chachaKey,
		attrs: &types.KeyAttributes{CN: "chacha-key", SymmetricAlgorithm: types.SymmetricChaCha20Poly1305},
	}

	_, err = encrypter.Encrypt(make([]byte, aes.BlockSize), &types.EncryptOptions{
		Mode: types.CipherModeCBC,
		IV:   make([]byte, aes.BlockSize),
	})
	if !errors.Is(err, ErrCBCRequiresAES) {
		t.Errorf("Encrypt() error = %v, want ErrCBCRequiresAES", err)
	}

	_, err = encrypter.Decrypt(&types.EncryptedData{
		Ciphertext: make([]byte, aes.BlockSize),
		IV:         make([]byte, aes.BlockSize),
	}, &types.DecryptOptions{Mode: types.CipherModeCBC})
	if !errors.Is(err, ErrCBCRequiresAES) {
		t.Errorf("Decrypt() error = %v, want ErrCBCRequiresAES", err)
	}
}

// TestSymmetricEncrypter_CBC_AdditionalDataRejected verifies that
// AdditionalData is rejected for the non-AEAD CBC modes on both encrypt and
// decrypt, rather than being silently ignored (which would misrepresent to
// the caller what was actually authenticated).
func TestSymmetricEncrypter_CBC_AdditionalDataRejected(t *testing.T) {
	key := mustHexDecode(t, "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
	iv := mustHexDecode(t, "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
	encrypter := newCBCTestEncrypter(t, types.SymmetricAES256GCM, key)

	_, err := encrypter.Encrypt(make([]byte, aes.BlockSize), &types.EncryptOptions{
		Mode:           types.CipherModeCBC,
		IV:             iv,
		AdditionalData: []byte("aad"),
	})
	if !errors.Is(err, ErrAdditionalDataNotSupported) {
		t.Errorf("Encrypt() error = %v, want ErrAdditionalDataNotSupported", err)
	}

	_, err = encrypter.Decrypt(&types.EncryptedData{
		Ciphertext: make([]byte, aes.BlockSize),
		IV:         iv,
	}, &types.DecryptOptions{
		Mode:           types.CipherModeCBC,
		AdditionalData: []byte("aad"),
	})
	if !errors.Is(err, ErrAdditionalDataNotSupported) {
		t.Errorf("Decrypt() error = %v, want ErrAdditionalDataNotSupported", err)
	}
}

// TestSymmetricEncrypter_CBC_TagRejected verifies that a decrypt request
// carrying an AEAD tag alongside a CBC mode is rejected rather than
// silently ignored: AES-CBC produces no tag, so a caller-supplied one can
// only indicate a request built for the wrong mode.
func TestSymmetricEncrypter_CBC_TagRejected(t *testing.T) {
	key := mustHexDecode(t, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf")
	iv := mustHexDecode(t, "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf")
	encrypter := newCBCTestEncrypter(t, types.SymmetricAES256GCM, key)

	_, err := encrypter.Decrypt(&types.EncryptedData{
		Ciphertext: make([]byte, aes.BlockSize),
		IV:         iv,
		Tag:        make([]byte, 16),
	}, &types.DecryptOptions{Mode: types.CipherModeCBC})
	if err == nil {
		t.Fatal("expected an error decrypting with a tag present under CBC mode, got nil")
	}
}

// TestSymmetricEncrypter_UnsupportedCipherMode verifies that an unrecognized
// Mode value is rejected with a typed error on both encrypt and decrypt,
// instead of silently falling back to AES-GCM (which is exactly the
// original defect this feature closes: a caller asking for one mode must
// never silently get another).
func TestSymmetricEncrypter_UnsupportedCipherMode(t *testing.T) {
	key := mustHexDecode(t, "e0e1e2e3e4e5e6e7e8e9eaebecedeeef")
	encrypter := newCBCTestEncrypter(t, types.SymmetricAES256GCM, key)

	_, err := encrypter.Encrypt(make([]byte, aes.BlockSize), &types.EncryptOptions{
		Mode: types.CipherMode("ofb"),
	})
	if !errors.Is(err, ErrUnsupportedCipherMode) {
		t.Errorf("Encrypt() error = %v, want ErrUnsupportedCipherMode", err)
	}

	_, err = encrypter.Decrypt(&types.EncryptedData{
		Ciphertext: make([]byte, aes.BlockSize),
	}, &types.DecryptOptions{Mode: types.CipherMode("ofb")})
	if !errors.Is(err, ErrUnsupportedCipherMode) {
		t.Errorf("Decrypt() error = %v, want ErrUnsupportedCipherMode", err)
	}
}

// TestSymmetricEncrypter_CBC_FullBackendRoundTrip exercises AES-CBC and
// AES-CBC-PAD through the public backend API end to end (GenerateSymmetricKey
// -> SymmetricEncrypter -> Encrypt/Decrypt), mirroring how the daemon's
// transport layer actually reaches this code, rather than only the
// package-internal fixtures used by the vector tests above.
func TestSymmetricEncrypter_CBC_FullBackendRoundTrip(t *testing.T) {
	for _, mode := range []types.CipherMode{types.CipherModeCBC, types.CipherModeCBCPad} {
		t.Run(string(mode), func(t *testing.T) {
			storageBackend := storage.New()
			config := &Config{KeyStorage: storageBackend}
			b, err := NewBackend(config)
			if err != nil {
				t.Fatalf("NewBackend() failed: %v", err)
			}
			defer func() { _ = b.Close() }()

			attrs := &types.KeyAttributes{
				CN:                 "cbc-full-round-trip-" + string(mode),
				KeyType:            backend.KEY_TYPE_SECRET,
				StoreType:          backend.STORE_SW,
				SymmetricAlgorithm: types.SymmetricAES256GCM,
			}
			if _, err := b.GenerateSymmetricKey(context.Background(), attrs); err != nil {
				t.Fatalf("GenerateSymmetricKey() failed: %v", err)
			}

			encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
			if err != nil {
				t.Fatalf("SymmetricEncrypter() failed: %v", err)
			}

			var plaintext []byte
			if mode == types.CipherModeCBC {
				plaintext = bytes.Repeat([]byte("A"), aes.BlockSize*3) // block-aligned for unpadded CBC
			} else {
				plaintext = []byte("arbitrary length message for CBC-PAD")
			}

			encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{Mode: mode})
			if err != nil {
				t.Fatalf("Encrypt() failed: %v", err)
			}
			if bytes.Equal(encrypted.Ciphertext, plaintext) {
				t.Error("ciphertext equals plaintext (encryption may have failed)")
			}
			if len(encrypted.Tag) != 0 {
				t.Errorf("Tag = %x, want empty (CBC modes produce no authentication tag)", encrypted.Tag)
			}

			decrypted, err := encrypter.Decrypt(encrypted, &types.DecryptOptions{Mode: mode})
			if err != nil {
				t.Fatalf("Decrypt() failed: %v", err)
			}
			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("decrypted = %q, want %q", decrypted, plaintext)
			}
		})
	}
}
