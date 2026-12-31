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

package xkms_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	backmocks "github.com/jeremyhahn/go-xkms/pkg/backend/mocks"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	storagemocks "github.com/jeremyhahn/go-xkms/pkg/storage/mocks"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func setupKeyStore() (xkms.Backend, *backmocks.MockBackend, *storagemocks.MockCertStorage) {
	mockBackend := backmocks.NewMockBackend()
	certStorage := storagemocks.NewMockCertStorage()

	ks, err := xkms.New(&xkms.BackendConfig{
		Backend:     mockBackend,
		CertStorage: certStorage,
	})
	if err != nil {
		panic(fmt.Sprintf("failed to create keystore: %v", err))
	}

	return ks, mockBackend, certStorage
}

func TestCompositeKeyStore_GenerateRSA(t *testing.T) {
	tests := []struct {
		name        string
		attrs       *types.KeyAttributes
		expectError bool
	}{
		{
			name: "valid RSA generation",
			attrs: &types.KeyAttributes{
				CN:           "test-rsa",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.RSA,
				RSAAttributes: &types.RSAAttributes{
					KeySize: 2048,
				},
			},
			expectError: false,
		},
		{
			name:        "nil attributes",
			attrs:       nil,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks, mockBackend, _ := setupKeyStore()
			defer func() { _ = ks.Close() }()

			key, err := ks.GenerateRSA(context.Background(), tt.attrs)

			if tt.expectError {
				if err == nil {
					t.Error("expected error for nil attributes, got nil")
				}
				// Verify we get ErrInvalidKeyAttributes for nil attrs
				if tt.attrs == nil && !errors.Is(err, xkms.ErrInvalidKeyAttributes) {
					t.Errorf("expected ErrInvalidKeyAttributes, got: %v", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if key == nil {
				t.Fatal("expected key, got nil")
			}

			// Verify backend was called exactly once
			if len(mockBackend.GenerateKeyCalls) != 1 {
				t.Errorf("expected 1 GenerateKey call, got %d", len(mockBackend.GenerateKeyCalls))
			}

			// Verify the key CN was passed correctly (mock stores CN strings)
			if len(mockBackend.GenerateKeyCalls) > 0 {
				passedCN := mockBackend.GenerateKeyCalls[0]
				if passedCN != tt.attrs.CN {
					t.Errorf("expected CN %q passed to backend, got %q", tt.attrs.CN, passedCN)
				}
			}
		})
	}
}

// TestCompositeKeyStore_GenerateRSA_RefusesUndersizedModulus proves
// compositeBackend.GenerateRSA -- the one Backend implementation every
// caller in this module reaches, including the REST and gRPC handlers that
// build their own KeyAttributes independently of the RPC service's own
// buildKeyAttributes -- refuses an explicitly requested RSA modulus below
// types.RSAKeySize2048 before the underlying backend is ever asked to
// generate a key (go-xkms#1204).
func TestCompositeKeyStore_GenerateRSA_RefusesUndersizedModulus(t *testing.T) {
	ks, mockBackend, _ := setupKeyStore()
	defer func() { _ = ks.Close() }()

	attrs := &types.KeyAttributes{
		CN:           "undersized-rsa",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.RSA,
		RSAAttributes: &types.RSAAttributes{
			KeySize: 1024,
		},
	}

	key, err := ks.GenerateRSA(context.Background(), attrs)
	if err == nil {
		t.Fatal("expected an error for a 1024-bit RSA request, got nil")
	}
	if key != nil {
		t.Errorf("expected no key on refusal, got %v", key)
	}
	if !errors.Is(err, xkms.ErrInvalidKeyAttributes) {
		t.Errorf("expected ErrInvalidKeyAttributes, got: %v", err)
	}

	// The refusal must happen before the backend is ever reached: a 1024-bit
	// key must never be handed to a concrete backend to generate.
	if len(mockBackend.GenerateKeyCalls) != 0 {
		t.Errorf("expected 0 GenerateKey calls, got %d", len(mockBackend.GenerateKeyCalls))
	}
}

// TestCompositeKeyStore_GenerateRSA_ZeroKeySizeStillDefaults proves the
// go-xkms#1204 guard does not reinterpret "no size named" (RSAAttributes
// with KeySize zero) as "too small": that case is left to the concrete
// backend, which supplies types.RSAKeySize2048 itself.
func TestCompositeKeyStore_GenerateRSA_ZeroKeySizeStillDefaults(t *testing.T) {
	ks, mockBackend, _ := setupKeyStore()
	defer func() { _ = ks.Close() }()

	attrs := &types.KeyAttributes{
		CN:            "default-size-rsa",
		KeyType:       backend.KEY_TYPE_TLS,
		StoreType:     backend.STORE_SW,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{},
	}

	key, err := ks.GenerateRSA(context.Background(), attrs)
	if err != nil {
		t.Fatalf("unexpected error for an unspecified key size: %v", err)
	}
	if key == nil {
		t.Fatal("expected key, got nil")
	}
	if len(mockBackend.GenerateKeyCalls) != 1 {
		t.Errorf("expected 1 GenerateKey call, got %d", len(mockBackend.GenerateKeyCalls))
	}
}

func TestCompositeKeyStore_GenerateECDSA(t *testing.T) {
	tests := []struct {
		name        string
		attrs       *types.KeyAttributes
		expectError bool
	}{
		{
			name: "valid ECDSA generation",
			attrs: &types.KeyAttributes{
				CN:           "test-ecdsa",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.ECDSA,
				ECCAttributes: &types.ECCAttributes{
					Curve: elliptic.P256(),
				},
			},
			expectError: false,
		},
		{
			name:        "nil attributes",
			attrs:       nil,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks, mockBackend, _ := setupKeyStore()
			defer func() { _ = ks.Close() }()

			key, err := ks.GenerateECDSA(context.Background(), tt.attrs)

			if tt.expectError {
				if err == nil {
					t.Error("expected error for nil attributes, got nil")
				}
				// Verify we get ErrInvalidKeyAttributes for nil attrs
				if tt.attrs == nil && !errors.Is(err, xkms.ErrInvalidKeyAttributes) {
					t.Errorf("expected ErrInvalidKeyAttributes, got: %v", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if key == nil {
				t.Fatal("expected key, got nil")
			}

			// Verify backend was called exactly once
			if len(mockBackend.GenerateKeyCalls) != 1 {
				t.Errorf("expected 1 GenerateKey call, got %d", len(mockBackend.GenerateKeyCalls))
			}

			// Verify the key CN was passed correctly (mock stores CN strings)
			if len(mockBackend.GenerateKeyCalls) > 0 {
				passedCN := mockBackend.GenerateKeyCalls[0]
				if passedCN != tt.attrs.CN {
					t.Errorf("expected CN %q passed to backend, got %q", tt.attrs.CN, passedCN)
				}
			}
		})
	}
}

func TestCompositeKeyStore_GenerateEd25519(t *testing.T) {
	tests := []struct {
		name        string
		attrs       *types.KeyAttributes
		expectError bool
	}{
		{
			name: "valid Ed25519 generation",
			attrs: &types.KeyAttributes{
				CN:           "test-ed25519",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.Ed25519,
			},
			expectError: false,
		},
		{
			name:        "nil attributes",
			attrs:       nil,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks, mockBackend, _ := setupKeyStore()
			defer func() { _ = ks.Close() }()

			key, err := ks.GenerateEd25519(context.Background(), tt.attrs)

			if tt.expectError {
				if err == nil {
					t.Error("expected error for nil attributes, got nil")
				}
				// Verify we get ErrInvalidKeyAttributes for nil attrs
				if tt.attrs == nil && !errors.Is(err, xkms.ErrInvalidKeyAttributes) {
					t.Errorf("expected ErrInvalidKeyAttributes, got: %v", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if key == nil {
				t.Fatal("expected key, got nil")
			}

			// Verify backend was called exactly once
			if len(mockBackend.GenerateKeyCalls) != 1 {
				t.Errorf("expected 1 GenerateKey call, got %d", len(mockBackend.GenerateKeyCalls))
			}

			// Verify the key CN was passed correctly (mock stores CN strings)
			if len(mockBackend.GenerateKeyCalls) > 0 {
				passedCN := mockBackend.GenerateKeyCalls[0]
				if passedCN != tt.attrs.CN {
					t.Errorf("expected CN %q passed to backend, got %q", tt.attrs.CN, passedCN)
				}
			}
		})
	}
}

func TestCompositeKeyStore_GetKey(t *testing.T) {
	tests := []struct {
		name         string
		setupBackend func(*backmocks.MockBackend)
		attrs        *types.KeyAttributes
		expectError  bool
	}{
		{
			name: "existing key",
			setupBackend: func(b *backmocks.MockBackend) {
				// Generate a key first
				attrs := &types.KeyAttributes{
					CN:           "test-get",
					KeyType:      backend.KEY_TYPE_TLS,
					StoreType:    backend.STORE_SW,
					KeyAlgorithm: x509.RSA,
					RSAAttributes: &types.RSAAttributes{
						KeySize: 2048,
					},
				}
				ks, err := xkms.New(&xkms.BackendConfig{
					Backend:     b,
					CertStorage: storagemocks.NewMockCertStorage(),
				})
				if err == nil {
					_, _ = ks.GenerateRSA(context.Background(), attrs)
				}
			},
			attrs: &types.KeyAttributes{
				CN:           "test-get",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.RSA,
			},
			expectError: false,
		},
		{
			name: "non-existent key",
			setupBackend: func(b *backmocks.MockBackend) {
				// No setup needed
			},
			attrs: &types.KeyAttributes{
				CN:           "non-existent",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.RSA,
			},
			expectError: true,
		},
		{
			name: "nil attributes",
			setupBackend: func(b *backmocks.MockBackend) {
				// No setup needed
			},
			attrs:       nil,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockBackend := backmocks.NewMockBackend()
			tt.setupBackend(mockBackend)

			ks, _ := xkms.New(&xkms.BackendConfig{
				Backend:     mockBackend,
				CertStorage: storagemocks.NewMockCertStorage(),
			})
			defer func() { _ = ks.Close() }()

			key, err := ks.GetKey(context.Background(), tt.attrs)

			if tt.expectError {
				if err == nil {
					t.Error("expected error, got nil")
				}
				// Verify error messages contain expected content
				if tt.attrs == nil && !contains(err.Error(), "invalid") {
					t.Errorf("expected error to mention 'invalid' for nil attrs, got: %v", err)
				}
				if tt.name == "non-existent key" && !contains(err.Error(), "not found") {
					t.Errorf("expected error to mention 'not found' for non-existent key, got: %v", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if key == nil {
				t.Fatal("expected key, got nil")
			}

			// Verify key implements crypto.Signer
			if _, ok := key.(crypto.Signer); !ok {
				t.Error("expected key to implement crypto.Signer")
			}
		})
	}
}

func TestCompositeKeyStore_DeleteKey(t *testing.T) {
	tests := []struct {
		name         string
		setupBackend func(*backmocks.MockBackend)
		attrs        *types.KeyAttributes
		expectError  bool
	}{
		{
			name: "delete existing key",
			setupBackend: func(b *backmocks.MockBackend) {
				attrs := &types.KeyAttributes{
					CN:           "test-delete",
					KeyType:      backend.KEY_TYPE_TLS,
					StoreType:    backend.STORE_SW,
					KeyAlgorithm: x509.RSA,
					RSAAttributes: &types.RSAAttributes{
						KeySize: 2048,
					},
				}
				ks, err := xkms.New(&xkms.BackendConfig{
					Backend:     b,
					CertStorage: storagemocks.NewMockCertStorage(),
				})
				if err == nil {
					_, _ = ks.GenerateRSA(context.Background(), attrs)
				}
			},
			attrs: &types.KeyAttributes{
				CN:           "test-delete",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.RSA,
			},
			expectError: false,
		},
		{
			name: "delete non-existent key",
			setupBackend: func(b *backmocks.MockBackend) {
				// No setup needed
			},
			attrs: &types.KeyAttributes{
				CN:           "non-existent",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.RSA,
			},
			expectError: true,
		},
		{
			name: "nil attributes",
			setupBackend: func(b *backmocks.MockBackend) {
				// No setup needed
			},
			attrs:       nil,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockBackend := backmocks.NewMockBackend()
			tt.setupBackend(mockBackend)

			ks, _ := xkms.New(&xkms.BackendConfig{
				Backend:     mockBackend,
				CertStorage: storagemocks.NewMockCertStorage(),
			})
			defer func() { _ = ks.Close() }()

			err := ks.DeleteKey(context.Background(), tt.attrs)

			if tt.expectError {
				if err == nil {
					t.Error("expected error, got nil")
				}
				// Verify error messages contain expected content
				if tt.attrs == nil && !contains(err.Error(), "invalid") {
					t.Errorf("expected error to mention 'invalid' for nil attrs, got: %v", err)
				}
				if tt.name == "delete non-existent key" && !contains(err.Error(), "not found") {
					t.Errorf("expected error to mention 'not found' for non-existent key, got: %v", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			// Verify deletion by attempting to get the key
			_, getErr := ks.GetKey(context.Background(), tt.attrs)
			if getErr == nil || !contains(getErr.Error(), "not found") {
				t.Errorf("expected 'not found' error after deletion, got: %v", getErr)
			}
		})
	}
}

func TestCompositeKeyStore_ListKeys(t *testing.T) {
	ks, mockBackend, _ := setupKeyStore()
	defer func() { _ = ks.Close() }()

	// Generate some keys
	for i := 0; i < 3; i++ {
		attrs := &types.KeyAttributes{
			CN:           fmt.Sprintf("test-list-%d", i),
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.RSA,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}
		_, _ = ks.GenerateRSA(context.Background(), attrs)
	}

	keys, err := ks.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(keys) != 3 {
		t.Errorf("expected 3 keys, got %d", len(keys))
	}

	// Verify backend was called
	if mockBackend.ListKeysCalls != 1 {
		t.Errorf("expected 1 ListKeys call, got %d", mockBackend.ListKeysCalls)
	}
}

// countCalls returns how many of the recorded calls name cn.
func countCalls(calls []string, cn string) int {
	n := 0
	for _, call := range calls {
		if call == cn {
			n++
		}
	}
	return n
}

func TestCompositeKeyStore_RotateKey(t *testing.T) {
	tests := []struct {
		name        string
		attrs       *types.KeyAttributes
		expectError bool
	}{
		{
			name: "rotate RSA key",
			attrs: &types.KeyAttributes{
				CN:           "test-rotate",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.RSA,
				RSAAttributes: &types.RSAAttributes{
					KeySize: 2048,
				},
			},
			expectError: false,
		},
		{
			name: "rotate ECDSA key",
			attrs: &types.KeyAttributes{
				CN:           "test-rotate-ecdsa",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.ECDSA,
				ECCAttributes: &types.ECCAttributes{
					Curve: elliptic.P256(),
				},
			},
			expectError: false,
		},
		{
			name: "rotate Ed25519 key",
			attrs: &types.KeyAttributes{
				CN:           "test-rotate-ed25519",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.Ed25519,
			},
			expectError: false,
		},
		{
			name:        "nil attributes",
			attrs:       nil,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks, mockBackend, _ := setupKeyStore()
			defer func() { _ = ks.Close() }()

			// Generate initial key first
			if tt.attrs != nil {
				switch tt.attrs.KeyAlgorithm {
				case x509.RSA:
					_, _ = ks.GenerateRSA(context.Background(), tt.attrs)
				case x509.ECDSA:
					_, _ = ks.GenerateECDSA(context.Background(), tt.attrs)
				case x509.Ed25519:
					_, _ = ks.GenerateEd25519(context.Background(), tt.attrs)
				}
			}

			// Reset call tracking
			mockBackend.DeleteKeyCalls = nil
			mockBackend.GenerateKeyCalls = nil

			// The mock reports a missing key with an error of its own; a
			// provider does it with backend.ErrKeyNotFound.
			mockBackend.GetKeyFunc = func(*types.KeyAttributes) (crypto.PrivateKey, error) {
				return nil, backend.ErrKeyNotFound
			}

			// Rotate the key
			newKey, err := ks.RotateKey(context.Background(), tt.attrs)

			if tt.expectError {
				if err == nil {
					t.Error("expected error, got nil")
				}
				// Verify specific error types
				if tt.attrs == nil && !errors.Is(err, xkms.ErrInvalidKeyAttributes) {
					t.Errorf("expected ErrInvalidKeyAttributes for nil attrs, got: %v", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if newKey == nil {
				t.Fatal("expected new key, got nil")
			}

			// Verify delete and generate were called once for the key itself
			if n := countCalls(mockBackend.DeleteKeyCalls, tt.attrs.CN); n != 1 {
				t.Errorf("expected 1 DeleteKey call during rotation, got %d", n)
			}
			if n := countCalls(mockBackend.GenerateKeyCalls, tt.attrs.CN); n != 1 {
				t.Errorf("expected 1 GenerateKey call during rotation, got %d", n)
			}

			// Verify the key generated last has the rotated CN (mock stores
			// CN strings), and that every other one was deleted again
			if n := len(mockBackend.GenerateKeyCalls); n > 0 {
				rotatedCN := mockBackend.GenerateKeyCalls[n-1]
				if rotatedCN != tt.attrs.CN {
					t.Errorf("rotated key CN mismatch: expected %q, got %q", tt.attrs.CN, rotatedCN)
				}
				for _, cn := range mockBackend.GenerateKeyCalls[:n-1] {
					if countCalls(mockBackend.DeleteKeyCalls, cn) != 1 {
						t.Errorf("temporary key %q was not deleted once", cn)
					}
				}
			}
		})
	}
}

// ========================================================================
// Edge Case Tests for Improved Coverage
// ========================================================================

// TestCompositeKeyStore_GenerateRSA_EdgeCases tests backend errors and edge cases
func TestCompositeKeyStore_GenerateRSA_EdgeCases(t *testing.T) {
	t.Run("backend generation error", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		mockBackend.GenerateKeyFunc = func(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return nil, &errs.Message{Msg: "backend error: hardware failure"}
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-backend-error",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.RSA,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}

		_, err := ks.GenerateRSA(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error from backend, got nil")
		}
		if !contains(err.Error(), "failed to generate RSA key") {
			t.Errorf("expected wrapped error message, got: %v", err)
		}
	})

	t.Run("backend returns nil key", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		mockBackend.GenerateKeyFunc = func(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return nil, nil // Return nil key, no error
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-nil-key",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.RSA,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}

		_, err := ks.GenerateRSA(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error for nil key, got nil")
		}
		if !contains(err.Error(), "failed to extract public key") {
			t.Errorf("expected public key extraction error, got: %v", err)
		}
	})

	t.Run("backend returns non-crypto.Signer key", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		// Return a struct that doesn't implement Public() method
		type invalidKey struct{}
		mockBackend.GenerateKeyFunc = func(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return &invalidKey{}, nil
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-invalid-key",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.RSA,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}

		_, err := ks.GenerateRSA(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error for invalid key type, got nil")
		}
	})
}

// TestCompositeKeyStore_GenerateECDSA_EdgeCases tests ECDSA edge cases
func TestCompositeKeyStore_GenerateECDSA_EdgeCases(t *testing.T) {
	t.Run("backend generation error", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		mockBackend.GenerateKeyFunc = func(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return nil, &errs.Message{Msg: "curve not supported"}
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-ecdsa-error",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{
				Curve: elliptic.P256(),
			},
		}

		_, err := ks.GenerateECDSA(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !contains(err.Error(), "failed to generate ECDSA key") {
			t.Errorf("expected wrapped error, got: %v", err)
		}
	})

	t.Run("backend returns nil key", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		mockBackend.GenerateKeyFunc = func(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return nil, nil
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-ecdsa-nil",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{
				Curve: elliptic.P256(),
			},
		}

		_, err := ks.GenerateECDSA(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !contains(err.Error(), "failed to extract public key") {
			t.Errorf("expected public key error, got: %v", err)
		}
	})
}

// TestCompositeKeyStore_GenerateEd25519_EdgeCases tests Ed25519 edge cases
func TestCompositeKeyStore_GenerateEd25519_EdgeCases(t *testing.T) {
	t.Run("backend generation error", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		mockBackend.GenerateKeyFunc = func(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return nil, &errs.Message{Msg: "random source exhausted"}
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-ed25519-error",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.Ed25519,
		}

		_, err := ks.GenerateEd25519(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !contains(err.Error(), "failed to generate Ed25519 key") {
			t.Errorf("expected wrapped error, got: %v", err)
		}
	})

	t.Run("backend returns nil key", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		mockBackend.GenerateKeyFunc = func(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return nil, nil
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-ed25519-nil",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.Ed25519,
		}

		_, err := ks.GenerateEd25519(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !contains(err.Error(), "failed to extract public key") {
			t.Errorf("expected public key error, got: %v", err)
		}
	})
}

// TestCompositeKeyStore_GetKey_EdgeCases tests GetKey edge cases
func TestCompositeKeyStore_GetKey_EdgeCases(t *testing.T) {
	t.Run("backend get error", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		mockBackend.GetKeyFunc = func(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return nil, &errs.Message{Msg: "key storage corrupted"}
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-get-error",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.RSA,
		}

		_, err := ks.GetKey(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !contains(err.Error(), "failed to get key") {
			t.Errorf("expected wrapped error, got: %v", err)
		}
	})

	t.Run("backend returns nil key", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		mockBackend.GetKeyFunc = func(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return nil, nil
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-get-nil",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.RSA,
		}

		_, err := ks.GetKey(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !contains(err.Error(), "failed to extract public key") {
			t.Errorf("expected public key error, got: %v", err)
		}
	})
}

// TestCompositeKeyStore_ListKeys_EdgeCases tests ListKeys error paths
func TestCompositeKeyStore_ListKeys_EdgeCases(t *testing.T) {
	t.Run("backend list error", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		mockBackend.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
			return nil, &errs.Message{Msg: "database connection lost"}
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		_, err := ks.ListKeys(context.Background())
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !contains(err.Error(), "failed to list keys") {
			t.Errorf("expected wrapped error, got: %v", err)
		}
	})

	t.Run("empty list", func(t *testing.T) {
		ks, _, _ := setupKeyStore()
		defer func() { _ = ks.Close() }()

		keys, err := ks.ListKeys(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if keys == nil {
			t.Fatal("expected empty slice, got nil")
		}

		if len(keys) != 0 {
			t.Errorf("expected 0 keys, got %d", len(keys))
		}
	})
}

// TestCompositeKeyStore_RotateKey_EdgeCases tests RotateKey edge cases
func TestCompositeKeyStore_RotateKey_EdgeCases(t *testing.T) {
	t.Run("unsupported algorithm", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		// Create a key with unsupported algorithm for rotation
		attrs := &types.KeyAttributes{
			CN:           "test-rotate-unsupported",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.RSA, // Start with RSA
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}

		// Generate initial key
		_, err := ks.GenerateRSA(context.Background(), attrs)
		if err != nil {
			t.Fatalf("failed to generate initial key: %v", err)
		}

		// Change algorithm to unsupported value
		attrs.KeyAlgorithm = x509.UnknownPublicKeyAlgorithm

		_, err = ks.RotateKey(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error for unsupported algorithm, got nil")
		}
	})

	t.Run("delete error during rotation", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		deleteAttempted := false

		mockBackend.DeleteKeyFunc = func(attrs *types.KeyAttributes) error {
			if !deleteAttempted {
				deleteAttempted = true
				return &errs.Message{Msg: "key is locked"}
			}
			return &errs.Message{Msg: fmt.Sprintf("key not found: %s", attrs.CN)}
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-rotate-delete-error",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.RSA,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}

		// Generate initial key (this won't use our delete func)
		mockBackend.DeleteKeyFunc = nil
		_, err := ks.GenerateRSA(context.Background(), attrs)
		if err != nil {
			t.Fatalf("failed to generate initial key: %v", err)
		}

		// Now set the delete func to return error for this key
		mockBackend.DeleteKeyFunc = func(a *types.KeyAttributes) error {
			if a.CN != "test-rotate-delete-error" {
				return nil
			}
			return &errs.Message{Msg: "key is locked"}
		}
		mockBackend.GetKeyFunc = func(*types.KeyAttributes) (crypto.PrivateKey, error) {
			return nil, backend.ErrKeyNotFound
		}

		_, err = ks.RotateKey(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error during delete, got nil")
		}
		if !contains(err.Error(), "failed to delete old key during rotation") {
			t.Errorf("expected rotation delete error, got: %v", err)
		}
	})
}

// TestCompositeKeyStore_PublicKeyHelper tests the publicKey helper function edge cases
func TestCompositeKeyStore_PublicKeyHelper(t *testing.T) {
	t.Run("nil key returns nil", func(t *testing.T) {
		// Test via GetKey with nil backend response
		mockBackend := backmocks.NewMockBackend()
		mockBackend.GetKeyFunc = func(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return nil, nil
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-nil-pub",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.RSA,
		}

		_, err := ks.GetKey(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !contains(err.Error(), "failed to extract public key") {
			t.Errorf("expected public key extraction error, got: %v", err)
		}
	})

	t.Run("key without Public() method", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		type badKey struct{}
		mockBackend.GetKeyFunc = func(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return &badKey{}, nil
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:           "test-bad-pub",
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.RSA,
		}

		_, err := ks.GetKey(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !contains(err.Error(), "failed to extract public key") {
			t.Errorf("expected public key extraction error, got: %v", err)
		}
	})
}

// TestCompositeKeyStore_BarePublicKey covers a provider that returns the bare
// public key for a key it holds, as Vault does.
func TestCompositeKeyStore_BarePublicKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ed25519Key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	tests := []struct {
		algorithm x509.PublicKeyAlgorithm
		pub       crypto.PublicKey
		generate  func(ks xkms.Backend, attrs *types.KeyAttributes) (crypto.PrivateKey, error)
	}{
		{x509.RSA, &rsaKey.PublicKey, func(ks xkms.Backend, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return ks.GenerateRSA(context.Background(), attrs)
		}},
		{x509.ECDSA, &ecdsaKey.PublicKey, func(ks xkms.Backend, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return ks.GenerateECDSA(context.Background(), attrs)
		}},
		{x509.Ed25519, ed25519Key, func(ks xkms.Backend, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
			return ks.GenerateEd25519(context.Background(), attrs)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.algorithm.String(), func(t *testing.T) {
			provider := backmocks.NewMockBackend()
			bare := func(*types.KeyAttributes) (crypto.PrivateKey, error) { return tt.pub, nil }
			provider.GetKeyFunc = bare
			provider.GenerateKeyFunc = bare
			ks := newRotationKeyStore(t, provider)
			attrs := &types.KeyAttributes{
				CN:           "bare-public-key",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_VAULT,
				KeyAlgorithm: tt.algorithm,
			}
			if got := rotationPublicKey(t, ks, attrs); !rotationSamePublicKey(got, tt.pub) {
				t.Errorf("GetKey returned public key %v, want %v", got, tt.pub)
			}
			key, err := tt.generate(ks, attrs)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if signer, ok := key.(crypto.Signer); !ok || !rotationSamePublicKey(signer.Public(), tt.pub) {
				t.Errorf("generate returned %T without the provider's public key", key)
			}
		})
	}
}

// TestCompositeKeyStore_MultipleKeyTypes verifies all key types work correctly
func TestCompositeKeyStore_MultipleKeyTypes(t *testing.T) {
	ks, _, _ := setupKeyStore()
	defer func() { _ = ks.Close() }()

	tests := []struct {
		name      string
		genFunc   func(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error)
		attrs     *types.KeyAttributes
		verifyKey func(crypto.PrivateKey) bool
	}{
		{
			name:    "RSA-2048",
			genFunc: ks.GenerateRSA,
			attrs: &types.KeyAttributes{
				CN:           "test-rsa-2048",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.RSA,
				RSAAttributes: &types.RSAAttributes{
					KeySize: 2048,
				},
			},
			verifyKey: func(k crypto.PrivateKey) bool {
				return k != nil
			},
		},
		{
			name:    "ECDSA-P256",
			genFunc: ks.GenerateECDSA,
			attrs: &types.KeyAttributes{
				CN:           "test-ecdsa-p256",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.ECDSA,
				ECCAttributes: &types.ECCAttributes{
					Curve: elliptic.P256(),
				},
			},
			verifyKey: func(k crypto.PrivateKey) bool {
				return k != nil
			},
		},
		{
			name:    "ECDSA-P384",
			genFunc: ks.GenerateECDSA,
			attrs: &types.KeyAttributes{
				CN:           "test-ecdsa-p384",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.ECDSA,
				ECCAttributes: &types.ECCAttributes{
					Curve: elliptic.P384(),
				},
			},
			verifyKey: func(k crypto.PrivateKey) bool {
				return k != nil
			},
		},
		{
			name:    "Ed25519",
			genFunc: ks.GenerateEd25519,
			attrs: &types.KeyAttributes{
				CN:           "test-ed25519",
				KeyType:      backend.KEY_TYPE_TLS,
				StoreType:    backend.STORE_SW,
				KeyAlgorithm: x509.Ed25519,
			},
			verifyKey: func(k crypto.PrivateKey) bool {
				return k != nil
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := tt.genFunc(context.Background(), tt.attrs)
			if err != nil {
				t.Fatalf("failed to generate key: %v", err)
			}

			if !tt.verifyKey(key) {
				t.Error("key verification failed")
			}

			// Verify we can retrieve it
			retrieved, err := ks.GetKey(context.Background(), tt.attrs)
			if err != nil {
				t.Fatalf("failed to retrieve key: %v", err)
			}

			if retrieved == nil {
				t.Fatal("retrieved key is nil")
			}
		})
	}
}

// TestPublicKeyExtraction - Removed, public key extraction already tested via integration tests

// Helper function to check if error message contains substring
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		(len(s) > 0 && len(substr) > 0 && hasSubstring(s, substr)))
}

func hasSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// ========================================================================
// RotateKey — Symmetric Key Branch
// ========================================================================

// TestCompositeKeyStore_RotateKey_Symmetric exercises the attrs.IsSymmetric()
// branch of compositeBackend.RotateKey, which is not reached by the
// asymmetric (RSA/ECDSA/Ed25519) rotation tests above.
func TestCompositeKeyStore_RotateKey_Symmetric(t *testing.T) {
	t.Run("backend does not implement SymmetricKeyProvider", func(t *testing.T) {
		mockBackend := backmocks.NewMockBackend()
		// Bypass the "no existing key" delete failure so the rotation reaches
		// the symmetric-provider type assertion.
		mockBackend.DeleteKeyFunc = func(attrs *types.KeyAttributes) error { return nil }

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:                 "sym-unsupported",
			KeyType:            backend.KEY_TYPE_TLS,
			StoreType:          backend.STORE_SW,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
		}

		_, err := ks.RotateKey(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !errors.Is(err, xkms.ErrSymmetricNotSupported) {
			t.Errorf("expected ErrSymmetricNotSupported, got: %v", err)
		}
	})

	t.Run("delete error propagates before symmetric generation", func(t *testing.T) {
		mockBackend := backmocks.NewExtendedMockBackend()
		mockBackend.DeleteKeyFunc = func(attrs *types.KeyAttributes) error {
			if attrs.CN != "sym-delete-error" {
				return nil
			}
			return &errs.Message{Msg: "key is locked"}
		}

		ks, _ := xkms.New(&xkms.BackendConfig{
			Backend:     mockBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:                 "sym-delete-error",
			KeyType:            backend.KEY_TYPE_TLS,
			StoreType:          backend.STORE_SW,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
		}

		_, err := ks.RotateKey(context.Background(), attrs)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !contains(err.Error(), "failed to delete old key during rotation") {
			t.Errorf("expected rotation delete error, got: %v", err)
		}
		if countCalls(mockBackend.GenerateSymmetricKeyCalls, attrs.CN) != 0 {
			t.Error("a key was generated although the old one was not deleted")
		}
	})

	t.Run("successful symmetric rotation", func(t *testing.T) {
		extBackend := backmocks.NewExtendedMockBackend()
		extBackend.DeleteKeyFunc = func(attrs *types.KeyAttributes) error { return nil }

		ks, err := xkms.New(&xkms.BackendConfig{
			Backend:     extBackend,
			CertStorage: storagemocks.NewMockCertStorage(),
		})
		if err != nil {
			t.Fatalf("failed to create keystore: %v", err)
		}
		defer func() { _ = ks.Close() }()

		attrs := &types.KeyAttributes{
			CN:                 "sym-rotate",
			KeyType:            backend.KEY_TYPE_TLS,
			StoreType:          backend.STORE_SW,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
		}

		newKey, err := ks.RotateKey(context.Background(), attrs)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if newKey == nil {
			t.Fatal("expected new symmetric key, got nil")
		}
		if _, ok := newKey.(types.SymmetricKey); !ok {
			t.Errorf("expected types.SymmetricKey, got %T", newKey)
		}
		if n := countCalls(extBackend.GenerateSymmetricKeyCalls, attrs.CN); n != 1 {
			t.Errorf("expected 1 GenerateSymmetricKey call, got %d", n)
		}
	})
}

// rotationProvider is the software provider with switches that make it fail
// the way a rotation has to survive, and a record of the names it was asked to
// generate.
type rotationProvider struct {
	types.SymmetricKeyProvider

	failGet      func(cn string) error
	failGenerate func(cn string) error
	failDelete   func(cn string) error
	generated    []string
}

func (p *rotationProvider) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if p.failGet != nil {
		if err := p.failGet(attrs.CN); err != nil {
			return nil, err
		}
	}
	return p.SymmetricKeyProvider.GetKey(ctx, attrs)
}

func (p *rotationProvider) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	p.generated = append(p.generated, attrs.CN)
	if p.failGenerate != nil {
		if err := p.failGenerate(attrs.CN); err != nil {
			return nil, err
		}
	}
	return p.SymmetricKeyProvider.GenerateKey(ctx, attrs)
}

func (p *rotationProvider) GenerateSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	p.generated = append(p.generated, attrs.CN)
	if p.failGenerate != nil {
		if err := p.failGenerate(attrs.CN); err != nil {
			return nil, err
		}
	}
	return p.SymmetricKeyProvider.GenerateSymmetricKey(ctx, attrs)
}

func (p *rotationProvider) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.failDelete != nil {
		if err := p.failDelete(attrs.CN); err != nil {
			return err
		}
	}
	return p.SymmetricKeyProvider.DeleteKey(ctx, attrs)
}

// asymmetricOnlyProvider hides the symmetric half of a provider.
type asymmetricOnlyProvider struct {
	types.KeyProvider
}

var (
	errRotationLookup   = errors.New("key store is not reachable")
	errRotationGenerate = errors.New("generator is out of order")
	errRotationDelete   = errors.New("key is reserved")
)

func newRotationProvider(t *testing.T) *rotationProvider {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	if err != nil {
		t.Fatalf("failed to create software provider: %v", err)
	}
	return &rotationProvider{SymmetricKeyProvider: provider}
}

func newRotationKeyStore(t *testing.T, provider types.KeyProvider) xkms.Backend {
	t.Helper()
	ks, err := xkms.New(&xkms.BackendConfig{
		Backend:     provider,
		CertStorage: storagemocks.NewMockCertStorage(),
	})
	if err != nil {
		t.Fatalf("failed to create keystore: %v", err)
	}
	t.Cleanup(func() { _ = ks.Close() })
	return ks
}

func rotationECDSAAttrs() *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:            "rotate-me",
		KeyType:       backend.KEY_TYPE_TLS,
		StoreType:     backend.STORE_SW,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
}

func rotationSymmetricAttrs() *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:                 "rotate-me-aes",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
}

// rotationPublicKey returns the public key GetKey answers with for attrs.
func rotationPublicKey(t *testing.T, ks xkms.Backend, attrs *types.KeyAttributes) crypto.PublicKey {
	t.Helper()
	key, err := ks.GetKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetKey(%s): %v", attrs.CN, err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		t.Fatalf("GetKey(%s) returned %T, not a crypto.Signer", attrs.CN, key)
	}
	return signer.Public()
}

func rotationSamePublicKey(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(x crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// rotationSecret returns the raw symmetric key the provider holds for attrs.
func rotationSecret(t *testing.T, provider types.SymmetricKeyProvider, attrs *types.KeyAttributes) []byte {
	t.Helper()
	key, err := provider.GetSymmetricKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey(%s): %v", attrs.CN, err)
	}
	raw, err := key.Raw()
	if err != nil {
		t.Fatalf("Raw(%s): %v", attrs.CN, err)
	}
	return raw
}

// requireOnlyKey fails when the provider holds anything but the one key cn.
func requireOnlyKey(t *testing.T, provider types.KeyProvider, cn string) {
	t.Helper()
	keys, err := provider.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	names := make([]string, 0, len(keys))
	for _, k := range keys {
		names = append(names, k.CN)
	}
	if len(names) != 1 || names[0] != cn {
		t.Errorf("provider holds keys %q, want only %q", names, cn)
	}
}

// TestCompositeRotateKey_FailedGenerationKeepsTheOldKey rotates a key when no
// new key can be made: the rotation reports it and the old key stays.
func TestCompositeRotateKey_FailedGenerationKeepsTheOldKey(t *testing.T) {
	ctx := context.Background()

	t.Run("generate call fails", func(t *testing.T) {
		provider := newRotationProvider(t)
		ks := newRotationKeyStore(t, provider)
		attrs := rotationECDSAAttrs()
		if _, err := ks.GenerateECDSA(ctx, attrs); err != nil {
			t.Fatalf("GenerateECDSA: %v", err)
		}
		before := rotationPublicKey(t, ks, attrs)

		provider.failGenerate = func(string) error { return errRotationGenerate }
		if _, err := ks.RotateKey(ctx, attrs); !errors.Is(err, errRotationGenerate) {
			t.Errorf("RotateKey error = %v, want %v", err, errRotationGenerate)
		}

		requireOnlyKey(t, provider, attrs.CN)
		if !rotationSamePublicKey(before, rotationPublicKey(t, ks, attrs)) {
			t.Error("GetKey no longer returns the old key")
		}
	})

	t.Run("symmetric generate call fails", func(t *testing.T) {
		provider := newRotationProvider(t)
		ks := newRotationKeyStore(t, provider)
		attrs := rotationSymmetricAttrs()
		if _, err := provider.GenerateSymmetricKey(ctx, attrs); err != nil {
			t.Fatalf("GenerateSymmetricKey: %v", err)
		}
		before := rotationSecret(t, provider, attrs)

		provider.failGenerate = func(string) error { return errRotationGenerate }
		if _, err := ks.RotateKey(ctx, attrs); !errors.Is(err, errRotationGenerate) {
			t.Errorf("RotateKey error = %v, want %v", err, errRotationGenerate)
		}

		if !bytes.Equal(before, rotationSecret(t, provider, attrs)) {
			t.Error("the provider no longer holds the old symmetric key")
		}
	})

	t.Run("unsupported algorithm", func(t *testing.T) {
		// This provider finds a key by its name alone, as the cloud
		// providers do, so attributes that name another algorithm still
		// reach the stored key.
		provider := backmocks.NewMockBackend()
		ks := newRotationKeyStore(t, provider)
		attrs := rotationECDSAAttrs()
		if _, err := ks.GenerateECDSA(ctx, attrs); err != nil {
			t.Fatalf("GenerateECDSA: %v", err)
		}
		before := rotationPublicKey(t, ks, attrs)

		unsupported := *attrs
		unsupported.KeyAlgorithm = x509.DSA
		if _, err := ks.RotateKey(ctx, &unsupported); !errors.Is(err, xkms.ErrUnsupportedKeyAlgorithm) {
			t.Errorf("RotateKey error = %v, want %v", err, xkms.ErrUnsupportedKeyAlgorithm)
		}

		if !rotationSamePublicKey(before, rotationPublicKey(t, ks, attrs)) {
			t.Error("GetKey no longer returns the old key")
		}
	})

	t.Run("symmetric key on a provider without symmetric support", func(t *testing.T) {
		provider := newRotationProvider(t)
		ks := newRotationKeyStore(t, &asymmetricOnlyProvider{KeyProvider: provider})
		attrs := rotationSymmetricAttrs()
		if _, err := provider.GenerateSymmetricKey(ctx, attrs); err != nil {
			t.Fatalf("GenerateSymmetricKey: %v", err)
		}
		before := rotationSecret(t, provider, attrs)

		if _, err := ks.RotateKey(ctx, attrs); !errors.Is(err, xkms.ErrSymmetricNotSupported) {
			t.Errorf("RotateKey error = %v, want %v", err, xkms.ErrSymmetricNotSupported)
		}

		if !bytes.Equal(before, rotationSecret(t, provider, attrs)) {
			t.Error("the provider no longer holds the old symmetric key")
		}
	})
}

// TestCompositeRotateKey_ReplacesTheKeyAndLeavesNoOther rotates keys that can
// be rotated: the name holds a new key and nothing is left beside it.
func TestCompositeRotateKey_ReplacesTheKeyAndLeavesNoOther(t *testing.T) {
	ctx := context.Background()

	t.Run("asymmetric", func(t *testing.T) {
		provider := newRotationProvider(t)
		ks := newRotationKeyStore(t, provider)
		attrs := rotationECDSAAttrs()
		if _, err := ks.GenerateECDSA(ctx, attrs); err != nil {
			t.Fatalf("GenerateECDSA: %v", err)
		}
		before := rotationPublicKey(t, ks, attrs)

		if _, err := ks.RotateKey(ctx, attrs); err != nil {
			t.Fatalf("RotateKey: %v", err)
		}

		requireOnlyKey(t, provider, attrs.CN)
		if rotationSamePublicKey(before, rotationPublicKey(t, ks, attrs)) {
			t.Error("GetKey still returns the old key")
		}
	})

	t.Run("symmetric", func(t *testing.T) {
		provider := newRotationProvider(t)
		ks := newRotationKeyStore(t, provider)
		attrs := rotationSymmetricAttrs()
		if _, err := provider.GenerateSymmetricKey(ctx, attrs); err != nil {
			t.Fatalf("GenerateSymmetricKey: %v", err)
		}
		before := rotationSecret(t, provider, attrs)

		if _, err := ks.RotateKey(ctx, attrs); err != nil {
			t.Fatalf("RotateKey: %v", err)
		}

		requireOnlyKey(t, provider, attrs.CN)
		if bytes.Equal(before, rotationSecret(t, provider, attrs)) {
			t.Error("the provider still holds the old symmetric key")
		}
	})
}

// TestCompositeRotateKey_RefusedDeleteKeepsTheOldKey rotates a name the
// provider does not delete: the refusal is reported, the old key stays and no
// temporary key is left behind.
func TestCompositeRotateKey_RefusedDeleteKeepsTheOldKey(t *testing.T) {
	ctx := context.Background()
	provider := newRotationProvider(t)
	ks := newRotationKeyStore(t, provider)
	attrs := rotationECDSAAttrs()
	if _, err := ks.GenerateECDSA(ctx, attrs); err != nil {
		t.Fatalf("GenerateECDSA: %v", err)
	}
	before := rotationPublicKey(t, ks, attrs)

	provider.failDelete = func(cn string) error {
		if cn == attrs.CN {
			return errRotationDelete
		}
		return nil
	}
	if _, err := ks.RotateKey(ctx, attrs); !errors.Is(err, errRotationDelete) {
		t.Errorf("RotateKey error = %v, want %v", err, errRotationDelete)
	}

	requireOnlyKey(t, provider, attrs.CN)
	if !rotationSamePublicKey(before, rotationPublicKey(t, ks, attrs)) {
		t.Error("GetKey no longer returns the old key")
	}
}

// TestCompositeRotateKey_CancelledCallerKeepsAKey cancels the caller while the
// provider generates. A cancellation before the old key is deleted keeps that
// key; one after it does not stop the new key from being made.
func TestCompositeRotateKey_CancelledCallerKeepsAKey(t *testing.T) {
	tests := []struct {
		name     string
		cancelOn func(cn, rotated string) bool
		wantErr  error
		wantSame bool
	}{
		{
			name:     "before the old key is deleted",
			cancelOn: func(cn, rotated string) bool { return cn != rotated },
			wantErr:  context.Canceled,
			wantSame: true,
		},
		{
			name:     "after the old key is deleted",
			cancelOn: func(cn, rotated string) bool { return cn == rotated },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := newRotationProvider(t)
			ks := newRotationKeyStore(t, provider)
			attrs := rotationECDSAAttrs()
			if _, err := ks.GenerateECDSA(context.Background(), attrs); err != nil {
				t.Fatalf("GenerateECDSA: %v", err)
			}
			before := rotationPublicKey(t, ks, attrs)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			provider.failGenerate = func(cn string) error {
				if tt.cancelOn(cn, attrs.CN) {
					cancel()
				}
				return nil
			}
			if _, err := ks.RotateKey(ctx, attrs); !errors.Is(err, tt.wantErr) {
				t.Errorf("RotateKey error = %v, want %v", err, tt.wantErr)
			}
			if ctx.Err() == nil {
				t.Fatal("the caller was never cancelled")
			}

			requireOnlyKey(t, provider, attrs.CN)
			if same := rotationSamePublicKey(before, rotationPublicKey(t, ks, attrs)); same != tt.wantSame {
				t.Errorf("GetKey returns the old key = %t, want %t", same, tt.wantSame)
			}
		})
	}
}

// slotProvider is a provider on a PIV token.
type slotProvider struct {
	*rotationProvider
}

func (p *slotProvider) SlotModel() pivcert.SlotModel { return struct{ pivcert.SlotModel }{} }

// oneSlotProvider keeps every key in one place, whatever its name.
type oneSlotProvider struct {
	*rotationProvider
	slot *types.KeyAttributes
}

func (p *oneSlotProvider) GetKey(ctx context.Context, _ *types.KeyAttributes) (crypto.PrivateKey, error) {
	return p.rotationProvider.GetKey(ctx, p.slot)
}

// typedProvider is a provider that reports another type, answers as the
// provider of that type does, and counts the calls of its own RotateKey.
type typedProvider struct {
	*rotationProvider
	typ       types.BackendType
	rotateErr error
	rotations int
}

func (p *typedProvider) Type() types.BackendType { return p.typ }

// GetKey returns the bare public key where the provider is Vault, which hands
// out no private key and no signer in its place.
func (p *typedProvider) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := p.rotationProvider.GetKey(ctx, attrs)
	if err != nil || p.typ != types.BackendTypeVault {
		return key, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%T is not a crypto.Signer", key)
	}
	return signer.Public(), nil
}

// GenerateSymmetricKey replaces the key that has the name where the provider
// is Azure Key Vault, which adds a version of the secret.
func (p *typedProvider) GenerateSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	if p.typ != types.BackendTypeAzureKV {
		return p.rotationProvider.GenerateSymmetricKey(ctx, attrs)
	}
	p.generated = append(p.generated, attrs.CN)
	if p.failGenerate != nil {
		if err := p.failGenerate(attrs.CN); err != nil {
			return nil, err
		}
	}
	if err := p.SymmetricKeyProvider.DeleteKey(ctx, attrs); err != nil && !errors.Is(err, backend.ErrKeyNotFound) {
		return nil, err
	}
	return p.SymmetricKeyProvider.GenerateSymmetricKey(ctx, attrs)
}

func (p *typedProvider) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	p.rotations++
	if p.rotateErr != nil {
		return p.rotateErr
	}
	return p.rotationProvider.RotateKey(ctx, attrs)
}

// TestCompositeRotateKey_RefusesAKeyThatIsNotHeldByName rotates keys for which
// a temporary key would take the old key's place, or whose token another
// process may be rotating too. Nothing may be generated for them.
func TestCompositeRotateKey_RefusesAKeyThatIsNotHeldByName(t *testing.T) {
	tests := []struct {
		name  string
		attrs *types.KeyAttributes
		wrap  func(p *rotationProvider, attrs *types.KeyAttributes) types.KeyProvider
	}{
		{
			name:  "PIV token",
			attrs: rotationECDSAAttrs(),
			wrap: func(p *rotationProvider, _ *types.KeyAttributes) types.KeyProvider {
				return &slotProvider{rotationProvider: p}
			},
		},
		{
			name:  "one configured slot",
			attrs: rotationECDSAAttrs(),
			wrap: func(p *rotationProvider, attrs *types.KeyAttributes) types.KeyProvider {
				return &oneSlotProvider{rotationProvider: p, slot: attrs}
			},
		},
		{
			name:  "PKCS#11 secret key",
			attrs: rotationSymmetricAttrs(),
			wrap: func(p *rotationProvider, _ *types.KeyAttributes) types.KeyProvider {
				return &typedProvider{rotationProvider: p, typ: types.BackendTypePKCS11}
			},
		},
		{
			name:  "secret key on a PIV token",
			attrs: rotationSymmetricAttrs(),
			wrap: func(p *rotationProvider, _ *types.KeyAttributes) types.KeyProvider {
				return &slotProvider{rotationProvider: p}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			provider := newRotationProvider(t)
			var err error
			if tt.attrs.IsSymmetric() {
				_, err = provider.GenerateSymmetricKey(ctx, tt.attrs)
			} else {
				_, err = provider.GenerateKey(ctx, tt.attrs)
			}
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			provider.generated = nil
			ks := newRotationKeyStore(t, tt.wrap(provider, tt.attrs))

			if _, err := ks.RotateKey(ctx, tt.attrs); !errors.Is(err, backend.ErrOperationNotSupported) {
				t.Errorf("RotateKey error = %v, want %v", err, backend.ErrOperationNotSupported)
			}

			if len(provider.generated) != 0 {
				t.Errorf("generated %q, want nothing", provider.generated)
			}
			requireOnlyKey(t, provider, tt.attrs.CN)
		})
	}
}

// TestCompositeRotateKey_FailedLookupKeepsTheOldKey rotates a key when the
// provider cannot say whether the temporary name is free. The rotation reports
// the provider's error and generates and deletes nothing.
func TestCompositeRotateKey_FailedLookupKeepsTheOldKey(t *testing.T) {
	ctx := context.Background()
	provider := newRotationProvider(t)
	ks := newRotationKeyStore(t, provider)
	attrs := rotationECDSAAttrs()
	if _, err := ks.GenerateECDSA(ctx, attrs); err != nil {
		t.Fatalf("GenerateECDSA: %v", err)
	}
	before := rotationPublicKey(t, ks, attrs)
	provider.generated = nil

	provider.failGet = func(cn string) error {
		if cn != attrs.CN {
			return errRotationLookup
		}
		return nil
	}
	if _, err := ks.RotateKey(ctx, attrs); !errors.Is(err, errRotationLookup) {
		t.Errorf("RotateKey error = %v, want %v", err, errRotationLookup)
	}

	if len(provider.generated) != 0 {
		t.Errorf("generated %q, want nothing", provider.generated)
	}
	requireOnlyKey(t, provider, attrs.CN)
	if !rotationSamePublicKey(before, rotationPublicKey(t, ks, attrs)) {
		t.Error("GetKey no longer returns the old key")
	}
}

// TestCompositeRotateKey_SecretVersion rotates a symmetric key that Azure Key
// Vault holds as a secret. The new key is a version of the same secret: no
// other secret is set, and the old key stays when the new one cannot be set.
func TestCompositeRotateKey_SecretVersion(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*typedProvider, xkms.Backend, *types.KeyAttributes, []byte) {
		t.Helper()
		provider := &typedProvider{rotationProvider: newRotationProvider(t), typ: types.BackendTypeAzureKV}
		ks := newRotationKeyStore(t, provider)
		attrs := rotationSymmetricAttrs()
		if _, err := provider.GenerateSymmetricKey(ctx, attrs); err != nil {
			t.Fatalf("GenerateSymmetricKey: %v", err)
		}
		provider.generated = nil
		return provider, ks, attrs, rotationSecret(t, provider, attrs)
	}
	requireOneSecret := func(t *testing.T, provider *typedProvider, cn string) {
		t.Helper()
		if len(provider.generated) != 1 || provider.generated[0] != cn {
			t.Errorf("secrets set: %q, want only %q", provider.generated, cn)
		}
		requireOnlyKey(t, provider, cn)
	}

	t.Run("rotated", func(t *testing.T) {
		provider, ks, attrs, before := setup(t)
		key, err := ks.RotateKey(ctx, attrs)
		if err != nil {
			t.Fatalf("RotateKey: %v", err)
		}
		if _, ok := key.(types.SymmetricKey); !ok {
			t.Errorf("RotateKey returned %T, not a types.SymmetricKey", key)
		}
		requireOneSecret(t, provider, attrs.CN)
		if bytes.Equal(before, rotationSecret(t, provider, attrs)) {
			t.Error("the provider still returns the old symmetric key")
		}
	})

	t.Run("new version cannot be set", func(t *testing.T) {
		provider, ks, attrs, before := setup(t)
		provider.failGenerate = func(cn string) error {
			if cn == attrs.CN {
				return errRotationGenerate
			}
			return nil
		}
		if _, err := ks.RotateKey(ctx, attrs); !errors.Is(err, errRotationGenerate) {
			t.Errorf("RotateKey error = %v, want %v", err, errRotationGenerate)
		}
		requireOneSecret(t, provider, attrs.CN)
		if !bytes.Equal(before, rotationSecret(t, provider, attrs)) {
			t.Error("the provider no longer returns the old symmetric key")
		}
	})
}

// TestCompositeRotateKey_ProviderRotation has the providers that keep the old
// key when they fail rotate it themselves, and no other provider.
func TestCompositeRotateKey_ProviderRotation(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		typ       types.BackendType
		symmetric bool
		own       bool
	}{
		{types.BackendTypeGCPKMS, false, true},
		{types.BackendTypeGCPKMS, true, true},
		{types.BackendTypeVault, false, true},
		{types.BackendTypeVault, true, true},
		{types.BackendTypeAWSKMS, false, false},
		{types.BackendTypeAWSKMS, true, true},
		{types.BackendTypeAzureKV, false, true},
		{types.BackendTypeAzureKV, true, false},
		{types.BackendTypeSoftware, false, false},
		{types.BackendTypeSoftware, true, false},
		{types.BackendTypePKCS11, false, false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s symmetric=%t", tt.typ, tt.symmetric), func(t *testing.T) {
			provider := &typedProvider{rotationProvider: newRotationProvider(t), typ: tt.typ}
			ks := newRotationKeyStore(t, provider)
			attrs := rotationECDSAAttrs()
			generate := func() error { _, err := provider.GenerateKey(ctx, attrs); return err }
			if tt.symmetric {
				attrs = rotationSymmetricAttrs()
				generate = func() error { _, err := provider.GenerateSymmetricKey(ctx, attrs); return err }
			}

			// A name the provider does not hold is refused.
			if _, err := ks.RotateKey(ctx, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
				t.Errorf("RotateKey of a missing key: error = %v, want %v", err, backend.ErrKeyNotFound)
			}
			if provider.rotations != 0 {
				t.Errorf("the provider rotated a missing key")
			}

			if err := generate(); err != nil {
				t.Fatalf("generate: %v", err)
			}
			provider.generated = nil
			key, err := ks.RotateKey(ctx, attrs)
			if err != nil {
				t.Fatalf("RotateKey: %v", err)
			}
			if key == nil {
				t.Error("RotateKey returned no key")
			}
			if own := provider.rotations == 1; own != tt.own {
				t.Errorf("the provider's own RotateKey was called = %t, want %t", own, tt.own)
			}
			if own := len(provider.generated) == 0; own != tt.own {
				t.Errorf("the keystore generated %q, own rotation = %t", provider.generated, tt.own)
			}
			requireOnlyKey(t, provider, attrs.CN)

			if !tt.own {
				return
			}
			provider.rotateErr = errRotationGenerate
			if _, err := ks.RotateKey(ctx, attrs); !errors.Is(err, errRotationGenerate) {
				t.Errorf("RotateKey error = %v, want %v", err, errRotationGenerate)
			}
			requireOnlyKey(t, provider, attrs.CN)
		})
	}
}
