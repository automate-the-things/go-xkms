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

// Package dektest provides a stand-in for go-qrdb's data-encryption keyring,
// for tests of what is stored under it.
package dektest

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"
)

// ErrAuthenticationFailed is returned for a ciphertext that does not open for
// the tenant and associated data of the request.
var ErrAuthenticationFailed = errors.New("dektest: ciphertext authentication failed")

// Keyring is a transport.DEKClient that encrypts and decrypts under one
// AES-256-GCM key held in memory. As go-qrdb's keyring does, it binds the
// tenant and the associated data, so a ciphertext opens with no other. The
// remaining DEKClient methods are not implemented and panic.
type Keyring struct {
	transport.DEKClient
	aead cipher.AEAD

	mu          sync.Mutex
	unavailable error
}

// New returns a Keyring under a random key.
func New(t testing.TB) *Keyring {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	aead, err := cipher.NewGCMWithRandomNonce(block)
	require.NoError(t, err)
	return &Keyring{aead: aead}
}

// SetUnavailable makes every following call fail with err; nil ends that.
func (k *Keyring) SetUnavailable(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.unavailable = err
}

func (k *Keyring) check(ctx context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.unavailable != nil {
		return k.unavailable
	}
	return ctx.Err()
}

// TenantDEKEncrypt implements transport.DEKClient.
func (k *Keyring) TenantDEKEncrypt(ctx context.Context, req *transport.TenantDEKEncryptRequest) (*transport.TenantDEKEncryptResponse, error) {
	if err := k.check(ctx); err != nil {
		return nil, err
	}
	aad, err := json.Marshal([][]byte{[]byte(req.TenantID), req.AAD})
	if err != nil {
		return nil, err
	}
	return &transport.TenantDEKEncryptResponse{Ciphertext: k.aead.Seal(nil, nil, req.Plaintext, aad), Version: 1}, nil
}

// TenantDEKDecrypt implements transport.DEKClient.
func (k *Keyring) TenantDEKDecrypt(ctx context.Context, req *transport.TenantDEKDecryptRequest) (*transport.TenantDEKDecryptResponse, error) {
	if err := k.check(ctx); err != nil {
		return nil, err
	}
	aad, err := json.Marshal([][]byte{[]byte(req.TenantID), req.AAD})
	if err != nil {
		return nil, err
	}
	plaintext, err := k.aead.Open(nil, nil, req.Ciphertext, aad)
	if err != nil {
		return nil, ErrAuthenticationFailed
	}
	return &transport.TenantDEKDecryptResponse{Plaintext: plaintext, Version: 1}, nil
}

// ServiceContext stands in for the binder of a node's service principal where
// no node is in play: it returns ctx as it is.
func ServiceContext(ctx context.Context) (context.Context, error) { return ctx, nil }
