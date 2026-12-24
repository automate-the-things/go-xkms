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

package xkms

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/jeremyhahn/go-qrdb/pkg/keywrap"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// KeyWrapProviderID is the go-qrdb key-wrap provider ID go-xkms registers.
// go-qrdb stores it beside every DEK this provider wraps and resolves it
// again to unwrap.
const KeyWrapProviderID = "xkms"

// keyWrapFormat is the envelope version Wrap writes and Unwrap accepts.
const keyWrapFormat = 1

// keyWrapAADPrefix starts the additional data every wrap binds; the key
// reference follows it, so a wrapped DEK opens only under the reference it
// was wrapped for.
const keyWrapAADPrefix = "go-xkms/keywrap/v1:"

// ErrKeyWrapUnbound reports a KeyWrapProvider used before Bind gave it the
// key service.
var ErrKeyWrapUnbound = errors.New("xkms key-wrap provider: no key service bound")

// KeyWrapWrapFailedError is go-qrdb's keywrap.WrapFailedError, re-exported so
// callers match a KeyWrapProvider wrap failure without importing go-qrdb.
type KeyWrapWrapFailedError = keywrap.WrapFailedError

// KeyWrapUnwrapFailedError is go-qrdb's keywrap.UnwrapFailedError, the one
// detail-free error every KeyWrapProvider unwrap failure answers.
type KeyWrapUnwrapFailedError = keywrap.UnwrapFailedError

// KeyWrapCipher is the part of XKMSService a KeyWrapProvider calls.
type KeyWrapCipher interface {
	Encrypt(ctx context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error)
	Decrypt(ctx context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error)
}

// KeyWrapProvider is the KEK go-xkms supplies to go-qrdb: a keywrap.Provider
// that wraps a data-encrypting key under the go-xkms key its key reference
// names, through the key service's Encrypt and Decrypt. The KEK never leaves
// the key's backend, and the key service's tenant scope and key policy apply
// to the context go-qrdb passes. go-qrdb's tenant DEK keyring defaults the key
// reference to the tenant ID, so each tenant's DEKs wrap under its own key.
//
// xkmsd builds the qrdb node before the key service exists, so the provider
// is created unbound and Bind hands it the service later. Safe for concurrent
// use.
type KeyWrapProvider struct {
	backend string

	mu     sync.RWMutex
	cipher KeyWrapCipher
}

var _ keywrap.Provider = (*KeyWrapProvider)(nil)

// NewKeyWrapProvider returns an unbound provider whose key references name
// keys in backend; empty means the key service's default backend.
func NewKeyWrapProvider(backend string) *KeyWrapProvider {
	return &KeyWrapProvider{backend: backend}
}

// Bind hands the provider the key service it wraps and unwraps through.
func (p *KeyWrapProvider) Bind(c KeyWrapCipher) {
	p.mu.Lock()
	p.cipher = c
	p.mu.Unlock()
}

// ProviderID returns KeyWrapProviderID.
func (p *KeyWrapProvider) ProviderID() string { return KeyWrapProviderID }

// keyWrapEnvelope is what Wrap returns: the key service's AEAD output with
// the key version that produced it.
type keyWrapEnvelope struct {
	Format       int    `json:"f"`
	KeyVersion   uint32 `json:"v,omitempty"`
	Nonce        []byte `json:"n,omitempty"`
	Tag          []byte `json:"t,omitempty"`
	GCMNonceMode string `json:"m,omitempty"`
	Ciphertext   []byte `json:"c"`
}

// Wrap encrypts dek under the go-xkms key keyRef names.
func (p *KeyWrapProvider) Wrap(ctx context.Context, keyRef string, dek []byte) ([]byte, error) {
	c := p.bound()
	if c == nil {
		return nil, &keywrap.WrapFailedError{Err: ErrKeyWrapUnbound}
	}
	if keyRef == "" {
		return nil, &keywrap.WrapFailedError{Err: &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "empty key-wrap key reference"}}
	}
	resp, err := c.Encrypt(ctx, &transport.EncryptRequest{
		Backend:        p.backend,
		KeyID:          keyRef,
		Plaintext:      dek,
		AdditionalData: keyWrapAAD(keyRef),
	})
	if err != nil {
		return nil, &keywrap.WrapFailedError{Err: err}
	}
	wrapped, err := json.Marshal(keyWrapEnvelope{
		Format:       keyWrapFormat,
		KeyVersion:   resp.KeyVersion,
		Nonce:        resp.Nonce,
		Tag:          resp.Tag,
		GCMNonceMode: resp.GCMNonceMode,
		Ciphertext:   resp.Ciphertext,
	})
	if err != nil {
		return nil, &keywrap.WrapFailedError{Err: err}
	}
	return wrapped, nil
}

// Unwrap decrypts wrapped, returned by Wrap under the same keyRef. A wrong
// key, a missing key, a key outside the caller's tenant and tampered bytes
// all answer *keywrap.UnwrapFailedError, so the result is no key oracle.
func (p *KeyWrapProvider) Unwrap(ctx context.Context, keyRef string, wrapped []byte) ([]byte, error) {
	c := p.bound()
	if c == nil {
		return nil, ErrKeyWrapUnbound
	}
	var env keyWrapEnvelope
	if keyRef == "" || json.Unmarshal(wrapped, &env) != nil || env.Format != keyWrapFormat {
		return nil, &keywrap.UnwrapFailedError{}
	}
	resp, err := c.Decrypt(ctx, &transport.DecryptRequest{
		Backend:        p.backend,
		KeyID:          keyRef,
		Ciphertext:     env.Ciphertext,
		Nonce:          env.Nonce,
		Tag:            env.Tag,
		GCMNonceMode:   env.GCMNonceMode,
		AdditionalData: keyWrapAAD(keyRef),
		KeyVersion:     env.KeyVersion,
	})
	if err != nil {
		return nil, &keywrap.UnwrapFailedError{}
	}
	return resp.Plaintext, nil
}

func (p *KeyWrapProvider) bound() KeyWrapCipher {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cipher
}

func keyWrapAAD(keyRef string) []byte {
	return []byte(keyWrapAADPrefix + keyRef)
}
