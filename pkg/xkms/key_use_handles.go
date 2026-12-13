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

package xkms

import (
	"context"
	"crypto"
	"errors"
	"io"

	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ErrKeyHandleKeyChanged is returned by a Signer or Decrypter handle whose
// key's current version is no longer the key the handle's Public reported:
// the handle never signs or decrypts under a key its caller never saw.
var ErrKeyHandleKeyChanged = errors.New("xkms: the key behind this handle has changed since it was obtained")

// gatedKeyHandle is the key a Signer or Decrypter handle names: every
// cryptographic operation through the handle is one use of that key,
// admitted, charged and audited by the shared key-use gate at the time it
// runs, so a handle retained after the audit sink is removed or fails is
// refused like any other use.
type gatedKeyHandle struct {
	ctx   context.Context
	b     Backend
	attrs *types.KeyAttributes
	pub   crypto.PublicKey
}

func newGatedKeyHandle(ctx context.Context, b Backend, attrs *types.KeyAttributes, pub crypto.PublicKey) (gatedKeyHandle, error) {
	pinned, err := copyPublicKey(pub)
	if err != nil {
		return gatedKeyHandle{}, &ErrCryptoOperation{Operation: "pin key handle public key", Err: err}
	}
	a := *attrs
	return gatedKeyHandle{ctx: context.WithoutCancel(ctx), b: b, attrs: &a, pub: pinned}, nil
}

// Public returns a copy of the key's public half.
func (h gatedKeyHandle) Public() crypto.PublicKey {
	pub, err := copyPublicKey(h.pub)
	if err != nil {
		return nil
	}
	return pub
}

// samePublic reports whether the backend key in use is the one the handle
// pinned.
func (h gatedKeyHandle) samePublic(pub crypto.PublicKey) bool {
	eq, ok := pub.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(h.pub)
}

// gatedSigner is the crypto.Signer the package Signer helpers return.
type gatedSigner struct{ gatedKeyHandle }

// Sign signs digest as one gated use of the handle's key.
func (s gatedSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	var sig []byte
	err := gateHelperAttrsUse(s.ctx, s.b, s.attrs, keypolicy.OpSign, helperCurrent, nil, func(b Backend, attrs *types.KeyAttributes) error {
		signer, err := b.Signer(s.ctx, attrs)
		if err != nil {
			return &ErrCryptoOperation{Operation: "signer", Err: err}
		}
		if !s.samePublic(signer.Public()) {
			return ErrKeyHandleKeyChanged
		}
		sig, err = signer.Sign(rand, digest, opts)
		return err
	}, uint64(len(digest)))
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// gatedDecrypter is the crypto.Decrypter the package Decrypter helpers
// return.
type gatedDecrypter struct{ gatedKeyHandle }

// Decrypt decrypts msg as one gated use of the handle's key.
func (d gatedDecrypter) Decrypt(rand io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	var plaintext []byte
	err := gateHelperAttrsUse(d.ctx, d.b, d.attrs, keypolicy.OpDecrypt, helperCurrent, nil, func(b Backend, attrs *types.KeyAttributes) error {
		decrypter, err := b.Decrypter(d.ctx, attrs)
		if err != nil {
			return &ErrCryptoOperation{Operation: "decrypter", Err: err}
		}
		if !d.samePublic(decrypter.Public()) {
			return ErrKeyHandleKeyChanged
		}
		plaintext, err = decrypter.Decrypt(rand, msg, opts)
		return err
	}, uint64(len(msg)))
	if err != nil {
		clear(plaintext)
		return nil, err
	}
	return plaintext, nil
}
