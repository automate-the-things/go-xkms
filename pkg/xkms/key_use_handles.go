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
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"io"
	"reflect"

	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// errKeyHandleKeyChanged is returned by a Signer or Decrypter handle whose
// key's current version is no longer the key the handle's Public reported:
// the handle never signs or decrypts under a key its caller never saw. The
// gate records it as a version-unavailable denial.
var errKeyHandleKeyChanged = errors.New("xkms: the key behind this handle has changed since it was obtained")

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
	pinned, err := copyHandlePublicKey(pub)
	if err != nil {
		return gatedKeyHandle{}, &ErrCryptoOperation{Operation: "pin key handle public key", Err: err}
	}
	a := *attrs
	return gatedKeyHandle{ctx: context.WithoutCancel(ctx), b: b, attrs: &a, pub: pinned}, nil
}

// copyHandlePublicKey returns a copy of pub that shares no memory with it.
// A key x509 can encode is copied through its PKIX form; raw key bytes (a
// FROST group key) and an ML-DSA key's bytes are copied; any other
// representation a provider returns is kept as the provider's value.
func copyHandlePublicKey(pub crypto.PublicKey) (crypto.PublicKey, error) {
	switch p := pub.(type) {
	case nil:
		return nil, errors.New("the key has no public half")
	case []byte:
		return bytes.Clone(p), nil
	case *quantum.MLDSAPublicKey:
		if p == nil {
			return nil, errors.New("the key has no public half")
		}
		return &quantum.MLDSAPublicKey{Algorithm: p.Algorithm, Key: bytes.Clone(p.Key)}, nil
	case quantum.MLDSAPublicKey:
		return quantum.MLDSAPublicKey{Algorithm: p.Algorithm, Key: bytes.Clone(p.Key)}, nil
	}
	if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		return x509.ParsePKIXPublicKey(der)
	}
	return pub, nil
}

// Public returns a copy of the key's public half.
func (h gatedKeyHandle) Public() crypto.PublicKey {
	pub, err := copyHandlePublicKey(h.pub)
	if err != nil {
		return nil
	}
	return pub
}

// samePublic reports whether the backend key in use is the one the handle
// pinned.
func (h gatedKeyHandle) samePublic(pub crypto.PublicKey) bool {
	if eq, ok := pub.(interface{ Equal(crypto.PublicKey) bool }); ok {
		return eq.Equal(h.pub)
	}
	if raw, ok := pub.([]byte); ok {
		pinned, ok := h.pub.([]byte)
		return ok && bytes.Equal(raw, pinned)
	}
	return reflect.DeepEqual(pub, h.pub)
}

// versionAttrs is the attributes the version the gate selected is opened
// with: its stored record never holds the key password, so the caller's
// password, given when the handle was obtained, is carried onto it.
func (h gatedKeyHandle) versionAttrs(attrs *types.KeyAttributes) *types.KeyAttributes {
	return withCallerPassword(attrs, h.attrs)
}

// gatedSigner is the crypto.Signer the package Signer helpers return.
type gatedSigner struct{ gatedKeyHandle }

// Sign signs digest as one gated use of the handle's key. The backend
// signer is opened and checked against the pinned public key inside the
// decision, before the use is charged: a handle whose key changed spends
// none of the replacement key's allowance.
func (s gatedSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.sign(uint64(len(digest)), opts, func(signer crypto.Signer) ([]byte, error) {
		return signer.Sign(rand, digest, opts)
	})
}

// SignMessage implements crypto.MessageSigner: it signs the whole message as
// one gated use of the handle's key, for a backend that hashes the message
// itself (a phone key). Any other backend signer is given the digest, as by
// Sign, and the use is charged as Sign's is.
func (s gatedSigner) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	opts = messageOpts(opts)
	charge := uint64(len(msg))
	if h := opts.HashFunc(); h.Available() {
		charge = uint64(h.Size())
	}
	return s.sign(charge, opts, func(signer crypto.Signer) ([]byte, error) {
		return crypto.SignMessage(signer, rand, msg, opts)
	})
}

// messageOpts returns opts, or crypto.Hash(0) for none: crypto.SignMessage
// reads the hash of the options it is given.
func messageOpts(opts crypto.SignerOpts) crypto.SignerOpts {
	if opts == nil {
		return crypto.Hash(0)
	}
	return opts
}

// sign runs signWith on the handle's checked backend signer as one gated use
// that charges size bytes. The key-service-signature policies are asked about
// the signature opts name, and the signer they judged is the one that signs.
func (s gatedSigner) sign(size uint64, opts crypto.SignerOpts, signWith func(crypto.Signer) ([]byte, error)) ([]byte, error) {
	var (
		checked crypto.Signer
		sig     []byte
	)
	check := func(b Backend, attrs *types.KeyAttributes) error {
		attrs = s.versionAttrs(attrs)
		judged, err := judgeSigner(s.ctx, b, attrs, handleSignatureRequest(attrs, opts))
		if err != nil {
			return err
		}
		signer, err := judged.open(s.ctx, b, attrs)
		if err != nil {
			return err
		}
		if !s.samePublic(signer.Public()) {
			return errKeyHandleKeyChanged
		}
		checked = signer
		return nil
	}
	err := gateHelperAttrsUseChecked(s.ctx, s.b, s.attrs, keypolicy.OpSign, helperCurrent, nil, check, func(b Backend, attrs *types.KeyAttributes) error {
		if checked == nil {
			return errKeyHandleKeyChanged
		}
		var err error
		sig, err = signWith(checked)
		return err
	}, size)
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// gatedDecrypter is the crypto.Decrypter the package Decrypter helpers
// return.
type gatedDecrypter struct{ gatedKeyHandle }

// Decrypt decrypts msg as one gated use of the handle's key, its backend
// decrypter checked against the pinned public key before the use is
// charged, as Sign's signer is.
func (d gatedDecrypter) Decrypt(rand io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	var (
		checked   crypto.Decrypter
		plaintext []byte
	)
	check := func(b Backend, attrs *types.KeyAttributes) error {
		decrypter, err := b.Decrypter(d.ctx, d.versionAttrs(attrs))
		if err != nil {
			return &ErrCryptoOperation{Operation: "decrypter", Err: err}
		}
		if !d.samePublic(decrypter.Public()) {
			return errKeyHandleKeyChanged
		}
		checked = decrypter
		return nil
	}
	err := gateHelperAttrsUseChecked(d.ctx, d.b, d.attrs, keypolicy.OpDecrypt, helperCurrent, nil, check, func(b Backend, attrs *types.KeyAttributes) error {
		if checked == nil {
			return errKeyHandleKeyChanged
		}
		var err error
		plaintext, err = checked.Decrypt(rand, msg, opts)
		return err
	}, uint64(len(msg)))
	if err != nil {
		clear(plaintext)
		return nil, err
	}
	return plaintext, nil
}
