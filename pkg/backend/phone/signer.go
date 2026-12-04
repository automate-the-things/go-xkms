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

package phone

import (
	"context"
	"crypto"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
)

// phoneAlgorithmHashes maps each phone signature algorithm to the hash it
// is defined over. The phone key is bound to its algorithm, so a digest of
// another hash cannot be signed.
var phoneAlgorithmHashes = map[string]crypto.Hash{
	"RS256": crypto.SHA256, "RS384": crypto.SHA384, "RS512": crypto.SHA512,
	"PS256": crypto.SHA256, "PS384": crypto.SHA384, "PS512": crypto.SHA512,
	"ES256": crypto.SHA256, "ES384": crypto.SHA384, "ES512": crypto.SHA512,
}

// checkHash refuses, with backend.ErrInvalidAlgorithm, a digest whose hash
// (opts) differs from the hash of the key's algorithm, or an RSA request
// whose padding differs from the key's, rather than letting the phone sign
// it as its own algorithm.
func (s *phoneSigner) checkHash(opts crypto.SignerOpts) error {
	if opts == nil || opts.HashFunc() == 0 {
		return nil
	}
	want, ok := phoneAlgorithmHashes[s.algorithm]
	if ok && want != opts.HashFunc() {
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("phone key algorithm %s cannot sign a %s digest", s.algorithm, opts.HashFunc())}
	}
	// An RSA phone key is bound to its padding as well: PS* signs PSS only,
	// RS* PKCS#1 v1.5 only, so a request for the other padding is refused
	// rather than answered with a signature the caller cannot verify.
	_, pssRequested := opts.(*rsa.PSSOptions)
	pssKey := strings.HasPrefix(s.algorithm, "PS")
	pkcs1Key := strings.HasPrefix(s.algorithm, "RS")
	if (pssKey && !pssRequested) || (pkcs1Key && pssRequested) {
		padding := "PKCS#1 v1.5"
		if pssRequested {
			padding = "PSS"
		}
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("phone key algorithm %s cannot sign with %s padding", s.algorithm, padding)}
	}
	return nil
}

// phoneSigner implements crypto.Signer by proxying sign operations to the phone.
// The private key never leaves the phone's secure hardware (TEE/StrongBox).
type phoneSigner struct {
	backend   *Backend
	keyID     string
	algorithm string           // "ES256", "ES384", "ES512", "RS256", etc.
	pubKey    crypto.PublicKey // Cached public key from phone
}

// Compile-time interface assertion.
var _ crypto.Signer = (*phoneSigner)(nil)

// newPhoneSigner creates a new phoneSigner that proxies signing operations to
// the Android phone via the Backend's Noise-encrypted JSON-RPC channel.
func newPhoneSigner(backend *Backend, keyID, algorithm string, pubKey crypto.PublicKey) *phoneSigner {
	return &phoneSigner{
		backend:   backend,
		keyID:     keyID,
		algorithm: algorithm,
		pubKey:    pubKey,
	}
}

// Public returns the cached public key corresponding to the private key held
// on the phone's secure hardware.
func (s *phoneSigner) Public() crypto.PublicKey {
	return s.pubKey
}

// Compile-time assertion: the phone signs messages, not digests.
var _ crypto.MessageSigner = (*phoneSigner)(nil)

// SignMessage sends msg to the phone in a local.sign request. The phone app
// hashes the data it receives with its key's algorithm hash (SHA256withECDSA
// for ES256, and so on) and local.sign has no prehashed marker, so the
// message, not its digest, is what it must receive. opts names the hash the
// caller expects; a hash or padding other than the key's is refused.
func (s *phoneSigner) SignMessage(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.sign(msg, opts)
}

// Sign sends digest to the phone as local.sign data. The phone hashes what
// it receives, so a hashed digest is signed over its own hash: callers that
// hold the message must use SignMessage (crypto.SignMessage picks it).
func (s *phoneSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.sign(digest, opts)
}

// sign sends data to the phone in a local.sign request and returns the
// signature, refused unless the phone signed with the key's algorithm.
func (s *phoneSigner) sign(data []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := s.checkHash(opts); err != nil {
		return nil, err
	}
	params := pairingproto.LocalSignParams{
		KeyID:     s.keyID,
		Data:      data,
		Algorithm: s.algorithm,
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.backend.config.RequestTimeout)
	defer cancel()

	resp, err := s.backend.sendLocalRequest(ctx, pairingproto.MethodLocalSign, params)
	if err != nil {
		// The phone's own algorithm refusal is a capability refusal, not a
		// signing failure: keep its cause and add the shared sentinel the
		// callers map to an unsupported-algorithm reply.
		if errors.Is(err, ErrUnsupportedAlgorithm) {
			return nil, &errs.Joined{Lead: err, Cause: backend.ErrInvalidAlgorithm}
		}
		return nil, ErrSigningFailed
	}

	result, err := pairingproto.DecodeResult[pairingproto.LocalSignResult](resp)
	if err != nil {
		return nil, ErrInvalidResponse
	}

	// The caller labels the bytes with the algorithm it asked for, so a
	// signature the phone made with another algorithm (or did not name) is
	// refused rather than returned under the wrong label.
	if result.Algorithm != s.algorithm {
		return nil, &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("phone signed with algorithm %q, requested %s", result.Algorithm, s.algorithm)}
	}

	return result.Signature, nil
}
