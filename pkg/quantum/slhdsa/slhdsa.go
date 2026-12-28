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

// Package slhdsa provides SLH-DSA, the stateless hash-based digital signature
// algorithm of NIST FIPS 205, in all twelve parameter sets.
//
// The Go standard library has no SLH-DSA, so this package wraps CIRCL's
// github.com/cloudflare/circl/sign/slhdsa. Only pure SLH-DSA is offered: the
// message itself is signed, together with a context string of up to 255 bytes.
// A pre-hash (HashSLH-DSA) signature does not verify here.
//
// CIRCL is not part of the Go Cryptographic Module, so crypto/fips140.Enabled
// cannot see it and cannot refuse it on its own. New, Create and
// ParsePublicKey refuse with ErrFIPSMode instead. They are the only ways to
// obtain a usable SLHDSA or PublicKey, so no operation runs in FIPS mode.
package slhdsa

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	circl "github.com/cloudflare/circl/sign/slhdsa"

	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// MaxContextSize is the largest context string FIPS 205 allows, in bytes.
const MaxContextSize = 255

var (
	// ErrNotInitialized indicates the instance holds no key.
	ErrNotInitialized = errors.New("slhdsa: key not initialized")
	// ErrInvalidParameterSet indicates a name that is not a FIPS 205
	// parameter set.
	ErrInvalidParameterSet = errors.New("slhdsa: unknown parameter set")
	// ErrInvalidSecretKey indicates a private key of the wrong size, or one
	// whose public half does not belong to its secret half.
	ErrInvalidSecretKey = errors.New("slhdsa: invalid secret key")
	// ErrInvalidPublicKey indicates a public key of the wrong size.
	ErrInvalidPublicKey = errors.New("slhdsa: invalid public key")
	// ErrContextTooLong indicates a context string above MaxContextSize.
	ErrContextTooLong = errors.New("slhdsa: context is longer than 255 bytes")
	// ErrKeyGenerationFailed indicates key generation failed.
	ErrKeyGenerationFailed = errors.New("slhdsa: key generation failed")
	// ErrSignatureFailed indicates the signing operation failed.
	ErrSignatureFailed = errors.New("slhdsa: signature operation failed")
	// ErrFIPSMode indicates the process runs in FIPS 140 mode, in which this
	// package refuses every key. The Go Cryptographic Module has no SLH-DSA
	// to defer to, so the refusal is this package's own responsibility.
	ErrFIPSMode = errors.New("slhdsa: SLH-DSA uses cloudflare/circl, which is not part of the Go Cryptographic Module, and is refused under FIPS 140 mode")
)

// SLHDSA holds an SLH-DSA key pair of one parameter set. Once it holds a key,
// Sign, PublicKey and ExportSecretKey may be called concurrently;
// GenerateKeyPair and Clean may not run at the same time as any other method.
//
// Between calls an SLHDSA holds the private key only in sealed form. CIRCL has
// no way to wipe a key, so the copies it makes on the heap, in GenerateKeyPair, Create
// and Sign, stay there after the call until the garbage collector reuses the
// memory. Nothing in an SLHDSA refers to them.
type SLHDSA struct {
	set ParameterSet
	pk  *PublicKey
	// secret is the encoded private key, sealed in an enclave, and the only
	// place this instance keeps it. Open it only for the moment it is needed.
	secret *secure.Secret
}

// PublicKey is an SLH-DSA public key of one parameter set. It is immutable and
// safe for concurrent use.
type PublicKey struct {
	set ParameterSet
	key *circl.PublicKey
}

// resolve returns CIRCL's identifier for a parameter set. It is the one gate
// every constructor passes: it refuses FIPS mode, then an unknown name.
func resolve(set ParameterSet) (circl.ID, error) {
	if fips140.Enabled() {
		return 0, ErrFIPSMode
	}
	id, ok := circlIDs[set]
	if !ok {
		return 0, fmt.Errorf("%w: %q", ErrInvalidParameterSet, string(set))
	}
	return id, nil
}

// New returns an instance of the given parameter set that holds no key yet.
// Call GenerateKeyPair before signing.
func New(set ParameterSet) (*SLHDSA, error) {
	if _, err := resolve(set); err != nil {
		return nil, err
	}
	return &SLHDSA{set: set}, nil
}

// Create restores a key pair from the FIPS 205 encoding of its private key,
// SK.seed || SK.prf || PK.seed || PK.root, as ExportSecretKey returns it. The
// caller keeps ownership of secretKey.
//
// PK.root is computed again from the secret half and compared, which costs one
// key generation: a key whose halves do not belong together is refused here
// rather than producing signatures nobody can verify.
func Create(set ParameterSet, secretKey []byte) (*SLHDSA, error) {
	id, err := resolve(set)
	if err != nil {
		return nil, err
	}
	if len(secretKey) != set.SecretKeySize() {
		return nil, fmt.Errorf("%w: %d bytes, %s has %d", ErrInvalidSecretKey, len(secretKey), set, set.SecretKeySize())
	}

	s := &SLHDSA{set: set}
	if err := s.derive(id, secretKey[:seedMaterialSize(set)]); err != nil {
		return nil, err
	}
	derived, err := s.pk.key.MarshalBinary()
	if err != nil {
		s.Clean()
		return nil, fmt.Errorf("%w: %w", ErrInvalidSecretKey, err)
	}
	if !bytes.Equal(derived, secretKey[len(secretKey)-len(derived):]) {
		s.Clean()
		return nil, fmt.Errorf("%w: its public key does not belong to it", ErrInvalidSecretKey)
	}
	return s, nil
}

// ParsePublicKey reads the FIPS 205 encoding of a public key, PK.seed ||
// PK.root.
func ParsePublicKey(set ParameterSet, publicKey []byte) (*PublicKey, error) {
	id, err := resolve(set)
	if err != nil {
		return nil, err
	}
	if len(publicKey) != set.PublicKeySize() {
		return nil, fmt.Errorf("%w: %d bytes, %s has %d", ErrInvalidPublicKey, len(publicKey), set, set.PublicKeySize())
	}
	key := &circl.PublicKey{ID: id}
	if err := key.UnmarshalBinary(publicKey); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}
	return &PublicKey{set: set, key: key}, nil
}

// seedMaterialSize returns the size of SK.seed || SK.prf || PK.seed, the
// random input of FIPS 205 key generation: three of the four equal parts of
// an encoded private key.
func seedMaterialSize(set ParameterSet) int { return set.SecretKeySize() / 4 * 3 }

// derive computes the key pair from SK.seed || SK.prf || PK.seed and makes it
// the key this instance holds, in place of an earlier one. It drops the private
// key CIRCL builds on the way and encodes it from material instead: encoding
// CIRCL's key would leave one more copy that cannot be wiped.
func (s *SLHDSA) derive(id circl.ID, material []byte) error {
	key, _, err := circl.GenerateKey(bytes.NewReader(material), id)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyGenerationFailed, err)
	}
	pk := &PublicKey{set: s.set, key: &key}
	public, err := pk.Bytes()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyGenerationFailed, err)
	}
	// SK.seed || SK.prf || PK.seed || PK.root: material ends with PK.seed, and
	// public starts with it.
	encoded := make([]byte, s.set.SecretKeySize())
	copy(encoded, material)
	copy(encoded[len(encoded)-len(public):], public)
	// NewSecret wipes encoded.
	secret, err := secure.NewSecret(context.Background(), encoded)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyGenerationFailed, err)
	}

	s.Clean()
	s.pk = pk
	s.secret = secret
	return nil
}

// GenerateKeyPair generates a new key pair and returns the encoded public key.
// The private key stays in the instance and replaces an earlier one;
// ExportSecretKey returns it.
func (s *SLHDSA) GenerateKeyPair() ([]byte, error) {
	if s == nil || s.set == "" {
		return nil, ErrNotInitialized
	}
	id, err := resolve(s.set)
	if err != nil {
		return nil, err
	}

	material := make([]byte, seedMaterialSize(s.set))
	defer secure.Wipe(material)
	if _, err := io.ReadFull(rand.Reader, material); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyGenerationFailed, err)
	}
	if err := s.derive(id, material); err != nil {
		return nil, err
	}
	return s.pk.Bytes()
}

// Clean destroys the sealed private key and releases the key material. It
// should always be called when the instance is no longer needed. It is safe to
// call more than once, on a zero value, and on a nil receiver.
func (s *SLHDSA) Clean() {
	if s == nil {
		return
	}
	s.secret.Destroy()
	s.secret = nil
	s.pk = nil
}

// ExportSecretKey returns a copy of the encoded private key. The caller owns
// the plaintext copy and must wipe it. It returns ErrNotInitialized if the
// instance holds no key, and the cause if the sealed key cannot be read.
func (s *SLHDSA) ExportSecretKey() ([]byte, error) {
	if s == nil || s.secret == nil {
		return nil, ErrNotInitialized
	}
	buf, err := s.secret.Open(context.Background())
	if err != nil {
		return nil, fmt.Errorf("slhdsa: open the sealed private key: %w", err)
	}
	defer buf.Destroy()

	out, err := secure.CopyOut(buf)
	if err != nil {
		return nil, fmt.Errorf("slhdsa: copy the private key: %w", err)
	}
	return out, nil
}

// PublicKey returns the public half of the key pair, or nil if the instance
// holds no key.
func (s *SLHDSA) PublicKey() *PublicKey {
	if s == nil {
		return nil
	}
	return s.pk
}

// signingKey opens the sealed private key and decodes it for one signature. The
// opened buffer is destroyed before it returns; the key it returns is a copy
// CIRCL made, which cannot be wiped, so the caller must not store it.
func (s *SLHDSA) signingKey() (*circl.PrivateKey, error) {
	id, err := resolve(s.set)
	if err != nil {
		return nil, err
	}
	buf, err := s.secret.Open(context.Background())
	if err != nil {
		return nil, fmt.Errorf("open the sealed private key: %w", err)
	}
	defer buf.Destroy()

	key := &circl.PrivateKey{ID: id}
	if err := buf.WithBytes(key.UnmarshalBinary); err != nil {
		return nil, fmt.Errorf("decode the private key: %w", err)
	}
	return key, nil
}

// Sign signs message under the given context string, which may be empty. It
// uses the hedged variant of FIPS 205, so two signatures of the same message
// differ.
//
// Every call opens the sealed private key, and fails with ErrSignatureFailed
// and the cause if it cannot. The key built for the call is dropped on return,
// but not wiped (see SLHDSA).
func (s *SLHDSA) Sign(message, contextString []byte) ([]byte, error) {
	if s == nil || s.secret == nil {
		return nil, ErrNotInitialized
	}
	if len(contextString) > MaxContextSize {
		return nil, ErrContextTooLong
	}
	key, err := s.signingKey()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignatureFailed, err)
	}
	signature, err := circl.SignRandomized(key, rand.Reader, circl.NewMessage(message), contextString)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignatureFailed, err)
	}
	return signature, nil
}

// ParameterSet returns the parameter set of the key.
func (p *PublicKey) ParameterSet() ParameterSet {
	if p == nil {
		return ""
	}
	return p.set
}

// Bytes returns the FIPS 205 encoding of the key, PK.seed || PK.root.
func (p *PublicKey) Bytes() ([]byte, error) {
	if p == nil || p.key == nil {
		return nil, ErrNotInitialized
	}
	encoded, err := p.key.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}
	return encoded, nil
}

// Verify reports whether signature is a valid signature of message under this
// key and the context string it was signed with. A signature that does not
// verify, whatever its length, is (false, nil); an error means the question
// could not be asked, and the result is then false as well.
func (p *PublicKey) Verify(message, signature, contextString []byte) (bool, error) {
	if p == nil || p.key == nil {
		return false, ErrNotInitialized
	}
	if len(contextString) > MaxContextSize {
		return false, ErrContextTooLong
	}
	return circl.Verify(p.key, circl.NewMessage(message), signature, contextString), nil
}
