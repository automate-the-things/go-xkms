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

package opaque

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"fmt"
	"io"
	"reflect"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// KeyStorer defines the minimal interface required for opaque key operations.
// This avoids circular dependencies with the xkms package.
type KeyStorer interface {
	// GetKey retrieves an existing private key by its attributes.
	GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error)

	// Signer returns a crypto.Signer for the specified key.
	Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error)

	// Decrypter returns a crypto.Decrypter for the specified key.
	Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error)
}

// OpaqueKey provides a unified interface for cryptographic operations
// that wraps backend-specific key operations. It implements crypto.PrivateKey,
// crypto.Signer, and crypto.Decrypter interfaces while keeping the actual
// key material opaque (hidden from direct access).
//
// This design allows keys stored in hardware backends (HSM, TPM) or cloud
// KMS services to be used transparently through standard Go crypto interfaces.
type OpaqueKey interface {
	// Digest creates a hash of the provided data using the key's configured hash function.
	Digest(data []byte) ([]byte, error)

	// Equal compares this key with another for equality.
	// This may not be supported by all backends.
	Equal(x crypto.PrivateKey) bool

	// KeyAttributes returns the attributes that identify this key.
	KeyAttributes() *types.KeyAttributes

	// Embeds standard crypto interfaces
	crypto.PrivateKey
	crypto.Signer
	crypto.Decrypter
}

// Opaque is the concrete implementation of OpaqueKey that wraps
// a keystore backend and provides opaque key operations.
type Opaque struct {
	keyStore KeyStorer
	attrs    *types.KeyAttributes
	pub      crypto.PublicKey
}

// NewOpaqueKey creates a new opaque private key backed by the provided xkms.
//
// Parameters:
//   - keyStore: The keystore backend that manages the actual key material
//   - attrs: Key attributes that identify the key in the backend
//   - pub: The public key corresponding to this private key
//
// The returned OpaqueKey can be used anywhere a crypto.PrivateKey, crypto.Signer,
// or crypto.Decrypter is required, enabling transparent use of hardware-backed keys.
func NewOpaqueKey(
	keyStore KeyStorer,
	attrs *types.KeyAttributes,
	pub crypto.PublicKey) (OpaqueKey, error) {

	if keyStore == nil {
		return nil, ErrKeyStoreRequired
	}
	if attrs == nil {
		return nil, ErrInvalidKeyAttributes
	}
	if pub == nil {
		return nil, ErrInvalidPublicKey
	}

	return &Opaque{
		keyStore: keyStore,
		attrs:    attrs,
		pub:      pub,
	}, nil
}

// Public returns the public key corresponding to this opaque private key.
// Implements the crypto.Signer interface.
//
// See: https://pkg.go.dev/crypto#Signer
func (o *Opaque) Public() crypto.PublicKey {
	return o.pub
}

// Sign signs the provided digest using this opaque key.
// Implements the crypto.Signer interface.
//
// The opts parameter can be:
//   - nil: Uses default signing options
//   - crypto.SignerOpts: Standard Go signing options
//   - Custom signing options that the backend understands
//
// The rand parameter is provided for compatibility with the crypto.Signer
// interface but may be ignored by deterministic signing schemes or hardware backends.
//
// A handle signs only with the key whose public half Public returns. Once that
// key has been rotated or replaced, Sign returns an error matching
// backend.ErrKeyNotFound: get the key again for a handle to the new one. The
// same holds for a handle or a provider that shows no complete public key,
// because then nothing proves that the two keys are the same.
//
// See: https://pkg.go.dev/crypto#Signer
func (o *Opaque) Sign(
	rand io.Reader,
	digest []byte,
	opts crypto.SignerOpts) (signature []byte, err error) {

	// context.Background() is correct here: Sign implements the fixed stdlib
	// crypto.Signer signature, which carries no request context.
	signer, err := o.keyStore.Signer(context.Background(), o.attrs)
	if err != nil {
		return nil, err
	}

	// The signer is of the key the provider holds now. After a rotation that
	// is not the key this handle shows, and its signature would not verify
	// under Public.
	current := signer.Public()
	if !completePublicKey(o.pub) || !completePublicKey(current) {
		return nil, &errs.Wrapped{Msg: "opaque: the key of this handle cannot be told from the provider's key without a complete public key", Err: backend.ErrKeyNotFound}
	}
	if !publicKeysEqual(o.pub, current) {
		return nil, &errs.Wrapped{Msg: "opaque: the key was replaced after this handle was taken", Err: backend.ErrKeyNotFound}
	}

	return signer.Sign(rand, digest, opts)
}

// Decrypt decrypts the provided ciphertext using this opaque key.
// Implements the crypto.Decrypter interface.
//
// The opts parameter can specify decryption options specific to the
// key algorithm (e.g., *rsa.PKCS1v15DecryptOptions, *rsa.OAEPOptions).
//
// The rand parameter is provided for compatibility with the crypto.Decrypter
// interface but may be ignored by some backends.
//
// See: https://pkg.go.dev/crypto#Decrypter
func (o *Opaque) Decrypt(
	rand io.Reader,
	ciphertext []byte,
	opts crypto.DecrypterOpts) (plaintext []byte, err error) {

	// context.Background() is correct here: Decrypt implements the fixed stdlib
	// crypto.Decrypter signature, which carries no request context.
	decrypter, err := o.keyStore.Decrypter(context.Background(), o.attrs)
	if err != nil {
		return nil, err
	}

	return decrypter.Decrypt(rand, ciphertext, opts)
}

// Equal compares this opaque key with another private key for equality.
// Implements the crypto.PrivateKey interface.
//
// Note: This operation may not be supported by all backends, especially
// hardware-backed keys that don't allow key material export.
//
// See: https://pkg.go.dev/crypto#PrivateKey
func (o *Opaque) Equal(x crypto.PrivateKey) bool {
	// context.Background() is correct here: Equal implements the fixed stdlib
	// crypto.PrivateKey contract, which carries no request context.
	key, err := o.keyStore.GetKey(context.Background(), o.attrs)
	if err != nil {
		return false
	}

	// If the key implements Equal, use it. A key store that hands out
	// opaque keys (a composite backend) returns another Opaque backed by
	// the same store, whose Equal would look the key up again without end:
	// such a key is compared by its public key below.
	if _, nested := key.(*Opaque); nested {
		key = nil
	}
	if equalKey, ok := key.(interface{ Equal(crypto.PrivateKey) bool }); ok {
		return equalKey.Equal(x)
	}

	// Otherwise, compare public keys as a fallback
	if xKey, ok := x.(crypto.Signer); ok {
		xPub := xKey.Public()
		return o.pub == xPub || publicKeysEqual(o.pub, xPub)
	}

	return false
}

// Digest creates a cryptographic hash of the provided data using the
// hash function configured in the key's attributes.
//
// This is a convenience method for signing operations that require
// pre-hashed data.
func (o *Opaque) Digest(data []byte) ([]byte, error) {
	// Use the Hash from KeyAttributes which is already crypto.Hash
	hash := o.attrs.Hash
	if !hash.Available() {
		return nil, ErrInvalidHashFunction
	}
	hasher := hash.New()
	n, err := hasher.Write(data)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to write data to hasher", Err: err}
	}
	if n != len(data) {
		return nil, &errs.Message{Msg: fmt.Sprintf("incomplete write to hasher: wrote %d of %d bytes", n, len(data))}
	}
	return hasher.Sum(nil), nil
}

// KeyAttributes returns the key attributes that identify this opaque key.
// This includes information about the key type, algorithm, and backend storage.
func (o *Opaque) KeyAttributes() *types.KeyAttributes {
	return o.attrs
}

// mldsaPublicKey is a public key that is an ML-DSA parameter set and an encoded
// key, as the quantum provider's is. MLDSA returns an error unless the encoding
// is a key of the parameter set.
type mldsaPublicKey interface {
	MLDSA() (*mldsa.PublicKey, error)
}

// completePublicKey reports whether pub holds a key that can be compared: not
// nil, not a nil pointer in an interface, and no part of the key missing. An
// encoding without a byte is no key, also when its type has an Equal method:
// two of them compare equal. Of any other type with an Equal method only a nil
// value is refused, because it knows by itself what identifies its key.
func completePublicKey(pub crypto.PublicKey) bool {
	switch key := pub.(type) {
	case nil:
		return false
	case *rsa.PublicKey:
		return key != nil && key.N != nil && key.N.Sign() > 0 && key.E > 0
	case *ecdsa.PublicKey:
		return key != nil && !hasNilField(reflect.ValueOf(*key))
	case ed25519.PublicKey:
		return len(key) == ed25519.PublicKeySize
	case mldsaPublicKey:
		_, err := key.MLDSA()
		return err == nil
	case *mldsa.PublicKey:
		return key != nil && !reflect.ValueOf(key).Elem().IsZero()
	}
	value := reflect.ValueOf(pub)
	encoding := value
	if value.Kind() == reflect.Pointer {
		encoding = value.Elem()
	}
	switch encoding.Kind() {
	case reflect.Slice, reflect.String:
		return encoding.Len() > 0
	}
	if _, ok := pub.(interface{ Equal(crypto.PublicKey) bool }); ok {
		return !isNil(value)
	}
	switch value.Kind() {
	case reflect.Pointer:
		return !value.IsNil() && !lacksBytes(value.Elem())
	case reflect.Struct:
		return !lacksBytes(value)
	default:
		return !isNil(value)
	}
}

// isNil reports whether value is of a kind that can be nil, and is.
func isNil(value reflect.Value) bool {
	switch value.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Interface, reflect.Chan:
		return value.IsNil()
	default:
		return false
	}
}

// hasNilField reports whether a field of the struct value is a nil pointer or
// a nil interface: the curve or a coordinate an elliptic-curve key lacks.
func hasNilField(value reflect.Value) bool {
	for i := range value.NumField() {
		switch field := value.Field(i); field.Kind() {
		case reflect.Pointer, reflect.Interface:
			if field.IsNil() {
				return true
			}
		}
	}
	return false
}

// lacksBytes reports whether value, the target of a provider's own public key
// type, is its zero value, an empty slice or map, or a struct with an empty
// slice in a field: a key whose encoding is not there.
func lacksBytes(value reflect.Value) bool {
	switch value.Kind() {
	case reflect.Struct:
	case reflect.Slice, reflect.Map:
		return value.Len() == 0
	default:
		return value.IsZero()
	}
	for i := range value.NumField() {
		if field := value.Field(i); field.Kind() == reflect.Slice && field.Len() == 0 {
			return true
		}
	}
	return value.NumField() > 0 && value.IsZero()
}

// publicKeysEqual performs a deep comparison of two public keys.
// This handles different types of public keys and compares their actual values.
func publicKeysEqual(a, b crypto.PublicKey) bool {
	if a == nil || b == nil {
		return a == b
	}

	switch aPub := a.(type) {
	case *rsa.PublicKey:
		bPub, ok := b.(*rsa.PublicKey)
		if !ok {
			return false
		}
		return aPub.N.Cmp(bPub.N) == 0 && aPub.E == bPub.E

	case *ecdsa.PublicKey:
		bPub, ok := b.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		return aPub.Equal(bPub)

	case ed25519.PublicKey:
		bPub, ok := b.(ed25519.PublicKey)
		if !ok {
			return false
		}
		return bytes.Equal(aPub, bPub)

	default:
		// A key type of the standard library or of a provider that compares
		// itself.
		if aPub, ok := a.(interface{ Equal(crypto.PublicKey) bool }); ok {
			return aPub.Equal(b)
		}
		// A provider's own type (bytes, or a pointer that is new on every
		// load) is compared by content.
		return reflect.DeepEqual(a, b)
	}
}
