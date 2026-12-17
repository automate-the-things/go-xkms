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

package signing

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/encoding/jwk"
)

// keyStatusEnabled is the listing's KeyStatus of a key whose versions may
// sign and verify (keypolicy.StatusEnabled).
const keyStatusEnabled = "enabled"

// KeyVersionLister is the one read a key set needs: the ListKeyVersions verb
// every transport client and the service itself serve.
type KeyVersionLister interface {
	ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error)
}

// PublishedKey is one enabled version of a named key, as a verifier needs it.
type PublishedKey struct {
	// KeyID identifies the version as "<key>/<version>", the key identifier
	// a token signed by this version carries.
	KeyID string

	// Version is the version number, counted from 1.
	Version uint32

	// PublicKey is the version's public key.
	PublicKey crypto.PublicKey

	// Algorithm is the JOSE signature algorithm of the key: RS256, RS384,
	// RS512, PS256, PS384, PS512, ES256, ES384, ES512 or EdDSA. An RSA
	// version's comes from the signature scheme the listing records for it,
	// RS256 when it records none.
	Algorithm string
}

// PublicKeySet is the public-key set of a named key: every enabled version,
// oldest first.
type PublicKeySet struct {
	// Key is the key's identifier as the service resolved it.
	Key string

	// Backend is the backend holding the key, as the listing reports it,
	// else the backend KeySet was given. A Sign of this key names it, as a
	// transport that requires a backend refuses an empty one.
	Backend string

	// Current is the KeyID of the version Sign uses; empty when that version
	// is not enabled.
	Current string

	// Keys are the enabled versions, oldest first.
	Keys []PublishedKey
}

// JWKS is a JSON Web Key Set (RFC 7517 Section 5).
type JWKS struct {
	Keys []jwk.JWK `json:"keys"`
}

// KeyVersionError names the version of a key whose public key could not be
// published.
type KeyVersionError struct {
	KeyID   string
	Version uint32
	Err     error
}

// Error implements error.
func (e *KeyVersionError) Error() string {
	return fmt.Sprintf("%v: key %q version %d", e.Err, e.KeyID, e.Version)
}

// Unwrap returns the cause.
func (e *KeyVersionError) Unwrap() error {
	return e.Err
}

// versionKeyID is the key identifier of version of key: "<key>/<version>".
// Callers read it from PublishedKey.KeyID.
func versionKeyID(key string, version uint32) string {
	return key + "/" + strconv.FormatUint(uint64(version), 10)
}

// KeySet returns the public-key set of the key named keyID in the backend
// named backend -- the backend the key signs in, which every transport
// needs to find the same key -- with every enabled version's key
// identifier, public key and JOSE algorithm. A disabled or retired version
// is left out, and so is every version of a key that is itself not enabled
// (revoked, disabled or pending deletion): the service verifies nothing with
// such a key, so the set is empty. An enabled version whose public key
// cannot be read, or whose signing scheme has no JOSE algorithm for its key,
// is an error, never left out: tokens it signed would fail to verify.
func KeySet(ctx context.Context, versions KeyVersionLister, backend, keyID string) (*PublicKeySet, error) {
	if versions == nil {
		return nil, ErrKeyVersionListerRequired
	}
	if backend == "" {
		return nil, ErrBackendRequired
	}
	if keyID == "" {
		return nil, ErrKeyIDRequired
	}
	listed, err := versions.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{Backend: backend, KeyID: keyID})
	if err != nil {
		return nil, err
	}
	name := listed.KeyID
	if name == "" {
		name = keyID
	}
	resolved := listed.Backend
	if resolved == "" {
		resolved = backend
	}
	set := &PublicKeySet{Key: name, Backend: resolved, Keys: make([]PublishedKey, 0, len(listed.Versions))}
	switch listed.KeyStatus {
	case keyStatusEnabled:
	case "":
		// A listing that does not say whether the key is usable cannot
		// show that a revoked key's versions are no longer trusted.
		return nil, ErrKeyStatusMissing
	default:
		return set, nil
	}
	for _, v := range listed.Versions {
		if v.State != transport.KeyVersionEnabled {
			continue
		}
		published, err := publish(name, v)
		if err != nil {
			return nil, err
		}
		if v.Version == listed.CurrentVersion {
			set.Current = published.KeyID
		}
		set.Keys = append(set.Keys, published)
	}
	return set, nil
}

// publish reads the public key and algorithm of one enabled version.
func publish(key string, v transport.KeyVersionInfo) (PublishedKey, error) {
	fail := func(err error) (PublishedKey, error) {
		return PublishedKey{}, &KeyVersionError{KeyID: key, Version: v.Version, Err: err}
	}
	if v.PublicKeyPEM == "" {
		return fail(ErrPublicKeyMissing)
	}
	block, _ := pem.Decode([]byte(v.PublicKeyPEM))
	if block == nil {
		return fail(ErrPublicKeyUnreadable)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fail(fmt.Errorf("%w: %v", ErrPublicKeyUnreadable, err))
	}
	alg, err := joseAlgorithm(pub, v.SignatureAlgorithm)
	if err != nil {
		return fail(err)
	}
	return PublishedKey{KeyID: versionKeyID(key, v.Version), Version: v.Version, PublicKey: pub, Algorithm: alg}, nil
}

// joseAlgorithm maps a public key to the JOSE signature algorithm it signs
// with (RFC 7518 Section 3.1, RFC 8037 Section 3.1).
func joseAlgorithm(pub crypto.PublicKey, scheme string) (string, error) {
	if scheme != "" {
		// The key fixes its scheme: the JOSE name is the registry's for that
		// scheme, and the scheme must be one the key can sign with, as JOSE
		// binds each ES* name to one curve.
		alg, err := cryptoagility.ToRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, cryptoagility.Name(scheme))
		if err != nil {
			return "", fmt.Errorf("%w: signature algorithm %q: %v", ErrKeyAlgorithmUnsupported, scheme, err)
		}
		keyAlg, err := keyJOSEFamily(pub)
		if err != nil {
			return "", err
		}
		if !signsWith(keyAlg, alg) {
			return "", fmt.Errorf("%w: %w: signature algorithm %q for a %T key", ErrKeyAlgorithmUnsupported, ErrSignatureSchemeMismatch, scheme, pub)
		}
		return alg, nil
	}
	// No recorded scheme: the signer takes it per operation, so the key's
	// own default is published (RFC 7518 Section 3.1, RFC 8037 Section 3.1).
	return keyJOSEFamily(pub)
}

// keyJOSEFamily returns the default JOSE algorithm of a public key: the one
// ES* name of its curve, EdDSA, or RS256 for an RSA key.
func keyJOSEFamily(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RS256", nil
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return "ES256", nil
		case elliptic.P384():
			return "ES384", nil
		case elliptic.P521():
			return "ES512", nil
		}
		return "", fmt.Errorf("%w: curve %s", ErrKeyAlgorithmUnsupported, k.Curve.Params().Name)
	case ed25519.PublicKey:
		return "EdDSA", nil
	}
	return "", fmt.Errorf("%w: %T", ErrKeyAlgorithmUnsupported, pub)
}

// signsWith reports whether a key whose default JOSE algorithm is keyAlg
// can sign under the JOSE algorithm alg: an RSA key under any RS* or PS*
// name, an ECDSA or EdDSA key only under its own.
func signsWith(keyAlg, alg string) bool {
	if keyAlg == "RS256" {
		switch alg {
		case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
			return true
		}
		return false
	}
	return keyAlg == alg
}

// JWKS returns the set as a JSON Web Key Set: one public signing JWK per
// enabled version, with its key identifier and algorithm.
func (s *PublicKeySet) JWKS() (*JWKS, error) {
	out := &JWKS{Keys: make([]jwk.JWK, 0, len(s.Keys))}
	for _, k := range s.Keys {
		j, err := jwk.FromPublicKey(k.PublicKey)
		if err != nil {
			return nil, &KeyVersionError{KeyID: s.Key, Version: k.Version, Err: err}
		}
		j.Kid = k.KeyID
		j.Alg = k.Algorithm
		j.Use = "sig"
		out.Keys = append(out.Keys, *j)
	}
	return out, nil
}
