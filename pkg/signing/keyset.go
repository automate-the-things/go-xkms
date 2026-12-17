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
	"github.com/jeremyhahn/go-xkms/pkg/encoding/jwk"
)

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

	// Algorithm is the JOSE signature algorithm of the key: RS256, ES256,
	// ES384, ES512 or EdDSA.
	Algorithm string
}

// PublicKeySet is the public-key set of a named key: every enabled version,
// oldest first.
type PublicKeySet struct {
	// Key is the key's identifier as the service resolved it.
	Key string

	// Backend is the backend holding the key, as the service resolved it:
	// the default backend when the lister was given none. A Sign of this key
	// names it, as a transport that requires a backend refuses an empty one.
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

// VersionKeyID is the key identifier of version of key: "<key>/<version>".
func VersionKeyID(key string, version uint32) string {
	return key + "/" + strconv.FormatUint(uint64(version), 10)
}

// KeySet returns the public-key set of the key named keyID: every enabled
// version with its key identifier, public key and JOSE algorithm. A disabled
// or retired version is left out. An enabled version whose public key cannot
// be read is an error, never left out: tokens it signed would fail to verify.
func KeySet(ctx context.Context, versions KeyVersionLister, keyID string) (*PublicKeySet, error) {
	if versions == nil {
		return nil, ErrKeyVersionListerRequired
	}
	if keyID == "" {
		return nil, ErrKeyIDRequired
	}
	listed, err := versions.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{KeyID: keyID})
	if err != nil {
		return nil, err
	}
	name := listed.KeyID
	if name == "" {
		name = keyID
	}
	set := &PublicKeySet{Key: name, Backend: listed.Backend, Keys: make([]PublishedKey, 0, len(listed.Versions))}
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
	alg, err := joseAlgorithm(pub)
	if err != nil {
		return fail(err)
	}
	return PublishedKey{KeyID: VersionKeyID(key, v.Version), Version: v.Version, PublicKey: pub, Algorithm: alg}, nil
}

// joseAlgorithm maps a public key to the JOSE signature algorithm it signs
// with (RFC 7518 Section 3.1, RFC 8037 Section 3.1).
func joseAlgorithm(pub crypto.PublicKey) (string, error) {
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
