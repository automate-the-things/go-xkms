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

package placement

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// minRSABits is the smallest RSA modulus a provider key may have.
const minRSABits = 2048

// keySet is one provider's keys. It is not changed once it is in a Keys.
type keySet struct {
	// rsa holds the RSA public keys by key identifier.
	rsa map[string]*rsa.PublicKey
	// regions holds the certificates of a provider that signs with one key
	// per region, by region.
	regions map[string]*x509.Certificate
	// expires is when the set may no longer be used.
	expires time.Time
}

// Keys caches the providers' published keys. [Verify] reads it and nothing
// else, so whoever fetches the keys calls Put before the held set expires.
// It is safe for concurrent use. The zero value holds no keys.
type Keys struct {
	mu   sync.RWMutex
	sets map[Provider]keySet
}

// NewKeys returns a cache that holds no keys.
func NewKeys() *Keys {
	return &Keys{}
}

// Put replaces provider's keys with published, to be used until expires. A set
// that is refused leaves the held one in place.
//
// For GCP, published is the JSON Web Key Set as Google publishes it.
//
// For AWS, published is one PEM certificate after another, one for each
// region. AWS publishes the certificates under the name of their region, and
// the certificates themselves do not state it, so each PEM block names it in
// a header, followed by an empty line:
//
//	-----BEGIN CERTIFICATE-----
//	Region: us-east-1
//
//	MIIEEjCC...
//	-----END CERTIFICATE-----
//
// A certificate verifies documents of its own region only, and only within
// its validity period. The set is refused when a certificate names no region,
// holds no RSA key or one under 2048 bits, or is the second of its region,
// and when there is other text between the certificates.
func (k *Keys) Put(provider Provider, published []byte, expires time.Time) error {
	var parse func([]byte) (keySet, error)
	switch provider {
	case ProviderAWS:
		parse = parseAWSCertificates
	case ProviderGCP:
		parse = parseRSAKeySet
	default:
		return fmt.Errorf("%w: %q", ErrUnknownProvider, provider)
	}
	if expires.IsZero() {
		return fmt.Errorf("%w: %s key set has no expiry", ErrMalformed, provider)
	}
	set, err := parse(published)
	if err != nil {
		return fmt.Errorf("%s key set: %w", provider, err)
	}
	set.expires = expires
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.sets == nil {
		k.sets = make(map[Provider]keySet)
	}
	k.sets[provider] = set
	return nil
}

// current returns provider's keys, or ErrKeysUnavailable when none are held
// or the held ones expired by now.
func (k *Keys) current(provider Provider, now time.Time) (keySet, error) {
	if k == nil {
		return keySet{}, fmt.Errorf("%w: %s: no key cache", ErrKeysUnavailable, provider)
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	set, ok := k.sets[provider]
	if !ok {
		return keySet{}, fmt.Errorf("%w: %s: none held", ErrKeysUnavailable, provider)
	}
	if !now.Before(set.expires) {
		return keySet{}, fmt.Errorf("%w: %s: the held set expired at %s", ErrKeysUnavailable, provider, set.expires.UTC().Format(time.RFC3339))
	}
	return set, nil
}

// parseRSAKeySet reads a JSON Web Key Set and keeps its RS256 signing keys. A
// key of another kind is left out, so a provider that adds one does not end
// verification under the others; a set with no usable key, or with two for
// one identifier, is refused.
func parseRSAKeySet(published []byte) (keySet, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(published, &raw); err != nil {
		return keySet{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	set := keySet{rsa: make(map[string]*rsa.PublicKey, len(raw.Keys))}
	for _, r := range raw.Keys {
		id, key := rs256Key(r)
		if key == nil {
			continue
		}
		if _, dup := set.rsa[id]; dup {
			return keySet{}, fmt.Errorf("%w: two keys have the identifier %q", ErrMalformed, id)
		}
		set.rsa[id] = key
	}
	if len(set.rsa) == 0 {
		return keySet{}, fmt.Errorf("%w: none of %d keys is an RS256 signing key", ErrMalformed, len(raw.Keys))
	}
	return set, nil
}

// rs256Key returns the identifier and key of a JSON Web Key that is an RSA
// public key for RS256 signatures, and a nil key for any other. The members
// alg, use and key_ops are optional; each one the key states must allow it.
func rs256Key(raw json.RawMessage) (string, *rsa.PublicKey) {
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(raw); err != nil {
		return "", nil
	}
	key, ok := jwk.Key.(*rsa.PublicKey)
	if !ok || jwk.KeyID == "" || key.N.BitLen() < minRSABits {
		return "", nil
	}
	if jwk.Algorithm != "" && jwk.Algorithm != string(jose.RS256) {
		return "", nil
	}
	if jwk.Use != "" && jwk.Use != "sig" {
		return "", nil
	}
	if !allowsVerify(raw) {
		return "", nil
	}
	return jwk.KeyID, key
}

// allowsVerify reports whether the key_ops member of a JSON Web Key, which
// jose.JSONWebKey does not keep, allows the key to verify signatures. A key
// without the member allows it; a member that is not a list of strings does
// not.
func allowsVerify(raw json.RawMessage) bool {
	// A map, because a struct field would also match a name in other case.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return false
	}
	stated, ok := members["key_ops"]
	if !ok {
		return true
	}
	// Pointers, because a null in a []string reads as an empty string.
	var ops []*string
	if err := json.Unmarshal(stated, &ops); err != nil {
		return false
	}
	verify := false
	for _, op := range ops {
		if op == nil {
			return false
		}
		verify = verify || *op == "verify"
	}
	return verify
}
