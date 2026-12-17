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
	"crypto/x509"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Crypto-agility enforcement in the key verbs (#3211 slice 4, contract
// §4-§6). Each verb names the algorithm of its call and asks the operator
// and tenant policies of its use before the key is used or a use is
// counted:
//
//	Sign, GenerateKey (signing keys)      signed-document   new use
//	Verify                                signed-document   verification
//	Encrypt, GenerateKey (secret keys)    stored-secret     new use
//	Decrypt                               stored-secret     verification
//	WrapKey, WrapKeyByID                  key-service-wrap  new use
//	UnwrapKey, UnwrapKeyByID              key-service-wrap  verification
//
// A name outside a policy is refused with ErrNoAllowedAlgorithm; a retired
// name verifies until its VerifyUntil, then fails with ErrAlgorithmRetired.

// cryptoPolicyCacheTTL bounds how long a tenant's policies are served from
// memory. CryptoPolicySet drops the cache of its own process at once; the
// TTL bounds how stale another process's write can be.
const cryptoPolicyCacheTTL = 30 * time.Second

// cryptoPolicyNow is the clock grace periods are judged by.
var cryptoPolicyNow = time.Now

// cryptoPolicyCache holds each tenant's operator and tenant policies, so a
// key verb does not read the policy store.
type cryptoPolicyCache struct {
	mu      sync.Mutex
	entries map[string]cachedCryptoPolicies
}

type cachedCryptoPolicies struct {
	operator, tenant *cryptoagility.Policy
	loaded           time.Time
}

func (c *cryptoPolicyCache) get(tenant string, now time.Time) (cachedCryptoPolicies, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[tenant]
	if !ok || now.Sub(e.loaded) >= cryptoPolicyCacheTTL {
		return cachedCryptoPolicies{}, false
	}
	return e, true
}

func (c *cryptoPolicyCache) put(tenant string, e cachedCryptoPolicies) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]cachedCryptoPolicies)
	}
	c.entries[tenant] = e
}

func (c *cryptoPolicyCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = nil
}

// enforcedCryptoPolicies returns the operator and tenant policies of the
// caller's tenant from the cache, loading them when the cache has none.
// With no policy store wired both are nil and limit nothing.
func (s *XKMSService) enforcedCryptoPolicies(ctx context.Context) (operator, tenant *cryptoagility.Policy, err error) {
	if s.cryptoPolicies.load() == nil {
		return nil, nil, nil
	}
	name, err := policyTenant(ctx, "read crypto policies", "")
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	if e, ok := s.cryptoPolicyCache.get(name, now); ok {
		return e.operator, e.tenant, nil
	}
	operator, tenant, err = s.CryptoPolicies(ctx)
	if err != nil {
		return nil, nil, err
	}
	s.cryptoPolicyCache.put(name, cachedCryptoPolicies{operator: operator, tenant: tenant, loaded: now})
	return operator, tenant, nil
}

// permitAlgorithm refuses a name the caller's policies keep out of new
// use.
func (s *XKMSService) permitAlgorithm(ctx context.Context, use cryptoagility.Use, name cryptoagility.Name) error {
	operator, tenant, err := s.enforcedCryptoPolicies(ctx)
	if err != nil {
		return err
	}
	return policyRefusal(cryptoagility.Permit(use, name, operator, tenant))
}

// permitVerifyAlgorithm refuses a name the caller's policies no longer let
// verify: outside the policy, or retired past its grace period.
func (s *XKMSService) permitVerifyAlgorithm(ctx context.Context, use cryptoagility.Use, name cryptoagility.Name) error {
	operator, tenant, err := s.enforcedCryptoPolicies(ctx)
	if err != nil {
		return err
	}
	return policyRefusal(cryptoagility.PermitVerify(use, name, operator, tenant, cryptoPolicyNow()))
}

// permitKeyCreation refuses a key no name of which the caller's policies
// let into new use for the key's use.
func (s *XKMSService) permitKeyCreation(ctx context.Context, attrs *types.KeyAttributes) error {
	use, names, ok := keyCreationNames(attrs)
	if !ok {
		return nil
	}
	operator, tenant, err := s.enforcedCryptoPolicies(ctx)
	if err != nil {
		return err
	}
	return policyRefusal(cryptoagility.PermitAny(use, names, operator, tenant))
}

// policyRefusal carries a cryptoagility refusal as a validation error, so
// every transport answers it as a bad argument and errors.Is still finds
// ErrNoAllowedAlgorithm or ErrAlgorithmRetired.
func policyRefusal(err error) error {
	if err == nil {
		return nil
	}
	return &ErrValidation{Sentinel: err, Detail: err.Error()}
}

// keyCreationNames returns the use a new key serves and the names it can
// be used with: an asymmetric signing key serves signed-document under its
// signature names, a symmetric AEAD key serves stored-secret under its
// AEAD. Other keys are not checked at creation.
func keyCreationNames(attrs *types.KeyAttributes) (cryptoagility.Use, []cryptoagility.Name, bool) {
	if attrs == nil {
		return "", nil, false
	}
	if attrs.IsSymmetric() {
		name, ok := aeadName(attrs.SymmetricAlgorithm)
		if !ok {
			return "", nil, false
		}
		return cryptoagility.UseStoredSecret, []cryptoagility.Name{name}, true
	}
	switch attrs.KeyType {
	case types.KeyTypeEncryption, types.KeyTypeEncapsulation, types.KeyTypeStorage:
		return "", nil, false
	}
	if q := attrs.QuantumAttributes; q != nil && q.Algorithm != "" {
		name := cryptoagility.Name(q.Algorithm)
		if _, err := cryptoagility.UseSignedDocument.KindOf(name); err != nil {
			return "", nil, false
		}
		return cryptoagility.UseSignedDocument, []cryptoagility.Name{name}, true
	}
	var names []cryptoagility.Name
	switch attrs.KeyAlgorithm {
	case x509.Ed25519:
		names = []cryptoagility.Name{cryptoagility.Name(types.SigEd25519)}
	case x509.ECDSA, x509.RSA:
		for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
			names = append(names, signatureName(attrs, h, false))
			if attrs.KeyAlgorithm == x509.RSA {
				names = append(names, signatureName(attrs, h, true))
			}
		}
	default:
		return "", nil, false
	}
	return cryptoagility.UseSignedDocument, names, true
}

// aeadName returns the contract name of a symmetric key's AEAD.
func aeadName(alg types.SymmetricAlgorithm) (cryptoagility.Name, bool) {
	name, ok := symmetricAEADNames[alg]
	return cryptoagility.Name(name), ok
}

var symmetricAEADNames = map[types.SymmetricAlgorithm]types.AEADAlgorithm{
	types.SymmetricAES128GCM:         types.AEADAES128GCM,
	types.SymmetricAES192GCM:         types.AEADAES192GCM,
	types.SymmetricAES256GCM:         types.AEADAES256GCM,
	types.SymmetricChaCha20Poly1305:  types.AEADChaCha20Poly1305,
	types.SymmetricXChaCha20Poly1305: types.AEADXChaCha20Poly1305,
}

// signatureName returns the contract name of a signature by a key under a
// hash, PSS padding for RSA; empty when the key or hash has none.
func signatureName(attrs *types.KeyAttributes, h crypto.Hash, pss bool) cryptoagility.Name {
	if q := attrs.QuantumAttributes; q != nil && q.Algorithm != "" {
		return cryptoagility.Name(q.Algorithm)
	}
	var name types.SignatureAlgorithmName
	switch attrs.KeyAlgorithm {
	case x509.Ed25519:
		name = types.SigEd25519
	case x509.ECDSA:
		name = ecdsaSignatureNames[h]
	case x509.RSA:
		if pss {
			name = rsaPSSSignatureNames[h]
		} else {
			name = rsaSignatureNames[h]
		}
	}
	return cryptoagility.Name(name)
}

var (
	ecdsaSignatureNames = map[crypto.Hash]types.SignatureAlgorithmName{
		crypto.SHA256: types.SigECDSAWithSHA256,
		crypto.SHA384: types.SigECDSAWithSHA384,
		crypto.SHA512: types.SigECDSAWithSHA512,
	}
	rsaSignatureNames = map[crypto.Hash]types.SignatureAlgorithmName{
		crypto.SHA256: types.SigSHA256WithRSA,
		crypto.SHA384: types.SigSHA384WithRSA,
		crypto.SHA512: types.SigSHA512WithRSA,
	}
	rsaPSSSignatureNames = map[crypto.Hash]types.SignatureAlgorithmName{
		crypto.SHA256: types.SigSHA256WithRSAPSS,
		crypto.SHA384: types.SigSHA384WithRSAPSS,
		crypto.SHA512: types.SigSHA512WithRSAPSS,
	}
)

// requestSignatureName names the signature a sign or verify request asks
// of a key, as signWith resolves it: the request's hash (SHA-256 when
// empty), PSS padding, and for an ECDSA digest under "NONE" the hash its
// length names. ok is false for a request signWith refuses on its own, so
// that refusal is the one the caller sees.
func requestSignatureName(attrs *types.KeyAttributes, hash, padding string, data []byte) (cryptoagility.Name, bool) {
	if attrs.KeyAlgorithm == x509.Ed25519 || attrs.QuantumAttributes != nil && attrs.QuantumAttributes.Algorithm != "" {
		return signatureName(attrs, 0, false), true
	}
	pss, err := parseSignaturePadding(padding, attrs.KeyAlgorithm)
	if err != nil {
		return "", false
	}
	h, err := ResolveHash(hash)
	if err != nil {
		return "", false
	}
	if h == 0 && attrs.KeyAlgorithm == x509.ECDSA {
		inferred, ok := ecdsaDigestHashes[len(data)]
		if !ok {
			return "", false
		}
		h = inferred
	}
	return signatureName(attrs, h, pss), true
}

// permitSignature checks a sign (verify false) or verify request against
// the signed-document policies before the key is used.
func (s *XKMSService) permitSignature(ctx context.Context, k *versionedKey, hash, padding string, data []byte, verify bool) error {
	attrs := k.representative()
	if attrs == nil {
		return nil
	}
	name, ok := requestSignatureName(attrs, hash, padding, data)
	if !ok {
		return nil
	}
	if verify {
		return s.permitVerifyAlgorithm(ctx, cryptoagility.UseSignedDocument, name)
	}
	return s.permitAlgorithm(ctx, cryptoagility.UseSignedDocument, name)
}

// storedSecretName names the AEAD an encrypt or decrypt request runs: the
// key's AEAD in its default mode, nothing (outside every stored-secret
// policy) in an unauthenticated mode or with a key that has no AEAD.
func storedSecretName(k *versionedKey, mode string) cryptoagility.Name {
	if !aeadKey(k) || nonAEADMode(mode) {
		return ""
	}
	name, _ := aeadName(k.representative().SymmetricAlgorithm)
	return name
}
