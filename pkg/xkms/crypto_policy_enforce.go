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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Crypto-agility enforcement in the key verbs (#3211 slice 4, contract
// §4-§6). Each verb names the algorithm of its call and asks the operator
// and tenant policies of its use before the key is used or a use is
// counted:
//
//	Sign, GenerateKey, RotateKey (signing keys)  key-service-signature  new use
//	Verify                                       key-service-signature  verification
//	Encrypt, GenerateKey (secret keys)           stored-secret          new use
//	Decrypt                                      stored-secret          verification
//	WrapKey, WrapKeyByID                         key-service-wrap       new use
//	UnwrapKey, UnwrapKeyByID                     key-service-wrap       verification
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
	// gen counts invalidations: a load publishes only if no clear ran
	// since it began, so a fill that read the store before a write cannot
	// reinstall the policies the write replaced.
	gen uint64
}

type cachedCryptoPolicies struct {
	operator, tenant *cryptoagility.Policy
	loaded           time.Time
}

func (c *cryptoPolicyCache) get(tenant string, now time.Time) (cachedCryptoPolicies, uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[tenant]
	if !ok || now.Sub(e.loaded) >= cryptoPolicyCacheTTL {
		return cachedCryptoPolicies{}, c.gen, false
	}
	return e, c.gen, true
}

// put publishes a load begun at generation gen; false, publishing nothing,
// when the cache was cleared since.
func (c *cryptoPolicyCache) put(tenant string, gen uint64, e cachedCryptoPolicies) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return false
	}
	if c.entries == nil {
		c.entries = make(map[string]cachedCryptoPolicies)
	}
	c.entries[tenant] = e
	return true
}

func (c *cryptoPolicyCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.entries = nil
}

// enforcedCryptoPolicies returns the operator and tenant policies of the
// caller's tenant from the cache, loading them when the cache has none.
// With no policy store wired both are nil and limit nothing; a store that
// was configured but failed to build (SetCryptoPolicyStoreFailed) refuses.
//
// The tenant is cryptoPolicyTenant: the tenant the caller's keys resolve
// in (scopedTenantIDFromContext), read by the same function key resolution
// reads, so a key is always judged by the policy of the tenant that owns
// it, never by one normalized differently.
func (s *XKMSService) enforcedCryptoPolicies(ctx context.Context) (operator, tenant *cryptoagility.Policy, err error) {
	return s.enforcedCryptoPoliciesOf(ctx, cryptoPolicyTenant(ctx))
}

// enforcedCryptoPoliciesOf is enforcedCryptoPolicies for the tenant the
// policy store keeps under name.
func (s *XKMSService) enforcedCryptoPoliciesOf(ctx context.Context, name string) (operator, tenant *cryptoagility.Policy, err error) {
	store, err := s.cryptoPolicyState()
	if err != nil {
		return nil, nil, err
	}
	if store == nil {
		return nil, nil, nil
	}
	return s.cryptoPolicyCache.load(name, func() (*cryptoagility.Policy, *cryptoagility.Policy, error) {
		// Read again on each attempt: a load that a failure or a new
		// store overtook must not serve the replaced one.
		store, err := s.cryptoPolicyStore()
		if err != nil {
			return nil, nil, err
		}
		return cryptoPoliciesOf(ctx, store, name)
	})
}

// cryptoPolicyTenant names the tenant whose policy judges a key verb: the
// tenant its keys resolve in, or the system tenant for a system-scoped
// caller, whose keys are the system tenant's.
func cryptoPolicyTenant(ctx context.Context) string {
	if t := scopedTenantIDFromContext(ctx); t != "" {
		return t
	}
	return qrdbsdk.SystemTenantID
}

// load returns tenant's policies from the cache, filling it through read
// when it has none. A load that a policy write overtook is read again, so
// what is served and cached is never older than the last write's clear.
func (c *cryptoPolicyCache) load(name string, read func() (*cryptoagility.Policy, *cryptoagility.Policy, error)) (operator, tenant *cryptoagility.Policy, err error) {
	for attempt := 0; ; attempt++ {
		now := time.Now()
		e, gen, ok := c.get(name, now)
		if ok {
			return e.operator, e.tenant, nil
		}
		operator, tenant, err = read()
		if err != nil {
			return nil, nil, err
		}
		if c.put(name, gen, cachedCryptoPolicies{operator: operator, tenant: tenant, loaded: now}) {
			return operator, tenant, nil
		}
		// A load a write overtook is never served: the write may have
		// narrowed what it read.
		if attempt >= cryptoPolicyLoadAttempts {
			return nil, nil, fmt.Errorf("%w: crypto policies changed during every read; retry", policystore.ErrRevisionConflict)
		}
	}
}

// cryptoPolicyLoadAttempts bounds the reloads of a policy load overtaken by
// writes; past it the call fails with a retryable conflict.
const cryptoPolicyLoadAttempts = 3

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

// gcpKMSSignatureTemplate returns the signature schemes of the template
// GCP KMS creates a key attrs describes from: a Cloud KMS key version signs
// with the single algorithm it was created as, RSA_SIGN_PKCS1_<size>_SHA256
// for an RSA key and EC_SIGN_P256_SHA256 or EC_SIGN_P384_SHA384 for an EC
// key, so it never signs PSS or with another hash. A key the backend has no
// template for signs with nothing. ok is false for a key that is not RSA or
// ECDSA. It follows rsaSignAlgorithms and ecSignAlgorithms in
// pkg/backend/gcpkms.
func gcpKMSSignatureTemplate(attrs *types.KeyAttributes) (algorithms []x509.SignatureAlgorithm, ok bool) {
	if attrs == nil || attrs.IsSymmetric() {
		return nil, false
	}
	switch attrs.KeyAlgorithm {
	case x509.RSA:
		size := types.RSAKeySize2048
		if attrs.RSAAttributes != nil && attrs.RSAAttributes.KeySize != 0 {
			size = attrs.RSAAttributes.KeySize
		}
		switch size {
		case types.RSAKeySize2048, types.RSAKeySize3072, types.RSAKeySize4096:
			return []x509.SignatureAlgorithm{x509.SHA256WithRSA}, true
		}
		return []x509.SignatureAlgorithm{}, true
	case x509.ECDSA:
		curve := "P-256"
		if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil {
			curve = attrs.ECCAttributes.Curve.Params().Name
		}
		switch curve {
		case "P-256":
			return []x509.SignatureAlgorithm{x509.ECDSAWithSHA256}, true
		case "P-384":
			return []x509.SignatureAlgorithm{x509.ECDSAWithSHA384}, true
		}
		return []x509.SignatureAlgorithm{}, true
	}
	return nil, false
}

// permitKeyCreation refuses a key no name of which the caller's policies
// let into new use for the key's use. A backend that creates the key from a
// fixed template gives it the schemes of that template only
// (creationSignatureNames).
func (s *XKMSService) permitKeyCreation(ctx context.Context, b Backend, attrs *types.KeyAttributes) error {
	if _, limited := gcpKMSSignatureTemplate(attrs); limited && backendType(b) == types.BackendTypeGCPKMS {
		// GCP KMS creates an RSA or ECDSA key as an ASYMMETRIC_SIGN key
		// whatever purpose the request names: judge it as the signing key
		// it is, so the purpose exempts nothing.
		signing := *attrs
		signing.KeyType = types.KeyTypeSigning
		attrs = &signing
	}
	use, names, ok := keyCreationNames(attrs)
	if !ok {
		return nil
	}
	if use == cryptoagility.UseKeyServiceSignature {
		if limited, ok := creationSignatureNames(backendType(b), attrs); ok {
			names = limited
		}
	}
	operator, tenant, err := s.enforcedCryptoPolicies(ctx)
	if err != nil {
		return err
	}
	nameOperator, nameTenant := keyRatedPolicies(use, attrs, operator, tenant)
	if err := policyRefusal(cryptoagility.PermitAny(use, names, nameOperator, nameTenant)); err != nil {
		return err
	}
	return keyStrengthRefusal(use, attrs, operator, tenant)
}

// backendSignatureNames returns the only signature names a key attrs
// describes can sign with on b (providerSignatureNames). ok is false when b
// does not limit the key's schemes.
func backendSignatureNames(b Backend, attrs *types.KeyAttributes) (names []cryptoagility.Name, ok bool) {
	return providerSignatureNames(backendType(b), attrs)
}

// providerSignatureNames returns the only signature names a key attrs
// describes can sign with on a key provider of the type, when it signs with
// fewer than the key's algorithm allows: GCP KMS signs with its creation
// template's single scheme (gcpKMSSignatureTemplate), Azure Key Vault and a
// phone sign an ECDSA key only under the hash its curve names (ES256, ES384,
// ES512). An RSA key on a phone is fixed too, but to a scheme the listed key
// does not name: creationSignatureNames knows it at creation only.
// ok is false when the provider does not limit the key's schemes.
func providerSignatureNames(provider types.BackendType, attrs *types.KeyAttributes) (names []cryptoagility.Name, ok bool) {
	if attrs == nil {
		return nil, false
	}
	switch provider {
	case types.BackendTypeGCPKMS:
		if algorithms, limited := gcpKMSSignatureTemplate(attrs); limited {
			return templateSignatureNames(attrs, algorithms), true
		}
	case types.BackendTypeAzureKV, types.BackendTypePhone:
		if attrs.KeyAlgorithm == x509.ECDSA && attrs.QuantumAttributes == nil {
			return []cryptoagility.Name{signatureName(attrs, ecdsaCurveHash(attrs), false)}, true
		}
	}
	return nil, false
}

// createdRSAHashes are the hashes a phone creates an RSA key for: RS256, RS384
// and RS512, always with PKCS#1 v1.5 padding.
var createdRSAHashes = []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}

// creationSignatureNames returns the only signature names a key created from
// attrs can sign with on a key provider of the type: providerSignatureNames,
// and for an RSA key on a phone the one PKCS#1 v1.5 scheme of the hash attrs
// names (RS256 for any other hash), as mapAlgorithm in pkg/backend/phone
// creates it: a phone creates no PSS key. ok is false when the provider does
// not limit the key's schemes.
func creationSignatureNames(provider types.BackendType, attrs *types.KeyAttributes) (names []cryptoagility.Name, ok bool) {
	if provider == types.BackendTypePhone && attrs != nil && attrs.KeyAlgorithm == x509.RSA && attrs.QuantumAttributes == nil {
		h := attrs.Hash
		if !slices.Contains(createdRSAHashes, h) {
			h = crypto.SHA256
		}
		return []cryptoagility.Name{signatureName(attrs, h, false)}, true
	}
	return providerSignatureNames(provider, attrs)
}

// declaredSignatureNames returns the signature names a signing key attrs
// describes can be created with on a key provider of the type, whatever hash
// its creation names, as permitKeyCreation judges it: those the provider
// limits it to (creationSignatureNames), else every name of its algorithm.
func declaredSignatureNames(provider types.BackendType, attrs *types.KeyAttributes) []cryptoagility.Name {
	set := make(cryptoagility.Set)
	for _, h := range createdRSAHashes {
		created := *attrs
		created.Hash = h
		names, limited := creationSignatureNames(provider, &created)
		if !limited {
			_, names, _ = keyCreationNames(attrs)
		}
		for _, n := range names {
			set[n] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// backendType is the type of a backend's key provider; empty when it has
// none.
func backendType(b Backend) types.BackendType {
	if b == nil {
		return ""
	}
	if kp := b.KeyProvider(); kp != nil {
		return kp.Type()
	}
	return ""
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
// be used with: an asymmetric signing key serves key-service-signature
// under its signature names, a symmetric AEAD key serves stored-secret under
// its AEAD. Other keys are not checked at creation.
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
	// A purpose exempts only a key that can serve it: an Ed25519 key
	// signs and does nothing else, whatever purpose the request names.
	switch attrs.KeyType {
	case types.KeyTypeEncryption, types.KeyTypeEncapsulation, types.KeyTypeStorage:
		if attrs.KeyAlgorithm != x509.Ed25519 {
			return "", nil, false
		}
	}
	if q := attrs.QuantumAttributes; q != nil && q.Algorithm != "" {
		name := cryptoagility.Name(q.Algorithm)
		if _, err := cryptoagility.UseKeyServiceSignature.KindOf(name); err != nil {
			return "", nil, false
		}
		return cryptoagility.UseKeyServiceSignature, []cryptoagility.Name{name}, true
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
	return cryptoagility.UseKeyServiceSignature, names, true
}

// x509SignatureSchemes is the hash and padding of each x509 signature
// algorithm a key-generation template can name.
var x509SignatureSchemes = map[x509.SignatureAlgorithm]struct {
	hash crypto.Hash
	pss  bool
}{
	x509.SHA256WithRSA:    {crypto.SHA256, false},
	x509.SHA384WithRSA:    {crypto.SHA384, false},
	x509.SHA512WithRSA:    {crypto.SHA512, false},
	x509.SHA256WithRSAPSS: {crypto.SHA256, true},
	x509.SHA384WithRSAPSS: {crypto.SHA384, true},
	x509.SHA512WithRSAPSS: {crypto.SHA512, true},
	x509.ECDSAWithSHA256:  {crypto.SHA256, false},
	x509.ECDSAWithSHA384:  {crypto.SHA384, false},
	x509.ECDSAWithSHA512:  {crypto.SHA512, false},
	x509.PureEd25519:      {0, false},
}

// templateSignatureNames names the schemes a generation template fixes for
// a new key. A scheme the policy cannot name is left out, so a template of
// none the policy can judge creates a key outside every policy that lists
// the use.
func templateSignatureNames(attrs *types.KeyAttributes, algorithms []x509.SignatureAlgorithm) []cryptoagility.Name {
	var names []cryptoagility.Name
	for _, a := range algorithms {
		scheme, known := x509SignatureSchemes[a]
		if !known {
			continue
		}
		if name := signatureName(attrs, scheme.hash, scheme.pss); name != "" {
			names = append(names, name)
		}
	}
	return names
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

// ecdsaCurveHash is the hash an ECDSA key's curve names (P-384 SHA-384,
// P-521 SHA-512); a curve that is not known names the weakest, SHA-256.
func ecdsaCurveHash(attrs *types.KeyAttributes) crypto.Hash {
	if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil {
		switch attrs.ECCAttributes.Curve.Params().BitSize {
		case 384:
			return crypto.SHA384
		case 521:
			return crypto.SHA512
		}
	}
	return crypto.SHA256
}

// keyStrengthRefusal refuses a key weaker than a minimum strength a policy
// sets for the use, and a classical RSA key whose modulus is below a
// minimum RSA modulus a policy sets for it (contract §4). A signature is
// named by its hash, and the name does not carry the key's strength, so the
// key is rated on its own (keyStrength): an ECDSA key by its curve, an RSA
// key by its modulus.
func keyStrengthRefusal(use cryptoagility.Use, attrs *types.KeyAttributes, operator, tenant *cryptoagility.Policy) error {
	bits, rated := keyStrength(attrs)
	if !rated {
		return nil
	}
	if attrs.KeyAlgorithm == x509.RSA {
		if err := rsaModulusRefusal(use, keyModulusBits(attrs), operator, tenant); err != nil {
			return err
		}
	}
	for _, p := range []*cryptoagility.Policy{operator, tenant} {
		if p == nil {
			continue
		}
		for _, up := range p.Uses {
			if up.Use == use && up.MinStrength > 0 && bits < up.MinStrength {
				return &ErrValidation{Sentinel: cryptoagility.ErrNoAllowedAlgorithm, Detail: fmt.Sprintf("%s: the key's %s rates at %d bits, below the policy's minimum of %d", use, keyStrengthBasis(attrs), bits, up.MinStrength)}
			}
		}
	}
	return nil
}

// rsaModulusRefusal refuses an RSA modulus of bits below the minimum RSA
// modulus the operator or tenant policy sets for the use.
func rsaModulusRefusal(use cryptoagility.Use, bits int, operator, tenant *cryptoagility.Policy) error {
	ok, err := cryptoagility.RSAModulusPermitted(use, bits, operator, tenant)
	if err != nil {
		return policyRefusal(err)
	}
	if !ok {
		return &ErrValidation{Sentinel: cryptoagility.ErrNoAllowedAlgorithm, Detail: fmt.Sprintf("%s: the key's %d-bit RSA modulus is below the policy's minimum RSA modulus", use, bits)}
	}
	return nil
}

// permitRSAModulus refuses an RSA key of modulus bits below the minimum RSA
// modulus the caller's policies set for the use.
func (s *XKMSService) permitRSAModulus(ctx context.Context, use cryptoagility.Use, bits int) error {
	operator, tenant, err := s.enforcedCryptoPolicies(ctx)
	if err != nil {
		return err
	}
	return rsaModulusRefusal(use, bits, operator, tenant)
}

// keyStrength rates a classical ECDSA or RSA key. An ECDSA key is
// rated by its curve's strength. An RSA key is rated by its modulus
// (rsaModulusStrength); a key that names no size is rated as RSA-2048, the
// smallest size a key is created with (types.ValidateRSAKeySize). rated is
// false for any other key, which its names alone rate.
func keyStrength(attrs *types.KeyAttributes) (bits int, rated bool) {
	if attrs == nil || (attrs.QuantumAttributes != nil && attrs.QuantumAttributes.Algorithm != "") {
		return 0, false
	}
	switch attrs.KeyAlgorithm {
	case x509.ECDSA:
		// The curve's own rating, not the signature its hash pairs with:
		// P-224 pairs with SHA-256 but rates at 112 bits, not 128.
		bits, _ = cryptoagility.Strength(cryptoagility.KindCurve, cryptoagility.Name(keyCurveName(attrs)))
		return bits, true
	case x509.RSA:
		return rsaModulusStrength(keyModulusBits(attrs)), true
	}
	return 0, false
}

// keyCurveName names an ECDSA key's curve; a key that names none is rated
// as P-256, the curve a key is created on when the request names none.
func keyCurveName(attrs *types.KeyAttributes) string {
	if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil {
		return attrs.ECCAttributes.Curve.Params().Name
	}
	return string(types.CurveP256)
}

// keyModulusBits is an RSA key's modulus size; a key that names none is
// rated as RSA-2048, the smallest size a key is created with.
func keyModulusBits(attrs *types.KeyAttributes) int {
	if attrs.RSAAttributes != nil && attrs.RSAAttributes.KeySize != 0 {
		return attrs.RSAAttributes.KeySize
	}
	return types.RSAKeySize2048
}

// keyStrengthBasis names what keyStrength rates a key by.
func keyStrengthBasis(attrs *types.KeyAttributes) string {
	if attrs.KeyAlgorithm == x509.RSA {
		return "modulus"
	}
	return "curve"
}

// rsaModulusStrength is the security strength in bits of an RSA modulus
// (NIST SP 800-57 Part 1, table 2); zero below 1024 bits.
func rsaModulusStrength(modulusBits int) int {
	switch {
	case modulusBits >= 15360:
		return 256
	case modulusBits >= 7680:
		return 192
	case modulusBits >= 3072:
		return 128
	case modulusBits >= 2048:
		return 112
	case modulusBits >= 1024:
		return 80
	}
	return 0
}

// keyRatedPolicies returns the policies a key's signature names are judged
// under. An RSA signature name carries no modulus size, so the name table
// rates it as the smallest modulus, RSA-2048 (112 bits): judged by its
// name, a 128-bit minimum would refuse RSA-3072 and RSA-4096 too. For a
// classical RSA key the use's minimum strength is judged on the key's
// modulus instead (keyStrengthRefusal, which the caller runs with the
// policies as they are) and left out of the name check. An RSA modulus is
// at most 4096 bits (types.ValidateRSAKeySize), rated at most 128 bits, so
// every hash an RSA name carries (SHA-256 and up) is as strong as the key.
// Any other key is judged under the policies as they are.
func keyRatedPolicies(use cryptoagility.Use, attrs *types.KeyAttributes, operator, tenant *cryptoagility.Policy) (*cryptoagility.Policy, *cryptoagility.Policy) {
	if attrs == nil || attrs.KeyAlgorithm != x509.RSA || (attrs.QuantumAttributes != nil && attrs.QuantumAttributes.Algorithm != "") {
		return operator, tenant
	}
	return withoutMinStrength(operator, use), withoutMinStrength(tenant, use)
}

// withoutMinStrength returns a copy of p whose policy for use sets no
// minimum strength; p itself is not changed.
func withoutMinStrength(p *cryptoagility.Policy, use cryptoagility.Use) *cryptoagility.Policy {
	if p == nil {
		return nil
	}
	cp := *p
	cp.Uses = slices.Clone(p.Uses)
	for i := range cp.Uses {
		if cp.Uses[i].Use == use {
			cp.Uses[i].MinStrength = 0
		}
	}
	return &cp
}

// defaultSignatureHash is the hash an RSA or ECDSA signature request that
// names none is made and verified under (contract §4), among the SHA-2
// schemes the key can sign with on b (backendSignatureNames): the name Choose
// takes from those the policies allow, as discovery names it. The defaults
// of key-service-signature start with SHA-256, the default with no policy,
// so a governed and an ungoverned call agree whenever they can; without it
// Choose takes another, so an omitted hash is not refused while the
// policies allow the key another. Sign and Verify both resolve an omitted
// hash here, and Sign reports the hash it signed under. ok is false when
// the policies allow none.
func defaultSignatureHash(b Backend, attrs *types.KeyAttributes, pss bool, operator, tenant *cryptoagility.Policy) (crypto.Hash, bool) {
	runs, limited := backendSignatureNames(b, attrs)
	byName := make(map[cryptoagility.Name]crypto.Hash)
	var names []cryptoagility.Name
	for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		name := signatureName(attrs, h, pss)
		if name == "" || (limited && !slices.Contains(runs, name)) {
			continue
		}
		byName[name] = h
		names = append(names, name)
	}
	allowed, err := cryptoagility.Allowed(cryptoagility.UseKeyServiceSignature, cryptoagility.NewSet(names...), operator, tenant, nil)
	if err != nil {
		return 0, false
	}
	name, err := cryptoagility.Choose(cryptoagility.UseKeyServiceSignature, allowed, operator, tenant, nil)
	if err != nil {
		return 0, false
	}
	h, ok := byName[name]
	return h, ok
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
// length names. Ed25519ph and Ed25519ctx (variant) are not pure Ed25519
// and have no contract name, as selectedSignScheme treats them. ok is
// false when the request names no scheme.
func requestSignatureName(attrs *types.KeyAttributes, hash, padding string, data []byte, variant bool) (cryptoagility.Name, bool) {
	if attrs.KeyAlgorithm == x509.Ed25519 {
		if variant {
			return "", false
		}
		return signatureName(attrs, 0, false), true
	}
	if attrs.QuantumAttributes != nil && attrs.QuantumAttributes.Algorithm != "" {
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
	name := signatureName(attrs, h, pss)
	return name, name != ""
}

// signatureRequest is what a sign or verify request names of its scheme.
type signatureRequest struct {
	hash, padding string
	data          []byte
	// variant is an Ed25519ph or Ed25519ctx request.
	variant bool
}

// judgedSigner is the signer a governed sign request was judged on and the
// key version it holds. Sign signs with it, so the key that signs is the
// key the policy judged; a rotation between the check and the signature
// is refused (checkSignerVersion).
type judgedSigner struct {
	signer  crypto.Signer
	version uint32
	// hash is the hash chosen for a request that named none, by the policies
	// or by the key's own template; empty when the request named one.
	hash string
}

// permitSignature checks a sign request against the key-service-signature
// policies before the key is used. A request that
// names no scheme the policy can judge is checked as the empty name:
// outside every policy that lists the use, so a governed call is refused
// before admission rather than run unjudged. A permitted, governed sign
// request returns the signer it judged (nil for a key the signer's public
// key cannot name). A call no policy governs returns a signer only for an
// omitted hash on a key its backend limits (templateSigner).
func (s *XKMSService) permitSignature(ctx context.Context, k *versionedKey, r signatureRequest) (judgedSigner, error) {
	operator, tenant, err := s.enforcedCryptoPolicies(ctx)
	if err != nil {
		return judgedSigner{}, err
	}
	if !cryptoagility.ListsUse(cryptoagility.UseKeyServiceSignature, operator, tenant) {
		return templateSigner(ctx, k, r), nil
	}
	// A signature is made by the current version: judge that one. A key
	// with no current version is refused, never run unjudged.
	cur, err := k.current()
	if err != nil {
		return judgedSigner{}, err
	}
	if cur.attrs == nil {
		return judgedSigner{}, &ErrValidation{Sentinel: cryptoagility.ErrNoAllowedAlgorithm, Detail: fmt.Sprintf("key %q has no version the policy can judge", k.keyID)}
	}
	version := cur.number
	attrs, signer, err := signerAttributes(ctx, k.backend, cur.attrs)
	if err != nil {
		return judgedSigner{}, err
	}
	nameOperator, nameTenant := keyRatedPolicies(cryptoagility.UseKeyServiceSignature, attrs, operator, tenant)
	var chosen string
	if r.hash == "" && (attrs.KeyAlgorithm == x509.ECDSA || attrs.KeyAlgorithm == x509.RSA) {
		// An omitted hash takes the default the policies permit for the
		// key on its backend (defaultSignatureHash), not a fixed default
		// the policies may exclude or the backend cannot sign with.
		if pss, err := parseSignaturePadding(r.padding, attrs.KeyAlgorithm); err == nil {
			if h, ok := defaultSignatureHash(k.backend, attrs, pss, nameOperator, nameTenant); ok {
				chosen = h.String()
				r.hash = chosen
			}
		}
	}
	if err := keyStrengthRefusal(cryptoagility.UseKeyServiceSignature, attrs, operator, tenant); err != nil {
		return judgedSigner{}, err
	}
	name, _ := requestSignatureName(attrs, r.hash, r.padding, r.data, r.variant)
	if err := policyRefusal(cryptoagility.Permit(cryptoagility.UseKeyServiceSignature, name, nameOperator, nameTenant)); err != nil {
		return judgedSigner{}, err
	}
	if signer == nil {
		version = 0
	}
	return judgedSigner{signer: signer, version: version, hash: chosen}, nil
}

// templateSigner resolves the omitted hash of a sign request no policy
// governs for an ECDSA key whose backend signs with fewer schemes than the
// key's algorithm allows (backendSignatureNames): GCP KMS signs a P-384 key
// with SHA-384 only, so the SHA-256 default would be refused. The hash is
// taken from the signer's own public key, as the listed key may name no
// curve, and that signer is returned to sign with. Any other request, and a
// key whose signer cannot be read, returns nothing: Sign runs as it does for
// a request without a policy and reports what fails.
func templateSigner(ctx context.Context, k *versionedKey, r signatureRequest) judgedSigner {
	cur, err := k.current()
	if err != nil || r.hash != "" || cur.attrs == nil || cur.attrs.KeyAlgorithm != x509.ECDSA {
		return judgedSigner{}
	}
	if _, limited := backendSignatureNames(k.backend, cur.attrs); !limited {
		return judgedSigner{}
	}
	attrs, signer, err := signerAttributes(ctx, k.backend, cur.attrs)
	if err != nil || signer == nil {
		return judgedSigner{}
	}
	h, ok := defaultSignatureHash(k.backend, attrs, false, nil, nil)
	if !ok {
		return judgedSigner{}
	}
	return judgedSigner{signer: signer, version: cur.number, hash: h.String()}
}

// permitVerifyKey checks a verify request against the key-service-signature
// policies for the key version attrs describes, named from pub, the public
// key that version verifies with, so the key judged is the key that
// verifies. A request that names no scheme the policy can judge is checked
// as the empty name, as permitSignature does.
func (s *XKMSService) permitVerifyKey(ctx context.Context, attrs *types.KeyAttributes, pub crypto.PublicKey, r signatureRequest) error {
	operator, tenant, err := s.enforcedCryptoPolicies(ctx)
	if err != nil {
		return err
	}
	if !cryptoagility.ListsUse(cryptoagility.UseKeyServiceSignature, operator, tenant) {
		return nil
	}
	if q := attrs.QuantumAttributes; q == nil || q.Algorithm == "" {
		if attrs, err = publicKeyAttributes(attrs, pub); err != nil {
			return err
		}
	}
	if err := keyStrengthRefusal(cryptoagility.UseKeyServiceSignature, attrs, operator, tenant); err != nil {
		return err
	}
	nameOperator, nameTenant := keyRatedPolicies(cryptoagility.UseKeyServiceSignature, attrs, operator, tenant)
	name, _ := requestSignatureName(attrs, r.hash, r.padding, r.data, r.variant)
	return policyRefusal(cryptoagility.PermitVerify(cryptoagility.UseKeyServiceSignature, name, nameOperator, nameTenant, cryptoPolicyNow()))
}

// verifyHashes returns the hashes Verify tries req's signature under with
// the key version attrs describes, whose public key is pub: the request's
// own hash when it names one. An RSA or ECDSA request that names none is
// tried under SHA-256, the default a signature made before the policies
// changed was made under, and, when the default for the key on its backend
// differs (defaultSignatureHash), under that default too, so a signature
// Sign made with an omitted hash verifies with an omitted hash, also when no
// policy governs the call. "" is the SHA-256 default.
func (s *XKMSService) verifyHashes(ctx context.Context, b Backend, attrs *types.KeyAttributes, pub crypto.PublicKey, req *transport.VerifyRequest) []string {
	plain := []string{req.Hash}
	if req.Hash != "" || req.DataIsDigest || attrs == nil {
		// A caller-built digest has the length of the hash that made it;
		// only SHA-256 is its default.
		return plain
	}
	if q := attrs.QuantumAttributes; q != nil && q.Algorithm != "" {
		return plain
	}
	operator, tenant, err := s.enforcedCryptoPolicies(ctx)
	if err != nil {
		return plain
	}
	keyAttrs, err := publicKeyAttributes(attrs, pub)
	if err != nil || (keyAttrs.KeyAlgorithm != x509.ECDSA && keyAttrs.KeyAlgorithm != x509.RSA) {
		return plain
	}
	pss, err := parseSignaturePadding(req.Padding, keyAttrs.KeyAlgorithm)
	if err != nil {
		return plain
	}
	nameOperator, nameTenant := keyRatedPolicies(cryptoagility.UseKeyServiceSignature, keyAttrs, operator, tenant)
	h, ok := defaultSignatureHash(b, keyAttrs, pss, nameOperator, nameTenant)
	if !ok || h == crypto.SHA256 {
		return plain
	}
	return []string{"", h.String()}
}

// signerAttributes returns the attributes of the key the backend's signer
// actually holds, and that signer: a classical signer whose family differs
// from the listed one is refused, and an ECDSA signer's curve, which rates
// its curve (keyStrengthRefusal), is taken from its public key, not from the
// listing. A quantum key is named by its listed parameter set and returns
// no signer.
func signerAttributes(ctx context.Context, b Backend, attrs *types.KeyAttributes) (*types.KeyAttributes, crypto.Signer, error) {
	if attrs.QuantumAttributes != nil && attrs.QuantumAttributes.Algorithm != "" {
		return attrs, nil, nil
	}
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		return nil, nil, wrapOperationError(ErrSigningFailed, "failed to get signer", err)
	}
	resolved, err := publicKeyAttributes(attrs, signer.Public())
	if err != nil {
		return nil, nil, err
	}
	return resolved, signer, nil
}

// publicKeyAttributes returns attrs as pub, the key's actual public key,
// describes it: a classical key whose family differs from the listed one
// is refused, an ECDSA key's curve is taken from pub, and an RSA key's
// modulus size from pub's modulus.
func publicKeyAttributes(attrs *types.KeyAttributes, pub crypto.PublicKey) (*types.KeyAttributes, error) {
	var family x509.PublicKeyAlgorithm
	resolved := *attrs
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		family = x509.ECDSA
		resolved.ECCAttributes = &types.ECCAttributes{Curve: pub.Curve}
	case ed25519.PublicKey:
		family = x509.Ed25519
	case *rsa.PublicKey:
		family = x509.RSA
		if pub.N != nil {
			resolved.RSAAttributes = &types.RSAAttributes{KeySize: pub.N.BitLen()}
		}
	default:
		return nil, &ErrValidation{Sentinel: cryptoagility.ErrNoAllowedAlgorithm, Detail: fmt.Sprintf("the key holds a %T, which names no scheme the policy can judge", pub)}
	}
	if family != attrs.KeyAlgorithm {
		return nil, &ErrValidation{Sentinel: cryptoagility.ErrNoAllowedAlgorithm, Detail: fmt.Sprintf("the key is listed as %s, it holds %s", attrs.KeyAlgorithm, family)}
	}
	return &resolved, nil
}

// storedSecretName names the AEAD an encrypt request runs with key version
// v, the version that encrypts (the key's current one): v's AEAD in its
// default mode, nothing (outside every stored-secret policy) in an
// unauthenticated mode or with a version that has no AEAD.
// storedSecretCheck returns the stored-secret policy check of an encrypt
// request in mode: it judges the AEAD of k's current version, the one that
// encrypts. Encrypt and EncryptBatch run it before admission and again as
// the admission check, under the key record's lock after any re-resolve and
// before anything is charged, so a rotation between the two never lets a
// version the policy did not judge encrypt, and a refused call counts no
// use.
func (s *XKMSService) storedSecretCheck(ctx context.Context, mode string) func(*versionedKey) error {
	return func(k *versionedKey) error {
		cur, err := k.current()
		if err != nil {
			return err
		}
		return s.permitAlgorithm(ctx, cryptoagility.UseStoredSecret, storedSecretName(cur, mode))
	}
}

func storedSecretName(v keyVersion, mode string) cryptoagility.Name {
	if v.attrs == nil || nonAEADMode(mode) || v.attrs.KeyType == types.KeyTypeHMAC {
		return ""
	}
	if _, aead := symmetricKeyAlgorithms[v.attrs.SymmetricAlgorithm]; !aead {
		return ""
	}
	name, _ := aeadName(v.attrs.SymmetricAlgorithm)
	return name
}

// isPolicyRefusal reports whether err is a policy's refusal of a name, as
// opposed to a fault reading the policies, which refuses every version.
func isPolicyRefusal(err error) bool {
	return errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) || errors.Is(err, cryptoagility.ErrAlgorithmRetired)
}

// permittedVersions returns the versions check permits, in order. A version
// the policy refuses is skipped, so a key whose older version the policy
// now refuses still serves its permitted ones; when it refuses every
// version, the refusal of the first is returned. Any other error of check
// is returned as it is.
func permittedVersions(versions []keyVersion, check func(keyVersion) error) ([]keyVersion, error) {
	permitted := make([]keyVersion, 0, len(versions))
	var refused error
	for _, v := range versions {
		err := check(v)
		if err == nil {
			permitted = append(permitted, v)
			continue
		}
		if !isPolicyRefusal(err) {
			return nil, err
		}
		if refused == nil {
			refused = err
		}
	}
	if len(permitted) == 0 && refused != nil {
		return nil, refused
	}
	return permitted, nil
}

// storedSecretVersionName names the AEAD a decryption by one key version
// runs, as storedSecretName does for the key: the version's own AEAD, so a
// version is judged by the algorithm that decrypts.
func storedSecretVersionName(attrs *types.KeyAttributes, mode string) cryptoagility.Name {
	if attrs == nil || attrs.KeyType == types.KeyTypeHMAC || nonAEADMode(mode) {
		return ""
	}
	if _, aead := symmetricKeyAlgorithms[attrs.SymmetricAlgorithm]; !aead {
		return ""
	}
	name, _ := aeadName(attrs.SymmetricAlgorithm)
	return name
}

// permitDecryptVersion refuses a version whose AEAD the caller's policies
// no longer let decrypt (storedSecretVersionName).
func (s *XKMSService) permitDecryptVersion(ctx context.Context, mode string) func(keyVersion) error {
	return func(v keyVersion) error {
		return s.permitVerifyAlgorithm(ctx, cryptoagility.UseStoredSecret, storedSecretVersionName(v.attrs, mode))
	}
}

// permitSomeDecryptVersion refuses a decryption, before the key is
// admitted, when the policies let none of the key's versions decrypt.
func (s *XKMSService) permitSomeDecryptVersion(ctx context.Context, k *versionedKey, mode string) error {
	numbers := make([]uint32, 0, len(k.present))
	for n := range k.present {
		numbers = append(numbers, n)
	}
	// Newest first, so the refusal reported is the newest version's.
	slices.Sort(numbers)
	slices.Reverse(numbers)
	versions := make([]keyVersion, 0, len(numbers))
	for _, n := range numbers {
		versions = append(versions, keyVersion{number: n, attrs: k.present[n]})
	}
	if len(versions) == 0 {
		return s.permitVerifyAlgorithm(ctx, cryptoagility.UseStoredSecret, "")
	}
	_, err := permittedVersions(versions, s.permitDecryptVersion(ctx, mode))
	return err
}

// refuseNonCanonicalWrapName refuses a wrap algorithm spelled as a case
// variant of a canonical name ("aes_256_kwp" for AES_256_KWP). The wrap
// verbs run it before the policy and size checks, so the name the policy
// judges, the name the size check reads and the name the mechanism table
// resolves are one string: a variant would otherwise pass a case-blind
// check under one name and run, or be refused, under another. A name that
// is no variant of a canonical one is left to the verb, whose backend or
// mechanism table decides it.
func refuseNonCanonicalWrapName(algorithm, operation string) error {
	if _, canonical := wrapMechanisms[types.KeyWrapAlgorithm(algorithm)]; canonical {
		return nil
	}
	for name := range wrapMechanisms {
		if name.Equals(algorithm) {
			return &ErrValidation{
				Sentinel: ErrOperationNotSupported,
				Detail:   fmt.Sprintf("unsupported %s algorithm: %s (the name is %s)", operation, algorithm, name),
			}
		}
	}
	return nil
}

// wrapNamedAESBits is the AES key size a size-named key wrap names.
var wrapNamedAESBits = map[types.KeyWrapAlgorithm]int{
	types.WrapAES128KWP: 128,
	types.WrapAES256KWP: 256,
}

// aesKeyBits is the size of an AES key by its symmetric algorithm.
var aesKeyBits = map[types.SymmetricAlgorithm]int{
	types.SymmetricAES128GCM: 128,
	types.SymmetricAES192GCM: 192,
	types.SymmetricAES256GCM: 256,
}

// checkWrapKeySize refuses a size-named AES key wrap (AES_128_KWP,
// AES_256_KWP) by a key that is not an AES key of that size. The wrap
// implementation runs every AES-KWP name as generic AES-KWP over the key it
// is given, so without this a policy allowing only AES_256_KWP would admit
// a wrap under a 128-bit key. It runs before the target is exported or a
// use counted. A key whose size is not known is refused.
func checkWrapKeySize(algorithm string, attrs *types.KeyAttributes) error {
	if types.KeyWrapAlgorithm(algorithm) == types.WrapAESGCM {
		// AES_GCM runs the wrapping key's own symmetric encrypter: a key
		// whose cipher is not AES-GCM would wrap under another AEAD while
		// the result names AES_GCM.
		if attrs != nil && attrs.IsSymmetric() && aesKeyBits[attrs.SymmetricAlgorithm] != 0 {
			return nil
		}
		return &ErrValidation{Sentinel: cryptoagility.ErrNoAllowedAlgorithm, Detail: fmt.Sprintf("%s needs an AES-GCM wrapping key", algorithm)}
	}
	want, named := wrapNamedAESBits[types.KeyWrapAlgorithm(algorithm)]
	if !named {
		return nil
	}
	got := 0
	if attrs != nil && attrs.IsSymmetric() {
		got = aesKeyBits[attrs.SymmetricAlgorithm]
	}
	if got == want {
		return nil
	}
	if got == 0 {
		return &ErrValidation{Sentinel: cryptoagility.ErrNoAllowedAlgorithm, Detail: fmt.Sprintf("%s needs a %d-bit AES key; the wrapping key is not an AES key of known size", algorithm, want)}
	}
	return &ErrValidation{Sentinel: cryptoagility.ErrNoAllowedAlgorithm, Detail: fmt.Sprintf("%s needs a %d-bit AES key; the wrapping key is %d-bit", algorithm, want, got)}
}

// precheckWrapKeySize runs checkWrapKeySize on a WrapKeyByID request's
// wrapping key before the target is exported. A wrapping key that does not
// resolve is left to the lookup that follows the export, which reports it
// in its usual order; the check runs again on the version that wraps.
func (s *XKMSService) precheckWrapKeySize(ctx context.Context, req *transport.WrapKeyByIDRequest) error {
	if _, named := wrapNamedAESBits[types.KeyWrapAlgorithm(req.Algorithm)]; !named && types.KeyWrapAlgorithm(req.Algorithm) != types.WrapAESGCM {
		return nil
	}
	b, err := s.resolveTenantBackend(req.WrappingKeyBackend, scopedTenantIDFromContext(ctx))
	if err != nil {
		return nil
	}
	k, err := s.resolveKey(ctx, b, req.WrappingKeyBackend, req.WrappingKeyID)
	if err != nil {
		return nil
	}
	return checkWrapKeySize(req.Algorithm, k.representative())
}
