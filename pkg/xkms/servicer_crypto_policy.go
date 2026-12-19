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

package xkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The CryptoPolicy* methods serve the cryptographic agility policies of
// contract §4 (docs/crypto-agility/engineering.md): the operator policy,
// which any caller holding crypto_policy:get reads and only a system-tenant
// identity writes, and the caller's own tenant's policy, which can only
// narrow the operator's.

// ErrInvalidCryptoPolicy is returned for a malformed policy request: an
// unknown scope, a missing policy, a policy that does not validate or one
// wider than the operator's.
var ErrInvalidCryptoPolicy = errors.New("keystore: invalid crypto policy")

// SetCryptoPolicyStore wires the crypto policy store.
//
// The fault is cleared last and read first (CryptoPolicies,
// enforcedCryptoPolicies), so a reader never sees a state between a
// failure and the store that replaces it other than a refusal.
func (s *XKMSService) SetCryptoPolicyStore(store *policystore.Store) {
	s.cryptoPolicies.store(store)
	s.cryptoPolicyCache.clear()
	s.cryptoPolicyFault.Store(nil)
}

// SetCryptoPolicyStoreFailed records that the crypto policy store was
// configured but could not be opened or built. Unlike a service with no
// store wired, whose key verbs are not limited by any policy, every key
// verb a policy would judge then fails with ErrNotConfigured naming cause:
// the policies the unavailable store holds may be restrictive.
func (s *XKMSService) SetCryptoPolicyStoreFailed(cause error) {
	if cause == nil {
		cause = errors.New("unknown failure")
	}
	err := fmt.Errorf("%w: the crypto policy store failed to open: %w", ErrNotConfigured, cause)
	// The fault is published before the previous store is dropped, so no
	// call runs under that store's policies once the failure is recorded.
	s.cryptoPolicyFault.Store(&err)
	s.cryptoPolicies.store(nil)
	s.cryptoPolicyCache.clear()
}

// CryptoPolicyGet returns the operator policy or the caller's tenant's.
func (s *XKMSService) CryptoPolicyGet(ctx context.Context, req *transport.CryptoPolicyRequest) (*transport.CryptoPolicy, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if err := s.authorizeAudited(ctx, "", auth.ResourceCryptoPolicy, auth.ActionGet); err != nil {
		return nil, err
	}
	store := s.cryptoPolicies.load()
	switch req.Scope {
	case transport.CryptoPolicyScopeOperator:
		if store == nil {
			return nil, ErrNotConfigured
		}
		rec, err := store.Operator(ctx)
		if err != nil {
			return nil, err
		}
		return cryptoPolicyToTransport(req.Scope, "", rec), nil
	case transport.CryptoPolicyScopeTenant:
		tenant, err := policyTenant(ctx, "get crypto policy", req.Tenant)
		if err != nil {
			return nil, err
		}
		if store == nil {
			return nil, ErrNotConfigured
		}
		rec, err := store.Tenant(ctx, tenant)
		if err != nil {
			return nil, err
		}
		return cryptoPolicyToTransport(req.Scope, tenant, rec), nil
	}
	return nil, unknownCryptoPolicyScope(req.Scope)
}

// CryptoPolicySet replaces the operator policy or the caller's tenant's.
// A tenant policy naming something the operator's does not allow is
// refused; the operator policy is written even when it narrows a tenant's
// below what that tenant wrote, because the allowed set of every call
// applies both (cryptoagility.Allowed).
func (s *XKMSService) CryptoPolicySet(ctx context.Context, req *transport.CryptoPolicySetRequest) (*transport.CryptoPolicy, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if err := s.authorizeAudited(ctx, "", auth.ResourceCryptoPolicy, auth.ActionUpdate); err != nil {
		return nil, err
	}
	store := s.cryptoPolicies.load()
	switch req.Scope {
	case transport.CryptoPolicyScopeOperator:
		if !qrdbsdk.IdentityIsSystemTenant(auth.GetIdentity(ctx)) {
			return nil, refuseTenant(ctx, "set operator crypto policy", "")
		}
		if store == nil {
			return nil, ErrNotConfigured
		}
		policy, err := cryptoPolicyFromTransport(req.Policy)
		if err != nil {
			return nil, err
		}
		if err := s.refuseCryptoPolicyLockout(policy); err != nil {
			return nil, err
		}
		rec, err := store.PutOperator(ctx, req.Revision, policy)
		if err != nil {
			return nil, cryptoPolicyWriteError(err)
		}
		s.cryptoPolicyCache.clear()
		return cryptoPolicyToTransport(req.Scope, "", rec), nil
	case transport.CryptoPolicyScopeTenant:
		tenant, err := policyTenant(ctx, "set crypto policy", req.Tenant)
		if err != nil {
			return nil, err
		}
		if store == nil {
			return nil, ErrNotConfigured
		}
		policy, err := cryptoPolicyFromTransport(req.Policy)
		if err != nil {
			return nil, err
		}
		rec, err := store.PutTenant(ctx, tenant, req.Revision, policy)
		if err != nil {
			return nil, cryptoPolicyWriteError(err)
		}
		s.cryptoPolicyCache.clear()
		return cryptoPolicyToTransport(req.Scope, tenant, rec), nil
	}
	return nil, unknownCryptoPolicyScope(req.Scope)
}

// sealingAEAD is the AEAD a backend's Seal runs (AES-256-GCM under a key
// derived from the sealing key), which the stored-secret use names.
const sealingAEAD = types.SymmetricAES256GCM

// sealsWithAEAD reports whether the default backend seals, and seals with
// sealingAEAD. A TPM 2.0 backend seals a keyed-hash object natively, so its
// sealing does not depend on the AEAD.
func (s *XKMSService) sealsWithAEAD() bool {
	if !s.CanSealDirect() {
		return false
	}
	b, err := s.LookupDefaultBackend()
	return err == nil && !isTPM2Backend(b)
}

// refuseCryptoPolicyLockout refuses an operator policy that would stop a
// key the service itself depends on: one that lets none of the CA key's
// signatures into signed-document use, or that forbids the sealing AEAD
// for stored-secret while the default backend seals. The refusal names the
// key, and nothing is written. A CA whose certificate cannot be read is
// refused too: the guard cannot tell what it depends on.
func (s *XKMSService) refuseCryptoPolicyLockout(policy *cryptoagility.Policy) error {
	if ca := s.CA(); ca != nil {
		cert, err := ca.CACertificate()
		if err != nil || cert == nil {
			return &ErrValidation{Sentinel: ErrInvalidCryptoPolicy, Detail: fmt.Sprintf("the CA certificate cannot be read to check the policy against the CA key: %v", err)}
		}
		if attrs, known := caKeyAttributes(cert); known {
			if use, names, ok := keyCreationNames(attrs); ok {
				if err := cryptoagility.PermitAny(use, names, policy, nil); err != nil {
					return &ErrValidation{Sentinel: ErrInvalidCryptoPolicy, Detail: fmt.Sprintf("the CA key (%s, subject %q) depends on a name the policy forbids: %v", attrs.KeyAlgorithm, cert.Subject.CommonName, err)}
				}
			}
		}
	}
	if s.sealsWithAEAD() && cryptoagility.ListsUse(cryptoagility.UseStoredSecret, policy, nil) {
		name, ok := aeadName(sealingAEAD)
		if !ok {
			return &ErrValidation{Sentinel: ErrInvalidCryptoPolicy, Detail: "the sealing AEAD has no policy name"}
		}
		if err := cryptoagility.Permit(cryptoagility.UseStoredSecret, name, policy, nil); err != nil {
			return &ErrValidation{Sentinel: ErrInvalidCryptoPolicy, Detail: fmt.Sprintf("the sealing key (%s) depends on a name the policy forbids: %v", sealingKeyCNPrefix, err)}
		}
	}
	return nil
}

// caKeyAttributes describes the CA's key, a signing key, by its
// certificate's public key. known is false for a key the signed-document
// names do not cover.
func caKeyAttributes(cert *x509.Certificate) (*types.KeyAttributes, bool) {
	attrs := &types.KeyAttributes{KeyType: types.KeyTypeSigning}
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		attrs.KeyAlgorithm = x509.ECDSA
		attrs.ECCAttributes = &types.ECCAttributes{Curve: pub.Curve}
	case *rsa.PublicKey:
		attrs.KeyAlgorithm = x509.RSA
		attrs.RSAAttributes = &types.RSAAttributes{KeySize: pub.N.BitLen()}
	case ed25519.PublicKey:
		attrs.KeyAlgorithm = x509.Ed25519
	default:
		return nil, false
	}
	return attrs, true
}

// CryptoPolicies returns the operator policy and the caller's tenant's
// policy, the two cryptoagility.Allowed applies to a call. A policy that is
// not stored, and every policy when no store is wired, is nil: it limits
// nothing.
func (s *XKMSService) CryptoPolicies(ctx context.Context) (operator, tenant *cryptoagility.Policy, err error) {
	if fault := s.cryptoPolicyFault.Load(); fault != nil {
		return nil, nil, *fault
	}
	store := s.cryptoPolicies.load()
	if store == nil {
		return nil, nil, nil
	}
	name, err := policyTenant(ctx, "read crypto policies", "")
	if err != nil {
		return nil, nil, err
	}
	op, err := store.Operator(ctx)
	if err != nil {
		return nil, nil, err
	}
	tn, err := store.Tenant(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	return storedPolicy(op), storedPolicy(tn), nil
}

// storedPolicy returns a record's policy, nil when none is stored.
func storedPolicy(rec *policystore.Record) *cryptoagility.Policy {
	if rec.Revision == 0 {
		return nil
	}
	return &rec.Policy
}

// policyTenant resolves the tenant whose policy a call reads or writes: the
// caller's own, which requested may name or leave empty. The system
// tenant's own policy is stored under its ID.
func policyTenant(ctx context.Context, op, requested string) (string, error) {
	tenant, err := ownTenant(ctx, op, requested)
	if err != nil {
		return "", err
	}
	if tenant == "" {
		return qrdbsdk.SystemTenantID, nil
	}
	return tenant, nil
}

func unknownCryptoPolicyScope(scope string) error {
	return fmt.Errorf("%w: unknown scope %q (want %q or %q)", ErrInvalidCryptoPolicy, scope,
		transport.CryptoPolicyScopeOperator, transport.CryptoPolicyScopeTenant)
}

// cryptoPolicyWriteError marks a store's refusal of the policy itself as
// the caller's error. A revision conflict or a store fault is returned as
// it is.
func cryptoPolicyWriteError(err error) error {
	if errors.Is(err, cryptoagility.ErrInvalidPolicy) || errors.Is(err, cryptoagility.ErrUnknownUse) ||
		errors.Is(err, policystore.ErrWiderThanOperator) || errors.Is(err, policystore.ErrNilPolicy) ||
		errors.Is(err, policystore.ErrInvalidTenant) || errors.Is(err, cryptoagility.ErrUnknownAlgorithm) ||
		errors.Is(err, cryptoagility.ErrMalformedName) {
		return fmt.Errorf("%w: %w", ErrInvalidCryptoPolicy, err)
	}
	return err
}

// cryptoPolicyFromTransport converts a wire policy.
func cryptoPolicyFromTransport(doc *transport.CryptoPolicyDocument) (*cryptoagility.Policy, error) {
	if doc == nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCryptoPolicy, policystore.ErrNilPolicy)
	}
	p := &cryptoagility.Policy{}
	for _, u := range doc.Uses {
		class, err := cryptoagility.ParseClass(u.RequiredClass)
		if err != nil {
			return nil, fmt.Errorf("%w: use %s: %w", ErrInvalidCryptoPolicy, u.Use, err)
		}
		up := cryptoagility.UsePolicy{
			Use:           cryptoagility.Use(u.Use),
			MinStrength:   u.MinStrength,
			RequiredClass: class,
		}
		for _, n := range u.Allowed {
			up.Allowed = append(up.Allowed, cryptoagility.Name(n))
		}
		for _, r := range u.Retired {
			up.Retired = append(up.Retired, cryptoagility.Retirement{Name: cryptoagility.Name(r.Name), VerifyUntil: r.VerifyUntil})
		}
		p.Uses = append(p.Uses, up)
	}
	return p, nil
}

// cryptoPolicyToTransport converts a stored policy to its wire form.
func cryptoPolicyToTransport(scope, tenant string, rec *policystore.Record) *transport.CryptoPolicy {
	doc := &transport.CryptoPolicyDocument{}
	for _, up := range rec.Policy.Uses {
		u := transport.CryptoPolicyUse{
			Use:         string(up.Use),
			MinStrength: up.MinStrength,
		}
		if up.RequiredClass != cryptoagility.ClassNone {
			u.RequiredClass = up.RequiredClass.String()
		}
		for _, n := range up.Allowed {
			u.Allowed = append(u.Allowed, string(n))
		}
		for _, r := range up.Retired {
			u.Retired = append(u.Retired, transport.CryptoPolicyRetirement{Name: string(r.Name), VerifyUntil: r.VerifyUntil})
		}
		doc.Uses = append(doc.Uses, u)
	}
	return &transport.CryptoPolicy{Scope: scope, Tenant: tenant, Revision: rec.Revision, Policy: doc}
}
