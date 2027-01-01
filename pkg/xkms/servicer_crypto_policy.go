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
	"errors"
	"fmt"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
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

// SetCryptoPolicyStore wires the crypto policy store and clears any fault
// SetCryptoPolicyStoreFailed recorded. The key verbs' policy cache is
// cleared, so no call is judged by policies the previous store held.
//
// The fault is cleared last and read first (CryptoPolicies,
// enforcedCryptoPolicies), so a reader never sees a state between a
// failure and the store that replaces it other than a refusal.
func (s *XKMSService) SetCryptoPolicyStore(store *policystore.Store) {
	s.cryptoPolicyMu.Lock()
	defer s.cryptoPolicyMu.Unlock()
	s.cryptoPolicies.store(store)
	s.cryptoPolicyCache.clear()
	s.cryptoPolicyFault.Store(nil)
}

// SetCryptoPolicyStoreFailed records that the crypto policy store was
// configured but could not be opened or built. Unlike a service with no
// store wired, whose key verbs are not limited by any policy, every crypto
// policy call and every key verb a policy would judge then refuses with
// ErrNotConfigured, wrapping cause: the policies the unavailable store holds
// may be restrictive.
func (s *XKMSService) SetCryptoPolicyStoreFailed(cause error) {
	fault := ErrNotConfigured
	if cause != nil {
		fault = fmt.Errorf("%w: the crypto policy store failed to open: %w", ErrNotConfigured, cause)
	}
	s.cryptoPolicyMu.Lock()
	defer s.cryptoPolicyMu.Unlock()
	s.cryptoPolicyFault.Store(&fault)
	s.cryptoPolicies.store(nil)
	s.cryptoPolicyCache.clear()
}

// cryptoPolicyStore returns the wired store, the recorded build fault, or
// ErrNotConfigured when neither was set.
func (s *XKMSService) cryptoPolicyStore() (*policystore.Store, error) {
	store, err := s.cryptoPolicyState()
	if err != nil {
		return nil, err
	}
	if store == nil {
		return nil, ErrNotConfigured
	}
	return store, nil
}

// cryptoPolicyState returns the wired crypto policy store, or the fault
// that kept a configured one from opening. Both nil means none was ever
// configured, the only state in which no policy limits a key verb. The two
// are read together, so a store that fails, or recovers, during the read is
// never taken for one that was not configured.
func (s *XKMSService) cryptoPolicyState() (*policystore.Store, error) {
	s.cryptoPolicyMu.RLock()
	defer s.cryptoPolicyMu.RUnlock()
	if fault := s.cryptoPolicyFault.Load(); fault != nil {
		return nil, *fault
	}
	return s.cryptoPolicies.load(), nil
}

// CryptoPolicyGet returns the operator policy or the caller's tenant's.
func (s *XKMSService) CryptoPolicyGet(ctx context.Context, req *transport.CryptoPolicyRequest) (*transport.CryptoPolicy, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if err := s.authorizeAudited(ctx, "", auth.ResourceCryptoPolicy, auth.ActionGet); err != nil {
		return nil, err
	}
	switch req.Scope {
	case transport.CryptoPolicyScopeOperator:
		store, err := s.cryptoPolicyStore()
		if err != nil {
			return nil, err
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
		store, err := s.cryptoPolicyStore()
		if err != nil {
			return nil, err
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
// applies both (cryptoagility.Allowed). A write that changes a class or the
// default of a use is audited as such with the identity that made it
// (auditCryptoPolicyClass).
func (s *XKMSService) CryptoPolicySet(ctx context.Context, req *transport.CryptoPolicySetRequest) (*transport.CryptoPolicy, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if err := s.authorizeAudited(ctx, "", auth.ResourceCryptoPolicy, auth.ActionUpdate); err != nil {
		return nil, err
	}
	switch req.Scope {
	case transport.CryptoPolicyScopeOperator:
		if !qrdbsdk.IdentityIsSystemTenant(auth.GetIdentity(ctx)) {
			return nil, refuseTenant(ctx, "set operator crypto policy", "")
		}
		store, err := s.cryptoPolicyStore()
		if err != nil {
			return nil, err
		}
		policy, err := cryptoPolicyFromTransport(req.Policy)
		if err != nil {
			return nil, err
		}
		if err := policy.Validate(); err != nil {
			return nil, cryptoPolicyWriteError(err)
		}
		// The system tenant's own policy judges system callers beside
		// this one, so the guard checks the two together.
		system, err := store.Tenant(ctx, qrdbsdk.SystemTenantID)
		if err != nil {
			return nil, err
		}
		if err := s.refuseCryptoPolicyLockout(ctx, policy, storedPolicy(system)); err != nil {
			return nil, err
		}
		current, err := store.Operator(ctx)
		if err != nil {
			return nil, err
		}
		if err := s.auditCryptoPolicyClass(ctx, req, "", current, policy); err != nil {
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
		store, err := s.cryptoPolicyStore()
		if err != nil {
			return nil, err
		}
		policy, err := cryptoPolicyFromTransport(req.Policy)
		if err != nil {
			return nil, err
		}
		if err := policy.Validate(); err != nil {
			return nil, cryptoPolicyWriteError(err)
		}
		op, err := store.Operator(ctx)
		if err != nil {
			return nil, err
		}
		if qrdbsdk.IsSystemTenant(tenant) {
			// The system tenant's own policy judges the service's system
			// callers, so it may no more lock out the CA or sealing key
			// than the operator policy may.
			if err := s.refuseCryptoPolicyLockout(ctx, storedPolicy(op), policy); err != nil {
				return nil, err
			}
		}
		// PutTenant judges the policy again, fenced on the operator
		// revision; a policy it would refuse is not audited as a change.
		if err := policystore.Within(policy, &op.Policy); err != nil {
			return nil, cryptoPolicyWriteError(err)
		}
		current, err := store.Tenant(ctx, tenant)
		if err != nil {
			return nil, err
		}
		if err := s.auditCryptoPolicyClass(ctx, req, tenant, current, policy); err != nil {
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

// auditActionCryptoPolicyClass is the audit action of a crypto policy write
// that changes a class or the default of a use.
const auditActionCryptoPolicyClass = "crypto_policy:class:set"

var (
	// errCryptoPolicyClassUnaudited refuses a class change on a service
	// with no audit sink to record it.
	errCryptoPolicyClassUnaudited = fmt.Errorf("%w: an audit sink is required to change a class or a default of a crypto policy", ErrNotConfigured)
	// errCryptoPolicyClassUnidentified refuses a class change by a caller
	// the event could not name.
	errCryptoPolicyClassUnidentified = fmt.Errorf("%w: changing a class or a default of a crypto policy needs a caller identity", auth.ErrUnauthenticated)
)

// auditCryptoPolicyClass records the classes and defaults a policy write
// changes (contract §4), each as "old -> new", beside the authorization
// event of the call. It is emitted before the write, so a sink that fails
// refuses the write and no change goes unrecorded; a write that another one
// overtakes after the event is refused and leaves the event behind. A write
// at another revision than the one read is refused here with the store's
// conflict: the store could reach that revision before the write does, and
// would then take a change that was never compared or recorded.
//
// A change that cannot be recorded is refused as well: with no sink
// (errCryptoPolicyClassUnaudited), and with no caller to name
// (errCryptoPolicyClassUnidentified). The service's own in-process work,
// which carries no identity, is named auth.LocalServiceSubject when its
// context is marked with auth.WithLocalCaller.
func (s *XKMSService) auditCryptoPolicyClass(ctx context.Context, req *transport.CryptoPolicySetRequest, tenant string, current *policystore.Record, next *cryptoagility.Policy) error {
	if current.Revision != req.Revision {
		name := "operator"
		if tenant != "" {
			name = "tenant/" + tenant
		}
		return fmt.Errorf("%w: %s is at revision %d, not %d", policystore.ErrRevisionConflict, name, current.Revision, req.Revision)
	}
	details := cryptoPolicyClassChanges(&current.Policy, next)
	if len(details) == 0 {
		return nil
	}
	if s.auditLogger == nil {
		return errCryptoPolicyClassUnaudited
	}
	subject := auth.AuditActor(ctx)
	if subject == "" {
		return errCryptoPolicyClassUnidentified
	}
	details["layer"] = "service"
	details["scope"] = req.Scope
	if tenant != "" {
		details["target_tenant"] = tenant
	}
	event := &audit.Event{
		Timestamp: time.Now(),
		Subject:   subject,
		Action:    auditActionCryptoPolicyClass,
		Resource:  auth.ResourceCryptoPolicy,
		Outcome:   audit.OutcomeAllow,
		Details:   details,
	}
	return audit.Emit(ctx, s.auditLogger, event)
}

// unsetDefault shows a default that is not set in an audit event. "none" is
// itself a name a default can have (the LUKS2 integrity use); a name holds no
// space, so this is never one.
const unsetDefault = "(not set)"

// cryptoPolicyClassChanges returns what a write changes of the classes and
// the defaults of a policy: "default_class", and "<use>.class",
// "<use>.required_class" and "<use>.default" for each use either policy
// lists, with "none" for a class not set and unsetDefault for a default not
// set. It is empty for a write that changes none of them.
func cryptoPolicyClassChanges(before, after *cryptoagility.Policy) map[string]string {
	changes := make(map[string]string)
	note := func(field, from, to string) {
		if from != to {
			changes[field] = from + " -> " + to
		}
	}
	note("default_class", before.DefaultClass.String(), after.DefaultClass.String())
	settings := func(p *cryptoagility.Policy) map[cryptoagility.Use]cryptoagility.UsePolicy {
		out := make(map[cryptoagility.Use]cryptoagility.UsePolicy, len(p.Uses))
		for _, up := range p.Uses {
			out[up.Use] = up
		}
		return out
	}
	from, to := settings(before), settings(after)
	for _, use := range cryptoagility.Uses() {
		b, a := from[use], to[use]
		note(string(use)+".class", b.Class.String(), a.Class.String())
		note(string(use)+".required_class", b.RequiredClass.String(), a.RequiredClass.String())
		if b.Default != a.Default {
			note(string(use)+".default", defaultForEvent(b.Default), defaultForEvent(a.Default))
		}
	}
	return changes
}

// defaultForEvent returns name as an audit event shows it.
func defaultForEvent(name cryptoagility.Name) string {
	if name == "" {
		return unsetDefault
	}
	return string(name)
}

// CryptoPolicies returns the operator policy and the caller's tenant's
// policy, the two cryptoagility.Allowed applies to a call. A policy that is
// not stored is nil: it limits nothing. With no store wired the call fails
// with ErrNotConfigured, and with a store that could not be built, with why,
// so no caller reads an unavailable store as an empty policy. Both stored
// policies are validated as they are read (cryptoagility.Policy.Validate):
// a malformed record, such as one listing a use twice, fails the call with
// ErrInvalidCryptoPolicy, so no caller decides from it whether a use is
// restricted before Allowed would have refused it.
func (s *XKMSService) CryptoPolicies(ctx context.Context) (operator, tenant *cryptoagility.Policy, err error) {
	store, err := s.cryptoPolicyStore()
	if err != nil {
		return nil, nil, err
	}
	name, err := policyTenant(ctx, "read crypto policies", "")
	if err != nil {
		return nil, nil, err
	}
	return cryptoPoliciesOf(ctx, store, name)
}

// cryptoPoliciesOf returns the operator policy and the policy of the named
// tenant from store, each validated as CryptoPolicies validates them.
func cryptoPoliciesOf(ctx context.Context, store *policystore.Store, name string) (operator, tenant *cryptoagility.Policy, err error) {
	op, err := store.Operator(ctx)
	if err != nil {
		return nil, nil, err
	}
	tn, err := store.Tenant(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	operator, tenant = storedPolicy(op), storedPolicy(tn)
	if err := operator.Validate(); err != nil {
		return nil, nil, fmt.Errorf("%w: the stored operator policy: %w", ErrInvalidCryptoPolicy, err)
	}
	if err := tenant.Validate(); err != nil {
		return nil, nil, fmt.Errorf("%w: the stored policy of tenant %q: %w", ErrInvalidCryptoPolicy, name, err)
	}
	return operator, tenant, nil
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
	defaultClass, err := cryptoagility.ParseClass(doc.DefaultClass)
	if err != nil {
		return nil, fmt.Errorf("%w: default class: %w", ErrInvalidCryptoPolicy, err)
	}
	p := &cryptoagility.Policy{DefaultClass: defaultClass}
	for _, u := range doc.Uses {
		required, err := cryptoagility.ParseClass(u.RequiredClass)
		if err != nil {
			return nil, fmt.Errorf("%w: use %s: %w", ErrInvalidCryptoPolicy, u.Use, err)
		}
		class, err := cryptoagility.ParseClass(u.Class)
		if err != nil {
			return nil, fmt.Errorf("%w: use %s: %w", ErrInvalidCryptoPolicy, u.Use, err)
		}
		up := cryptoagility.UsePolicy{
			Use:           cryptoagility.Use(u.Use),
			MinStrength:   u.MinStrength,
			MinRSAModulus: u.MinRSAModulus,
			MinHashOutput: u.MinHashOutput,
			RequiredClass: required,
			Class:         class,
			Default:       cryptoagility.Name(u.Default),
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

// cryptoClassToTransport names a class on the wire, empty for ClassNone.
func cryptoClassToTransport(class cryptoagility.Class) string {
	if class == cryptoagility.ClassNone {
		return ""
	}
	return class.String()
}

// cryptoPolicyToTransport converts a stored policy to its wire form.
func cryptoPolicyToTransport(scope, tenant string, rec *policystore.Record) *transport.CryptoPolicy {
	doc := &transport.CryptoPolicyDocument{DefaultClass: cryptoClassToTransport(rec.Policy.DefaultClass)}
	for _, up := range rec.Policy.Uses {
		u := transport.CryptoPolicyUse{
			Use:           string(up.Use),
			MinStrength:   up.MinStrength,
			MinRSAModulus: up.MinRSAModulus,
			MinHashOutput: up.MinHashOutput,
			RequiredClass: cryptoClassToTransport(up.RequiredClass),
			Class:         cryptoClassToTransport(up.Class),
			Default:       string(up.Default),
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
