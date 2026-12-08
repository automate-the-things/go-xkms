// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package scope

import (
	"context"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// pkg/scope reads identities through the go-qrdb SDK, never pkg/auth (whose
// auth.Identity is an alias of qrdbsdk.Identity): pkg/auth imports the PKCS#11
// module and through it the transports, which themselves use pkg/scope.

// Principal is the caller a request is authorized for. The zero Principal is
// unauthenticated: Authorize refuses it every object.
type Principal struct {
	// TenantID is the caller's tenant scope name (SystemTenant for the
	// system tenant).
	TenantID string

	// Subject is the caller's principal ID within its tenant.
	Subject string

	// UserID is the bound account's immutable id, 0 when the identity
	// resolved to no account. The personal-object owner rule decides on it.
	UserID uint64

	// Authenticated is true for a principal built from an identity. Without
	// one there is no caller to authorize, so Authorize refuses every object.
	Authenticated bool

	// ServiceAccess is true when the caller holds the feature's explicit
	// service-scope permission. The caller's feature sets it after checking
	// that permission; Principal carries no permission model of its own.
	ServiceAccess bool
}

// PrincipalOf returns the principal id authenticates. A nil id is the
// unauthenticated principal, which Authorize refuses: an absent identity is
// never the platform. Every other identity, the system tenant's included, is
// confined to its own tenant, exactly as go-qrdb confines it.
func PrincipalOf(id *qrdbsdk.Identity) Principal {
	if id == nil {
		return Principal{}
	}
	return Principal{TenantID: TenantName(id.TenantID), Subject: id.Subject, UserID: id.UserID, Authenticated: true}
}

// PrincipalFromContext returns the principal of the identity ctx carries.
func PrincipalFromContext(ctx context.Context) Principal {
	return PrincipalOf(qrdbsdk.IdentityFromContext(ctx))
}

// Target is the owner of an object a request addresses.
type Target struct {
	// TenantID is the tenant holding the object ("" is the system tenant).
	TenantID string

	// Scope is the object's scope.
	Scope Scope

	// Owner is the owning subject (User) or workload (Service). It is
	// ignored for Tenant scope.
	Owner string
}

// Authorize reports whether p may address objects of t. It returns nil when
// allowed and otherwise one of *UnauthenticatedError, *CrossTenantError,
// *CrossUserError, *ServiceScopeError or *InvalidScopeError; all but the last
// match ErrRefused.
//
// The rule:
//   - an unauthenticated principal reaches nothing;
//   - every caller, the system tenant's included, reaches only its own tenant
//     (go-qrdb's qrdbsdk.OwnTenant rule);
//   - Tenant scope: every user of the tenant;
//   - User scope: only the bound account that owns the object (go-qrdb's
//     qrdbsdk.OwnObject rule), never an identity with no bound account;
//   - Service scope: only a caller holding the service-scope permission.
func (p Principal) Authorize(t Target) error {
	if !t.Scope.Valid() {
		return &InvalidScopeError{Value: string(t.Scope)}
	}
	target := TenantName(t.TenantID)
	if !p.Authenticated {
		return &UnauthenticatedError{TargetTenantID: target}
	}
	if err := ownTenant(p.TenantID, target); err != nil {
		return &CrossTenantError{CallerTenantID: p.TenantID, TargetTenantID: target, err: err}
	}
	switch t.Scope {
	case User:
		if err := ownObject(p, t.Owner); err != nil {
			return &CrossUserError{TenantID: target, CallerSubject: p.Subject, Owner: t.Owner, err: err}
		}
	case Service:
		if !p.ServiceAccess {
			return &ServiceScopeError{TenantID: target, CallerSubject: p.Subject, Owner: t.Owner}
		}
	}
	return nil
}

// ownTenant applies go-qrdb's OwnTenant rule (no caller, the system tenant's
// included, acts on another tenant) to a caller and a target tenant, both
// normalized to go-qrdb tenant IDs first: OwnTenant reads an empty target as
// the caller's own tenant, so the system tenant's "" must be spelled out.
func ownTenant(callerTenantID, targetTenantID string) error {
	ctx := qrdbsdk.ContextWithTenant(context.Background(), qrdbTenantID(callerTenantID))
	_, err := qrdbsdk.OwnTenant(ctx, qrdbTenantID(targetTenantID), "scope.authorize")
	return err
}

// ownObject applies go-qrdb's OwnObject rule (only the bound account whose
// UserSubject is the object's recorded owner acts on it) to a caller and a
// personal object's owner. It decides on p.UserID, never on a presented name:
// an identity with no bound account, or an object with no owner, is refused.
func ownObject(p Principal, owner string) error {
	ctx := qrdbsdk.WithIdentity(context.Background(), &qrdbsdk.Identity{
		Subject:  p.Subject,
		UserID:   p.UserID,
		TenantID: qrdbTenantID(p.TenantID),
	})
	return qrdbsdk.OwnObject(ctx, owner, "scope.authorize")
}

// OwnerContext returns ctx carrying t's owner for go-qrdb's ABAC
// (qrdbsdk.WithResourceOwner) when t is a personal (User-scope) object, and
// ctx unchanged otherwise. A store that has loaded a personal object calls it
// before asking a qrdbsdk.Authorizer, so an ABAC policy can read
// resource.owner and subject.owns_resource. The owner always comes from the
// stored object, never from a request field.
func OwnerContext(ctx context.Context, t Target) context.Context {
	if t.Scope != User {
		return ctx
	}
	return qrdbsdk.WithResourceOwner(ctx, t.Owner)
}

// qrdbTenantID returns go-qrdb's tenant ID for a scope tenant: "" and every
// spelling of the system tenant are qrdbsdk.SystemTenantID.
func qrdbTenantID(tenantID string) string {
	return qrdbsdk.NormalizeTenantID(TenantName(tenantID))
}
