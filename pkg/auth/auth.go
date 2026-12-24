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

// Package auth provides xkms authentication adapters and identity helpers.
//
// Identity itself is qrdb-shaped: xkms aliases qrdb's auth.Identity so the
// platform identity model lives in qrdb (Subject, TenantID, Roles, Metadata)
// and downstream xkms code never re-models it. Authorization is the Authorizer
// in authorize.go, which delegates every resource:action decision to the hosted
// qrdb node's RBAC service; permissions.go holds the resource and action
// identifiers the transports pass in. Beyond that, this package owns only
// authentication and the request-scoped tenant barrier.
package auth

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"google.golang.org/grpc/metadata"
)

// Identity is the qrdb-shaped authenticated principal. It is intentionally
// a type alias so identity values flow between xkms and qrdb without a
// translation step. The fields are documented on qrdbsdk.Identity:
//
//   - Subject  — principal id (CN, JWT sub, ...)
//   - TenantID — owning tenant; never empty for a well-formed identity
//   - Roles    — assigned role names
//   - Metadata — additional auth attributes (auth_method, cert_serial, ...)
type Identity = qrdbsdk.Identity

// Authenticator is the xkms authentication adapter interface. It is
// transport-aware (HTTP and gRPC) and is therefore distinct from
// qrdb's single-method Authenticator; xkms's adapters wrap protocol
// state to extract credentials.
type Authenticator interface {
	// AuthenticateHTTP authenticates an HTTP request and returns an identity.
	// Returns an error if authentication fails.
	AuthenticateHTTP(r *http.Request) (*Identity, error)

	// AuthenticateGRPC authenticates a gRPC request using metadata.
	// Returns an error if authentication fails.
	AuthenticateGRPC(ctx context.Context, md metadata.MD) (*Identity, error)

	// Name returns the authenticator name for logging/debugging.
	Name() string
}

// ContextKey is the type for context keys used by the auth package.
type ContextKey string

const (
	// IdentityContextKey is the context key for storing authenticated identity.
	// It is retained as a stable export for callers that put non-Identity
	// values under the same context key in tests; production code should use
	// WithIdentity / GetIdentity.
	IdentityContextKey ContextKey = "auth.identity"

	// TenantBarrierContextKey is the context key for storing the tenant barrier.
	TenantBarrierContextKey ContextKey = "auth.tenant_barrier"
)

// WithIdentity stores an Identity in the context. It delegates to qrdb's
// auth.WithIdentity so xkms and qrdb share the same context-key implementation.
func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return qrdbsdk.WithIdentity(ctx, id)
}

// WithTLSState stores the mTLS connection state on the context. It delegates
// to qrdb's auth.WithTLSState so xkms and qrdb share one carrier for the
// verified peer certificate. Transports that terminate TLS on a raw socket
// (MCP) must install it; HTTP-shaped transports read *http.Request.TLS.
func WithTLSState(ctx context.Context, state *tls.ConnectionState) context.Context {
	return qrdbsdk.WithTLSState(ctx, state)
}

// TLSStateFromContext retrieves the mTLS connection state stored by
// WithTLSState. It returns nil when the context carries none, so callers that
// bind an operation to the caller's certificate fail closed.
func TLSStateFromContext(ctx context.Context) *tls.ConnectionState {
	return qrdbsdk.TLSStateFromContext(ctx)
}

// GetIdentity retrieves the Identity stored in the context. Returns nil
// when no identity is present.
func GetIdentity(ctx context.Context) *Identity {
	return qrdbsdk.IdentityFromContext(ctx)
}

// LocalServiceSubject is the actor a key use is audited under when it comes
// from a trusted in-process caller (the embedded transport, the package-level
// helpers) that bound no identity of its own.
const LocalServiceSubject = "xkms:local-service"

// inProcessCallerKey marks a context as coming from a trusted in-process caller.
type inProcessCallerKey struct{}

// WithLocalCaller marks ctx as a trusted in-process call. The mark names the
// audit actor only (LocalServiceSubject when ctx carries no identity); it
// grants no role and changes no authorization decision.
func WithLocalCaller(ctx context.Context) context.Context {
	if isLocalCaller(ctx) {
		return ctx
	}
	return context.WithValue(ctx, inProcessCallerKey{}, true)
}

// isLocalCaller reports whether ctx was marked by WithLocalCaller.
func isLocalCaller(ctx context.Context) bool {
	local, _ := ctx.Value(inProcessCallerKey{}).(bool)
	return local
}

// AuditActor is the actor an audit event names for ctx: the bound identity's
// subject, else LocalServiceSubject for a trusted in-process call, else empty.
func AuditActor(ctx context.Context) string {
	if id := GetIdentity(ctx); id != nil && id.Subject != "" {
		return id.Subject
	}
	if isLocalCaller(ctx) {
		return LocalServiceSubject
	}
	return ""
}

// IsCrossTenant reports whether the identity has cross-tenant scope under
// the system-tenant rule: an identity rooted in the reserved system tenant
// is treated as platform-scoped, anything else is bound to its own tenant.
// A nil identity has no scope at all (#2664): it is never read as the
// system tenant. Platform boot and internal pipelines bind an explicit
// system-tenant identity. IsPlatformScoped is the same predicate, kept for
// the call sites that name it.
//
// It grants administration of the tenant model only (tenants and their IAM,
// pkg/acme/admin). It never lifts a caller over another tenant's objects:
// pkg/scope and the service-layer tenant binding confine every caller, the
// system tenant's included, to its own tenant (#1406).
//
// The rule belongs to go-qrdb, which owns the tenant model, so this delegates
// to the predicate exported by its SDK rather than restating it. Re-deriving
// the comparison here is what let it drift once already: enforcement sites
// hand-rolled `TenantID == ""` and silently rejected identities in the
// reserved "system" tenant, which the rule says ARE platform-scoped.
func IsCrossTenant(id *Identity) bool {
	return id != nil && qrdbsdk.IdentityIsSystemTenant(id)
}

// IsPlatformScoped is the same predicate as IsCrossTenant, under the name the
// platform-only verbs use: an identity rooted in the reserved system tenant
// holds platform scope, and a nil identity does NOT (#2664). Under go-qrdb's
// rule an empty TenantID names the system tenant, so a non-nil identity with
// no TenantID holds platform scope: an authenticator must bind the caller's
// tenant, or refuse the caller, rather than leave TenantID empty for one that
// is not a platform operator. A request that reaches a service with no identity is a wiring
// bug -- a transport or embedding host that forgot to bind one -- and must
// fail loudly rather than silently gain platform scope. Internal pipelines
// and platform boot that need system scope bind an explicit system-tenant
// identity (WithIdentity) instead of relying on an empty context.
func IsPlatformScoped(id *Identity) bool {
	return IsCrossTenant(id)
}

// OwnTenant resolves the tenant op acts on for the caller on ctx through
// qrdbsdk.OwnTenant: the tenant of the caller's identity, which requested
// may name or leave empty. Naming any other tenant is refused with
// *qrdbsdk.CrossTenantDeniedError, to a system-tenant caller too, and a
// context with no identity is refused with ErrUnauthenticated (#2664).
//
// qrdbsdk.OwnTenant reads the context tenant, so the identity's tenant is
// bound to ctx first: the identity is the authority, never a tenant ctx
// already carried. requested is compared verbatim; a caller whose "" names
// the system tenant rather than "my own" passes
// qrdbsdk.NormalizeTenantID(requested).
func OwnTenant(ctx context.Context, op, requested string) (string, error) {
	id := GetIdentity(ctx)
	if id == nil {
		return "", fmt.Errorf("%s: %w", op, ErrUnauthenticated)
	}
	tenant := qrdbsdk.NormalizeTenantID(id.TenantID)
	return qrdbsdk.OwnTenant(qrdbsdk.ContextWithTenant(ctx, tenant), requested, op)
}

// AdmitTenant admits op on target, a tenant a request addressed ("" is the
// system tenant), for the caller on ctx: a cross-tenant caller
// (IsCrossTenant) may address any tenant, any other caller only its own
// (OwnTenant). The refusal is OwnTenant's *qrdbsdk.CrossTenantDeniedError.
func AdmitTenant(ctx context.Context, op, target string) error {
	id := GetIdentity(ctx)
	if id == nil {
		return fmt.Errorf("%s: %w", op, ErrUnauthenticated)
	}
	if IsCrossTenant(id) {
		return nil
	}
	_, err := OwnTenant(ctx, op, qrdbsdk.NormalizeTenantID(target))
	return err
}

// FirstRole returns the first role on the identity, or "" if the identity
// has none. It is the canonical helper for call sites that need a single
// role string for audit / authorization-request building.
func FirstRole(id *Identity) string {
	if id == nil || len(id.Roles) == 0 {
		return ""
	}
	return id.Roles[0]
}

// GetTenantBarrier extracts the tenant barrier from a context.
func GetTenantBarrier(ctx context.Context) interface{} {
	return ctx.Value(TenantBarrierContextKey)
}

// WithTenantBarrier adds a tenant barrier to a context.
func WithTenantBarrier(ctx context.Context, barrier interface{}) context.Context {
	return context.WithValue(ctx, TenantBarrierContextKey, barrier)
}
