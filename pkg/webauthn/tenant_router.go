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

package webauthn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// TenantRouterParams configures a TenantRouter.
type TenantRouterParams struct {
	// SystemTenant is the tenant System serves; an empty tenant selects it.
	SystemTenant string
	// System is the existing relying party of the system tenant.
	System *Service
	// TenantExists reports whether tenantID names a tenant. Only a
	// confirmed tenant is built and cached.
	TenantExists func(ctx context.Context, tenantID string) (bool, error)
	// Build builds the relying party of one confirmed tenant.
	Build func(tenantID string) (*Service, error)
	// AdmitSystem makes SystemTenant pass the same admission check as
	// every other tenant: set it when SystemTenant is an ordinary tenant
	// (a host's configured default login tenant), so suspending or
	// deleting it refuses its logins as for any tenant (docs/SPEC.md,
	// tenant-aware-login). The deployment's own system tenant leaves it
	// false.
	AdmitSystem bool
}

// TenantRouter selects the relying party of the tenant a passkey ceremony
// names (go-xkms#2319, ruling 1234). Each known tenant has its own Service,
// scoped to that tenant's accounts and minting tokens that carry it; an
// unknown tenant is answered by a decoy-only Service that resolves no
// account, so its ceremonies look like real ones and every finish fails as
// a wrong assertion does. An unknown tenant is never cached.
type TenantRouter struct {
	systemTenant string
	system       *Service
	admitSystem  bool
	decoy        *Service
	// decoySessions backs every unknown tenant's decoy ceremonies, each
	// tenant under its own key scope (see decoyFor).
	decoySessions *MemorySessionStore
	exists        func(ctx context.Context, tenantID string) (bool, error)
	build         func(tenantID string) (*Service, error)

	mu      sync.Mutex
	tenants map[string]*Service
}

// ErrTenantRouterIncomplete is returned by NewTenantRouter when a required
// parameter is missing.
var ErrTenantRouterIncomplete = NewError("new tenant router", ErrInvalidRequest)

// hostMismatchNamespace prefixes the decoy namespace of a request naming a
// tenant other than its mapped host's, keeping it apart from every
// unknown-tenant namespace (a bare tenant ID).
const hostMismatchNamespace = "\x01host-mismatch\x00"

// NewTenantRouter builds a router over the system relying party.
func NewTenantRouter(p TenantRouterParams) (*TenantRouter, error) {
	if p.System == nil || p.TenantExists == nil || p.Build == nil {
		return nil, ErrTenantRouterIncomplete
	}
	cfg := *p.System.config
	decoySessions := NewMemorySessionStore()
	decoy, err := NewService(ServiceParams{
		Config:          &cfg,
		UserStore:       emptyUserStore{},
		SessionStore:    decoySessions,
		CredentialStore: emptyCredentialStore{},
		Logger:          p.System.logger,
	})
	if err != nil {
		return nil, err
	}
	return &TenantRouter{
		systemTenant:  p.SystemTenant,
		system:        p.System,
		admitSystem:   p.AdmitSystem,
		decoy:         decoy,
		decoySessions: decoySessions,
		exists:        p.TenantExists,
		build:         p.Build,
		tenants:       make(map[string]*Service),
	}, nil
}

// System returns the relying party of the system tenant.
func (r *TenantRouter) System() *Service { return r.system }

// For returns the relying party of tenantID: the system service for the
// system tenant or an empty tenant, the cached or newly built service of a
// known tenant, and the decoy service (scoped to tenantID) otherwise. The
// effective tenant is resolved first, so a system tenant that is an
// ordinary tenant (AdmitSystem) is admitted as any other is.
func (r *TenantRouter) For(ctx context.Context, tenantID string) (*Service, error) {
	if tenantID == "" {
		tenantID = r.systemTenant
	}
	if tenantID == r.systemTenant {
		if r.admitSystem {
			known, err := r.exists(ctx, tenantID)
			if err != nil {
				return nil, WrapError("look up tenant", err)
			}
			if !known {
				return r.decoyFor(tenantID), nil
			}
		}
		return r.system, nil
	}
	// Admission is checked on every call, cached or not: a tenant deleted
	// after its first access gets the unknown-tenant decoy, and a failing
	// lookup fails closed. Only the service construction is cached.
	known, err := r.exists(ctx, tenantID)
	if err != nil {
		return nil, WrapError("look up tenant", err)
	}
	if !known {
		return r.decoyFor(tenantID), nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if svc, ok := r.tenants[tenantID]; ok {
		return svc, nil
	}
	svc, err := r.build(tenantID)
	if err != nil {
		return nil, WrapError("build tenant relying party", err)
	}
	r.tenants[tenantID] = svc
	return svc, nil
}

// ForRequest applies the host rule: a host mapped in the system config's
// TenantHosts selects its tenant, and a request naming another tenant there
// is answered as an unknown tenant; otherwise the explicit tenant, then the
// system tenant, is used.
func (r *TenantRouter) ForRequest(ctx context.Context, host, tenantID string) (*Service, error) {
	if hostTenant, ok := r.system.config.TenantForHost(host); ok {
		if tenantID != "" && tenantID != hostTenant {
			// Its own derivation and session namespace: reusing the
			// unknown-tenant one would match the unmapped-host answer
			// exactly when tenantID names no tenant, revealing which do.
			return r.decoyFor(hostMismatchNamespace + hostTenant + "\x00" + tenantID), nil
		}
		return r.For(ctx, hostTenant)
	}
	return r.For(ctx, tenantID)
}

// cachedTenants returns how many non-system tenant services are cached.
func (r *TenantRouter) cachedTenants() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.tenants)
}

// decoyFor returns the decoy relying party for the unknown tenant tenantID.
// Its ceremony sessions live in the shared decoy store under a scope keyed
// by tenantID, so a session begun for one tenant is never found under
// another: finishing it there fails as for a session never issued
// (docs/SPEC.md, tenant-scoped decoy). The scopes share the store's session
// limit, expiry and sweep, so unknown-tenant probes cannot grow memory
// without bound.
//
// The namespace is the SHA-256 of tenantID, not tenantID itself: the
// selector is caller-supplied on an unauthenticated path and may be far
// longer than any valid tenant ID, and a session key retaining it would let
// the session cap pin gigabytes. The digest keeps each key fixed-size while
// the answer stays stable and distinct per tenant.
func (r *TenantRouter) decoyFor(tenantID string) *Service {
	sum := sha256.Sum256([]byte(tenantID))
	namespace := hex.EncodeToString(sum[:])
	svc := r.decoy.forTenant(namespace)
	svc.sessions = tenantDecoySessions{store: r.decoySessions, scope: namespace + "\x00"}
	return svc
}

// tenantDecoySessions is one unknown tenant's view of the shared decoy
// session store. Session IDs it returns have the same shape as any other;
// the scope prefix exists only inside the store. Random session IDs are
// hex, so the NUL-terminated scope never collides with an unscoped key.
type tenantDecoySessions struct {
	store *MemorySessionStore
	scope string
}

func (d tenantDecoySessions) Save(_ context.Context, data *webauthn.SessionData) (string, error) {
	return d.store.saveScoped(d.scope, data)
}

func (d tenantDecoySessions) SaveScoped(_ context.Context, scope string, data *webauthn.SessionData) (string, error) {
	return d.store.saveScoped(d.scope+scope, data)
}

func (d tenantDecoySessions) Get(ctx context.Context, sessionID string) (*webauthn.SessionData, error) {
	return d.store.Get(ctx, d.scope+sessionID)
}

func (d tenantDecoySessions) Take(ctx context.Context, sessionID string) (*webauthn.SessionData, error) {
	return d.store.Take(ctx, d.scope+sessionID)
}

func (d tenantDecoySessions) Delete(ctx context.Context, sessionID string) error {
	return d.store.Delete(ctx, d.scope+sessionID)
}

// services returns the system, decoy and every cached tenant service.
func (r *TenantRouter) services() []*Service {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*Service, 0, len(r.tenants)+2)
	out = append(out, r.system, r.decoy)
	for _, svc := range r.tenants {
		out = append(out, svc)
	}
	return out
}

// SweepSessions removes expired sessions from every routed service every
// interval until ctx is done, including tenants cached after it starts.
func (r *TenantRouter) SweepSessions(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultSessionSweepInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, svc := range r.services() {
				if c, ok := svc.sessions.(SessionCleaner); ok {
					c.Cleanup()
				}
			}
		}
	}
}

// errDecoyStore is returned by the decoy stores' writes: a decoy relying
// party holds no account and no credential.
var errDecoyStore = NewError("decoy relying party", ErrInvalidRequest)

// emptyUserStore resolves no account.
type emptyUserStore struct{}

func (emptyUserStore) GetByID(context.Context, []byte) (User, error)    { return nil, ErrUserNotFound }
func (emptyUserStore) GetByEmail(context.Context, string) (User, error) { return nil, ErrUserNotFound }
func (emptyUserStore) GetByUsername(context.Context, string) (User, error) {
	return nil, ErrUserNotFound
}
func (emptyUserStore) Create(context.Context, string, string) (User, error) {
	return nil, errDecoyStore
}
func (emptyUserStore) Save(context.Context, User) error     { return ErrUserNotFound }
func (emptyUserStore) Delete(context.Context, []byte) error { return ErrUserNotFound }

// emptyCredentialStore holds no credential.
type emptyCredentialStore struct{}

func (emptyCredentialStore) Save(context.Context, *Credential) error { return errDecoyStore }
func (emptyCredentialStore) GetByUserID(context.Context, []byte) ([]*Credential, error) {
	return nil, nil
}
func (emptyCredentialStore) GetByCredentialID(context.Context, []byte) (*Credential, error) {
	return nil, ErrCredentialNotFound
}
func (emptyCredentialStore) Update(context.Context, *Credential) error { return ErrCredentialNotFound }
func (emptyCredentialStore) UpdateSignCount(context.Context, *Credential, uint32) error {
	return ErrCredentialNotFound
}
func (emptyCredentialStore) Delete(context.Context, []byte) error         { return ErrCredentialNotFound }
func (emptyCredentialStore) DeleteByUserID(context.Context, []byte) error { return nil }
