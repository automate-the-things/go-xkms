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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	routerTestSystem  = "system"
	routerTestTenantB = "tenant-b"
	routerTestHostB   = "b.example.com"
)

// cachedTenants returns how many non-system tenant services are cached.
func (r *TenantRouter) cachedTenants() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.tenants)
}

type routerFixture struct {
	router *TenantRouter
	system *Service
	builds atomic.Int32
	// deleted removes tenant-b from the lookup; lookupFails makes it error.
	deleted     atomic.Bool
	lookupFails atomic.Bool
}

func newRouterFixture(t *testing.T) *routerFixture {
	t.Helper()
	cfg := validTestConfig()
	cfg.RPOrigins = append(cfg.RPOrigins, "https://"+routerTestHostB)
	cfg.TenantHosts = map[string]string{routerTestHostB: routerTestTenantB}
	cfg.AllowPublicRegistration = openRegistration()
	users, creds := newTestStores(t)
	system, err := NewService(ServiceParams{
		Config: cfg, UserStore: users, SessionStore: NewMemorySessionStore(), CredentialStore: creds,
		TenantID: routerTestSystem,
	})
	require.NoError(t, err)

	f := &routerFixture{system: system}
	f.router, err = NewTenantRouter(TenantRouterParams{
		SystemTenant: routerTestSystem,
		System:       system,
		TenantExists: func(_ context.Context, tenantID string) (bool, error) {
			if f.lookupFails.Load() {
				return false, errors.New("tenant lookup unavailable")
			}
			return tenantID == routerTestTenantB && !f.deleted.Load(), nil
		},
		Build: func(tenantID string) (*Service, error) {
			f.builds.Add(1)
			u, c := newTestStores(t)
			return NewService(ServiceParams{
				Config: cfg, UserStore: u, SessionStore: NewMemorySessionStore(), CredentialStore: c,
				TenantID: tenantID,
			})
		},
	})
	require.NoError(t, err)
	return f
}

func TestTenantRouter_SystemAndEmptyTenantUseSystemService(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	for _, tenant := range []string{"", routerTestSystem} {
		svc, err := f.router.For(ctx, tenant)
		require.NoError(t, err)
		require.Same(t, f.system, svc)
	}
	require.Zero(t, f.builds.Load())
	require.Zero(t, f.router.cachedTenants())
}

// A configured default login tenant that is an ordinary tenant
// (AdmitSystem) is admitted on every call: once suspended, both its name
// and the empty tenant get the decoy, never the system relying party.
func TestTenantRouter_AdmitSystemRefusesSuspendedDefaultTenant(t *testing.T) {
	f := newRouterFixture(t)
	var suspended atomic.Bool
	router, err := NewTenantRouter(TenantRouterParams{
		SystemTenant: routerTestSystem,
		System:       f.system,
		AdmitSystem:  true,
		TenantExists: func(_ context.Context, tenantID string) (bool, error) {
			return tenantID == routerTestSystem && !suspended.Load(), nil
		},
		Build: func(string) (*Service, error) { return nil, errors.New("not built") },
	})
	require.NoError(t, err)
	ctx := context.Background()
	for _, tenant := range []string{"", routerTestSystem} {
		svc, err := router.For(ctx, tenant)
		require.NoError(t, err)
		require.Same(t, f.system, svc)
	}
	suspended.Store(true)
	for _, tenant := range []string{"", routerTestSystem} {
		svc, err := router.For(ctx, tenant)
		require.NoError(t, err)
		require.NotSame(t, f.system, svc, "suspended default tenant %q still served", tenant)
	}
}

func TestTenantRouter_BuildsKnownTenantOnce(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	first, err := f.router.For(ctx, routerTestTenantB)
	require.NoError(t, err)
	second, err := f.router.For(ctx, routerTestTenantB)
	require.NoError(t, err)
	require.Same(t, first, second)
	require.NotSame(t, f.system, first)
	require.Equal(t, int32(1), f.builds.Load())
	require.Equal(t, 1, f.router.cachedTenants())
}

// A tenant deleted after its first access is answered as an unknown tenant:
// the cached relying party is not served without a fresh admission check.
func TestTenantRouter_DeletedTenantGetsDecoyAfterCaching(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	real, err := f.router.For(ctx, routerTestTenantB)
	require.NoError(t, err)

	f.deleted.Store(true)
	after, err := f.router.For(ctx, routerTestTenantB)
	require.NoError(t, err)
	require.NotSame(t, real, after, "deleted tenant still served its cached relying party")
	require.Equal(t, int32(1), f.builds.Load())

	f.deleted.Store(false)
	again, err := f.router.For(ctx, routerTestTenantB)
	require.NoError(t, err)
	require.Same(t, real, again, "construction stays cached")
	require.Equal(t, int32(1), f.builds.Load())
}

// A tenant deleted between begin and finish cannot finish its ceremony: the
// finish resolves the decoy, which holds no session of the real relying party.
func TestTenantRouter_DeletedDuringCeremonyCannotFinish(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	real, err := f.router.For(ctx, routerTestTenantB)
	require.NoError(t, err)
	const email = "bob@example.com"
	_, _, err = real.BeginRegistration(ctx, email, "Bob")
	require.NoError(t, err)
	_, sessionID, err := real.BeginLoginForEmail(ctx, email)
	require.NoError(t, err)

	f.deleted.Store(true)
	finish, err := f.router.For(ctx, routerTestTenantB)
	require.NoError(t, err)
	require.NotSame(t, real, finish)
	_, err = finish.GetUserByEmail(ctx, email)
	require.True(t, IsUserNotFound(err), "deleted tenant resolved an account: %v", err)
	_, err = finish.sessions.Get(ctx, sessionID)
	require.Error(t, err, "decoy holds the deleted tenant's ceremony session")
}

// TestTenantRouter_DecoySessionIsBoundToItsTenant pins that a login begun
// for one unknown tenant is never found under another tenant: finishing it
// under a second unknown tenant or an existing tenant fails exactly like
// finishing a session that was never issued there, so the finish response
// does not reveal whether the second tenant exists.
func TestTenantRouter_DecoySessionIsBoundToItsTenant(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	cfg := f.system.config
	rp := virtualwebauthn.RelyingParty{Name: cfg.RPDisplayName, ID: cfg.RPID, Origin: cfg.RPOrigins[0]}

	unknownA, err := f.router.For(ctx, "tenant-unknown-a")
	require.NoError(t, err)
	options, sessionID, err := unknownA.BeginLoginForEmail(ctx, "nobody@example.com")
	require.NoError(t, err)

	optionsJSON, err := json.Marshal(options.Response)
	require.NoError(t, err)
	parsedOptions, err := virtualwebauthn.ParseAssertionOptions(string(optionsJSON))
	require.NoError(t, err)
	credential := newEC2Credential(t)
	authenticator := virtualwebauthn.NewAuthenticator()
	authenticator.AddCredential(credential)
	assertion := virtualwebauthn.CreateAssertionResponse(rp, authenticator, credential, *parsedOptions)

	for _, tenant := range []string{"tenant-unknown-b", routerTestTenantB} {
		t.Run(tenant, func(t *testing.T) {
			svc, err := f.router.For(ctx, tenant)
			require.NoError(t, err)

			parsed, err := parseAssertionResponse(assertion)
			require.NoError(t, err)
			_, _, crossErr := svc.FinishLogin(ctx, sessionID, nil, parsed)
			require.Error(t, crossErr)

			parsed, err = parseAssertionResponse(assertion)
			require.NoError(t, err)
			_, _, unknownErr := svc.FinishLogin(ctx, "never-issued-session", nil, parsed)
			require.Error(t, unknownErr)

			require.Equal(t, ClassifyLoginFinish(unknownErr), ClassifyLoginFinish(crossErr),
				"a session begun for another tenant was found under %s: %v", tenant, crossErr)
			require.True(t, IsSessionNotFound(crossErr), "cross-tenant finish: %v", crossErr)
		})
	}
}

// A failing tenant lookup fails closed even for a tenant already cached.
func TestTenantRouter_LookupFailureFailsClosedAfterCaching(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	_, err := f.router.For(ctx, routerTestTenantB)
	require.NoError(t, err)

	f.lookupFails.Store(true)
	svc, err := f.router.For(ctx, routerTestTenantB)
	require.Error(t, err)
	require.Nil(t, svc)
}

func TestTenantRouter_UnknownTenantIsNeverBuiltOrCached(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	for _, tenant := range []string{"tenant-x", "tenant-y", "tenant-x"} {
		svc, err := f.router.For(ctx, tenant)
		require.NoError(t, err)
		require.NotNil(t, svc)
		require.NotSame(t, f.system, svc)
	}
	require.Zero(t, f.builds.Load())
	require.Zero(t, f.router.cachedTenants())
}

func TestTenantRouter_DecoyNeverResolvesARealAccount(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	const email = "alice@example.com"
	_, _, err := f.system.BeginRegistration(ctx, email, "Alice")
	require.NoError(t, err)
	_, err = f.system.GetUserByEmail(ctx, email)
	require.NoError(t, err)

	decoy, err := f.router.For(ctx, "tenant-x")
	require.NoError(t, err)
	_, err = decoy.GetUserByEmail(ctx, email)
	require.True(t, IsUserNotFound(err), "decoy resolved an account: %v", err)

	opts, sessionID, err := decoy.BeginLoginForEmail(ctx, email)
	require.NoError(t, err)
	require.NotEmpty(t, sessionID)
	require.NotEmpty(t, opts.Response.AllowedCredentials)
}

func TestTenantRouter_DecoyIsDeterministicPerTenant(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	const email = "nobody@example.com"
	allowed := func(tenant string) []byte {
		svc, err := f.router.For(ctx, tenant)
		require.NoError(t, err)
		opts, _, err := svc.BeginLoginForEmail(ctx, email)
		require.NoError(t, err)
		require.NotEmpty(t, opts.Response.AllowedCredentials)
		return opts.Response.AllowedCredentials[0].CredentialID
	}
	require.Equal(t, allowed("tenant-x"), allowed("tenant-x"))
	require.False(t, bytes.Equal(allowed("tenant-x"), allowed("tenant-y")))
	require.Equal(t, allowed(routerTestTenantB), allowed(routerTestTenantB))
}

func TestTenantRouter_ForRequestHostRule(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	b, err := f.router.For(ctx, routerTestTenantB)
	require.NoError(t, err)

	got, err := f.router.ForRequest(ctx, routerTestHostB, "")
	require.NoError(t, err)
	require.Same(t, b, got)

	got, err = f.router.ForRequest(ctx, routerTestHostB+":443", routerTestTenantB)
	require.NoError(t, err)
	require.Same(t, b, got)

	// An explicit tenant that contradicts the host is an unknown tenant.
	got, err = f.router.ForRequest(ctx, routerTestHostB, routerTestSystem)
	require.NoError(t, err)
	require.NotSame(t, f.system, got)
	require.NotSame(t, b, got)

	// A host the config does not map falls back to the explicit tenant.
	got, err = f.router.ForRequest(ctx, "example.com", routerTestTenantB)
	require.NoError(t, err)
	require.Same(t, b, got)
	got, err = f.router.ForRequest(ctx, "example.com", "")
	require.NoError(t, err)
	require.Same(t, f.system, got)
	require.Equal(t, 1, f.router.cachedTenants())
}

// A host-mismatch decoy must not match what the same tenant gets on an
// unmapped host, existing or not: if it matched only for an unknown tenant,
// comparing the two routes would reveal which tenants exist. Its sessions
// must not be found on the other route either.
func TestTenantRouter_HostMismatchDecoyHidesTenantExistence(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	const email = "nobody@example.com"
	begin := func(host, tenant string) (*Service, []byte, string) {
		svc, err := f.router.ForRequest(ctx, host, tenant)
		require.NoError(t, err)
		opts, sessionID, err := svc.BeginLoginForEmail(ctx, email)
		require.NoError(t, err)
		require.NotEmpty(t, opts.Response.AllowedCredentials)
		return svc, opts.Response.AllowedCredentials[0].CredentialID, sessionID
	}
	for _, tenant := range []string{routerTestSystem, "ghost"} {
		mismatchSvc, mismatch, mismatchSession := begin(routerTestHostB, tenant)
		unmappedSvc, unmapped, unmappedSession := begin("example.com", tenant)
		require.False(t, bytes.Equal(mismatch, unmapped), "tenant %q: host-mismatch decoy equals the unmapped-host answer", tenant)

		_, again, _ := begin(routerTestHostB, tenant)
		require.Equal(t, mismatch, again, "tenant %q: host-mismatch decoy is stable", tenant)

		_, err := unmappedSvc.sessions.Get(ctx, mismatchSession)
		require.Error(t, err, "tenant %q: host-mismatch session found on the unmapped route", tenant)
		_, err = mismatchSvc.sessions.Get(ctx, unmappedSession)
		require.Error(t, err, "tenant %q: unmapped session found on the host-mismatch route", tenant)
	}
}

// An unknown-tenant decoy session must not retain the caller's tenant
// string: an unauthenticated login can name one near the request-size
// limit, and the session cap alone would then let probes pin gigabytes.
// The unknown-tenant answer itself is unchanged: stable per tenant.
func TestTenantRouter_DecoySessionKeyIsBounded(t *testing.T) {
	f := newRouterFixture(t)
	ctx := context.Background()
	huge := strings.Repeat("t", 64<<10)
	for _, route := range []struct{ host, tenant string }{
		{"example.com", huge},
		{routerTestHostB, huge},
	} {
		svc, err := f.router.ForRequest(ctx, route.host, route.tenant)
		require.NoError(t, err)
		_, sessionID, err := svc.BeginLoginForEmail(ctx, "nobody@example.com")
		require.NoError(t, err)
		_, err = svc.sessions.Get(ctx, sessionID)
		require.NoError(t, err, "the decoy session is still found on its route")
	}
	f.router.decoySessions.mu.RLock()
	defer f.router.decoySessions.mu.RUnlock()
	require.Len(t, f.router.decoySessions.sessions, 2)
	for key := range f.router.decoySessions.sessions {
		assert.LessOrEqual(t, len(key), 256, "decoy session key retains the caller's tenant string")
	}
}

func TestConfig_TenantHostsMustBeOrigins(t *testing.T) {
	cfg := validTestConfig()
	cfg.TenantHosts = map[string]string{"other.example.com": routerTestTenantB}
	cfg.SetDefaults()
	require.Error(t, cfg.Validate())

	cfg.RPOrigins = append(cfg.RPOrigins, "https://other.example.com")
	require.NoError(t, cfg.Validate())

	cfg.TenantHosts = map[string]string{"other.example.com": ""}
	require.Error(t, cfg.Validate())
}

// TestConfig_TenantForHostFoldsDNSCase pins that DNS host names match the
// tenant host rule case-insensitively and without a trailing root dot, with
// or without a port, on both sides of the map.
func TestConfig_TenantForHostFoldsDNSCase(t *testing.T) {
	cfg := validTestConfig()
	cfg.RPOrigins = append(cfg.RPOrigins, "https://B.Example.COM")
	cfg.TenantHosts = map[string]string{"B.Example.COM": routerTestTenantB}
	cfg.SetDefaults()
	require.NoError(t, cfg.Validate())

	for _, host := range []string{"b.example.com", "B.EXAMPLE.COM", "b.Example.com:8443", "B.EXAMPLE.COM."} {
		tenant, ok := cfg.TenantForHost(host)
		require.True(t, ok, host)
		require.Equal(t, routerTestTenantB, tenant, host)
	}
	_, ok := cfg.TenantForHost("c.example.com")
	require.False(t, ok)
}

// TestConfig_TenantHostsOnPortQualifiedOrigin pins that a bare tenant host
// validates against an RP origin with an explicit port, and that a request
// on that origin's host:port resolves the tenant (SPEC row tenant-aware-login).
func TestConfig_TenantHostsOnPortQualifiedOrigin(t *testing.T) {
	cfg := validTestConfig()
	cfg.RPOrigins = append(cfg.RPOrigins, "https://b.example.com:8443")
	cfg.TenantHosts = map[string]string{"b.example.com": routerTestTenantB}
	cfg.SetDefaults()
	require.NoError(t, cfg.Validate())

	for _, host := range []string{"b.example.com:8443", "b.example.com", "B.example.com:443"} {
		tenant, ok := cfg.TenantForHost(host)
		require.True(t, ok, host)
		require.Equal(t, routerTestTenantB, tenant, host)
	}
}

// TestConfig_TenantHostsWithPortRejected pins that a tenant host carrying a
// port is refused, so a bare and a port-qualified entry can never map the
// same hostname to two tenants (lookup would depend on map order).
func TestConfig_TenantHostsWithPortRejected(t *testing.T) {
	cfg := validTestConfig()
	cfg.RPOrigins = append(cfg.RPOrigins, "https://b.example.com", "https://b.example.com:8443")
	cfg.TenantHosts = map[string]string{"b.example.com:8443": routerTestTenantB}
	cfg.SetDefaults()
	require.ErrorContains(t, cfg.Validate(), "without a port")

	cfg.TenantHosts = map[string]string{"b.example.com": routerTestTenantB, "b.example.com:8443": "tenant-c"}
	require.Error(t, cfg.Validate())
}

// TestConfig_TenantHostsCaseDuplicatesRejected pins that two tenant hosts
// naming the same DNS host in different case are refused.
func TestConfig_TenantHostsCaseDuplicatesRejected(t *testing.T) {
	cfg := validTestConfig()
	cfg.RPOrigins = append(cfg.RPOrigins, "https://b.example.com")
	cfg.TenantHosts = map[string]string{"b.example.com": routerTestTenantB, "B.EXAMPLE.COM": "tenant-c"}
	cfg.SetDefaults()
	require.Error(t, cfg.Validate())
}

func TestQRDBAdapter_GetByID_OtherTenantIsNotFound(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()
	systemUsers, _, client := newTestAdapterWith(t, factory)
	tenantUsers, _, err := NewQRDBUserStoreAdapter(QRDBUserStoreOptions{
		Users: client, DAOFactory: factory, TenantID: routerTestTenantB,
	})
	require.NoError(t, err)

	user, err := tenantUsers.Create(ctx, "carol@example.com", "Carol")
	require.NoError(t, err)
	_, err = tenantUsers.GetByID(ctx, user.WebAuthnID())
	require.NoError(t, err)

	_, err = systemUsers.GetByID(ctx, user.WebAuthnID())
	require.ErrorIs(t, err, ErrUserNotFound)
}
