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
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewTenantRouter_RequiresEveryParam verifies a router is never built
// without the system service, the tenant lookup or the tenant builder.
func TestNewTenantRouter_RequiresEveryParam(t *testing.T) {
	f := newRouterFixture(t)
	exists := func(context.Context, string) (bool, error) { return true, nil }
	build := func(string) (*Service, error) { return f.system, nil }

	for name, p := range map[string]TenantRouterParams{
		"no system":  {TenantExists: exists, Build: build},
		"no exists":  {System: f.system, Build: build},
		"no builder": {System: f.system, TenantExists: exists},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := NewTenantRouter(p)
			require.ErrorIs(t, err, ErrTenantRouterIncomplete)
			assert.Nil(t, r)
		})
	}
}

// TestTenantRouter_SystemReturnsSystemService verifies System is the service
// the router was built over, and For with an empty tenant resolves to it.
func TestTenantRouter_SystemReturnsSystemService(t *testing.T) {
	f := newRouterFixture(t)
	assert.Same(t, f.system, f.router.System())

	svc, err := f.router.For(context.Background(), "")
	require.NoError(t, err)
	assert.Same(t, f.router.System(), svc)
}

// syncClock is a test clock the sweep goroutine reads while the test moves it.
type syncClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *syncClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *syncClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// TestTenantRouter_SweepSessionsCleansEveryService verifies the sweep
// removes expired sessions from the system service and from a tenant service
// cached before it runs, and stops when its context is done.
func TestTenantRouter_SweepSessionsCleansEveryService(t *testing.T) {
	clock := &syncClock{now: time.Unix(1_800_000_000, 0)}
	cfg := validTestConfig()
	users, creds := newTestStores(t)
	systemSessions := NewMemorySessionStoreWithTTL(time.Minute, WithClock(clock.Now))
	system, err := NewService(ServiceParams{
		Config: cfg, UserStore: users, SessionStore: systemSessions, CredentialStore: creds,
		TenantID: routerTestSystem,
	})
	require.NoError(t, err)

	tenantSessions := NewMemorySessionStoreWithTTL(time.Minute, WithClock(clock.Now))
	router, err := NewTenantRouter(TenantRouterParams{
		SystemTenant: routerTestSystem,
		System:       system,
		TenantExists: func(_ context.Context, id string) (bool, error) { return id == routerTestTenantB, nil },
		Build: func(id string) (*Service, error) {
			u, c := newTestStores(t)
			return NewService(ServiceParams{
				Config: cfg, UserStore: u, SessionStore: tenantSessions, CredentialStore: c, TenantID: id,
			})
		},
	})
	require.NoError(t, err)
	_, err = router.For(context.Background(), routerTestTenantB)
	require.NoError(t, err)

	ctx := context.Background()
	_, err = systemSessions.Save(ctx, &webauthn.SessionData{Challenge: "system"})
	require.NoError(t, err)
	_, err = tenantSessions.Save(ctx, &webauthn.SessionData{Challenge: "tenant"})
	require.NoError(t, err)
	require.Equal(t, 1, systemSessions.Count())
	require.Equal(t, 1, tenantSessions.Count())
	clock.Advance(2 * time.Minute)

	sweepCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		router.SweepSessions(sweepCtx, time.Millisecond)
		close(done)
	}()
	require.Eventually(t, func() bool {
		return systemSessions.Count() == 0 && tenantSessions.Count() == 0
	}, 5*time.Second, time.Millisecond, "the sweep leaves no expired session in any routed service")
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("SweepSessions did not return after its context was cancelled")
	}
}

// TestTenantRouter_SweepSessionsDefaultInterval verifies a non-positive
// interval falls back to the default and the sweep still stops on cancel.
func TestTenantRouter_SweepSessionsDefaultInterval(t *testing.T) {
	f := newRouterFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		f.router.SweepSessions(ctx, 0)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("SweepSessions did not return after its context was cancelled")
	}
}

// TestTenantRouter_DecoyStoresHoldNothing verifies the decoy relying party's
// stores resolve no account or credential and refuse every write.
func TestTenantRouter_DecoyStoresHoldNothing(t *testing.T) {
	ctx := context.Background()
	users := emptyUserStore{}
	_, err := users.GetByID(ctx, []byte("u"))
	assert.ErrorIs(t, err, ErrUserNotFound)
	_, err = users.GetByEmail(ctx, "a@example.com")
	assert.ErrorIs(t, err, ErrUserNotFound)
	_, err = users.GetByUsername(ctx, "alice")
	assert.ErrorIs(t, err, ErrUserNotFound)
	_, err = users.Create(ctx, "alice", "Alice")
	assert.ErrorIs(t, err, errDecoyStore)
	assert.ErrorIs(t, users.Save(ctx, nil), ErrUserNotFound)
	assert.ErrorIs(t, users.Delete(ctx, []byte("u")), ErrUserNotFound)

	creds := emptyCredentialStore{}
	assert.ErrorIs(t, creds.Save(ctx, &Credential{}), errDecoyStore)
	got, err := creds.GetByUserID(ctx, []byte("u"))
	assert.NoError(t, err)
	assert.Empty(t, got)
	_, err = creds.GetByCredentialID(ctx, []byte("c"))
	assert.ErrorIs(t, err, ErrCredentialNotFound)
	assert.ErrorIs(t, creds.Update(ctx, &Credential{}), ErrCredentialNotFound)
	assert.ErrorIs(t, creds.UpdateSignCount(ctx, &Credential{}, 1), ErrCredentialNotFound)
	assert.ErrorIs(t, creds.Delete(ctx, []byte("c")), ErrCredentialNotFound)
	assert.NoError(t, creds.DeleteByUserID(ctx, []byte("u")))
}

// TestTenantDecoySessions_ScopeKeepsTenantsApart verifies a decoy session is
// read, taken and deleted only through the tenant scope that saved it.
func TestTenantDecoySessions_ScopeKeepsTenantsApart(t *testing.T) {
	ctx := context.Background()
	store := NewMemorySessionStore()
	a := tenantDecoySessions{store: store, scope: "tenant-a\x00"}
	b := tenantDecoySessions{store: store, scope: "tenant-b\x00"}

	id, err := a.Save(ctx, &webauthn.SessionData{Challenge: "a"})
	require.NoError(t, err)
	got, err := a.Get(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "a", got.Challenge)
	_, err = b.Get(ctx, id)
	assert.Error(t, err, "another tenant's scope does not see the session")

	require.NoError(t, a.Delete(ctx, id))
	_, err = a.Get(ctx, id)
	assert.Error(t, err)

	id, err = a.Save(ctx, &webauthn.SessionData{Challenge: "again"})
	require.NoError(t, err)
	_, err = b.Take(ctx, id)
	assert.Error(t, err)
	got, err = a.Take(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "again", got.Challenge)
	_, err = a.Take(ctx, id)
	assert.Error(t, err, "a session is taken once")
}

// TestRequestHost_RoundTripsThroughContext verifies the request host set on
// a context is the one read back, and an unset context reads "".
func TestRequestHost_RoundTripsThroughContext(t *testing.T) {
	assert.Empty(t, RequestHostFromContext(context.Background()))
	ctx := ContextWithRequestHost(context.Background(), "tenant-b.example.com")
	assert.Equal(t, "tenant-b.example.com", RequestHostFromContext(ctx))
}
