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

package rest

import (
	"context"
	"errors"
	"sync"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/auth/token"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// refreshBinderCtxKey marks a context derived by the record binder.
type refreshBinderCtxKey struct{}

// recordBind is a record binder: any user read on its context is refused.
func recordBind(ctx context.Context) (context.Context, error) {
	return context.WithValue(ctx, refreshBinderCtxKey{}, "record"), nil
}

var errUserReadOnRecordContext = errors.New("user read on the record binder's context")

// userBoundKey marks a context userBinds.bind derived, with the tenant it
// was bound for; no other context carries it.
type userBoundKey struct{}

// callerKey marks the refresh caller's context in the tenant tests.
type callerKey struct{}

// errUnboundUserLookup is returned by boundOnlyUsers for a lookup made on
// a context the user binder did not derive for the user's tenant.
var errUnboundUserLookup = errors.New("tenant user lookup on a context the binder did not derive")

// boundOnlyUsers is a tenant's own user client, distinct from the system
// resolver's: it refuses every lookup on a context userBinds.bind did not
// derive for its tenant.
type boundOnlyUsers struct {
	qrdbtransport.UserClient
	tenant string
}

func (u boundOnlyUsers) bound(ctx context.Context) error {
	if ctx.Value(userBoundKey{}) != u.tenant {
		return errUnboundUserLookup
	}
	return nil
}

func (u boundOnlyUsers) GetUser(ctx context.Context, id uint64) (*qrdbtransport.User, error) {
	if err := u.bound(ctx); err != nil {
		return nil, err
	}
	return u.UserClient.GetUser(ctx, id)
}

func (u boundOnlyUsers) GetUserByUsername(ctx context.Context, tenantID, username string) (*qrdbtransport.User, error) {
	if err := u.bound(ctx); err != nil {
		return nil, err
	}
	return u.UserClient.GetUserByUsername(ctx, tenantID, username)
}

func (u boundOnlyUsers) GetUserByEmail(ctx context.Context, tenantID, email string) (*qrdbtransport.User, error) {
	if err := u.bound(ctx); err != nil {
		return nil, err
	}
	return u.UserClient.GetUserByEmail(ctx, tenantID, email)
}

// callerContext is the refresh caller's context of the tenant tests.
func callerContext() context.Context {
	return context.WithValue(context.Background(), callerKey{}, "caller")
}

// userBinds records the tenants the user re-check binder ran for.
type userBinds struct {
	mu      sync.Mutex
	tenants []string
}

func (u *userBinds) bind(ctx context.Context, tenantID string) (context.Context, error) {
	if ctx.Value(refreshBinderCtxKey{}) != nil {
		return nil, errUserReadOnRecordContext
	}
	u.mu.Lock()
	u.tenants = append(u.tenants, tenantID)
	u.mu.Unlock()
	return context.WithValue(qrdbsdk.ContextWithTenant(ctx, tenantID), userBoundKey{}, tenantID), nil
}

// newRefreshFixture builds an issuer over a fake qrdb client with one active
// user "alice" of tenant, and mints her a pair.
func newRefreshFixture(t *testing.T, tenant string, userBind func(context.Context, string) (context.Context, error)) (*token.Issuer, *token.Pair, *qrdbtransport.User, *qrdbsdk.Client) {
	t.Helper()
	client, _ := newFakeQRDBClient(t)
	u, err := client.Users().CreateUser(context.Background(), &qrdbtransport.CreateUserRequest{
		Username: "alice", Email: "alice@example.com", TenantID: tenant,
	})
	require.NoError(t, err)
	issuer, err := BuildTokenIssuer(context.Background(), TokenIssuerParams{
		Backend:          xkmsmocks.NewMockKeyStore(),
		BackendName:      "test",
		QRDBClient:       client,
		StoreCallContext: recordBind,
		UserCallContext:  userBind,
	})
	require.NoError(t, err)
	pair, err := issuer.Mint(context.Background(), &auth.Identity{
		Subject:  "alice",
		TenantID: tenant,
		Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUsername},
	})
	require.NoError(t, err)
	return issuer, pair, u, client
}

func TestRefresh_DisabledUserRefused(t *testing.T) {
	binds := &userBinds{}
	issuer, pair, u, client := newRefreshFixture(t, DefaultWebAuthnTenant, binds.bind)
	require.NoError(t, client.Users().DisableUser(context.Background(), u.ID))

	_, err := issuer.Refresh(context.Background(), pair.RefreshToken)
	var recheck *token.UserRecheckFailedError
	require.ErrorAs(t, err, &recheck)
	require.ErrorIs(t, err, auth.ErrUserDisabled)
	require.Equal(t, []string{DefaultWebAuthnTenant}, binds.tenants)
}

func TestRefresh_NoUserBinderRefused(t *testing.T) {
	issuer, pair, _, _ := newRefreshFixture(t, DefaultWebAuthnTenant, nil)

	_, err := issuer.Refresh(context.Background(), pair.RefreshToken)
	var recheck *token.UserRecheckFailedError
	require.ErrorAs(t, err, &recheck)
	require.ErrorIs(t, err, ErrRefreshUserBinderRequired)
}


// TestRefresh_NoClientNoBinderRefused pins that an issuer with neither a
// qrdb client nor a user re-check binder refuses refresh instead of minting
// on the token's own claims, and still mints at login; with a binder it
// refreshes.
func TestRefresh_NoClientNoBinderRefused(t *testing.T) {
	id := &auth.Identity{Subject: "alice", TenantID: DefaultWebAuthnTenant}
	build := func(bind func(context.Context, string) (context.Context, error)) *token.Issuer {
		issuer, err := BuildTokenIssuer(context.Background(), TokenIssuerParams{
			Backend:         xkmsmocks.NewMockKeyStore(),
			BackendName:     "test",
			UserCallContext: bind,
		})
		require.NoError(t, err)
		return issuer
	}

	refused := build(nil)
	pair, err := refused.Mint(context.Background(), id)
	require.NoError(t, err)
	_, err = refused.Refresh(context.Background(), pair.RefreshToken)
	require.ErrorIs(t, err, ErrRefreshUserBinderRequired)

	bound := build(func(ctx context.Context, _ string) (context.Context, error) { return ctx, nil })
	pair, err = bound.Mint(context.Background(), id)
	require.NoError(t, err)
	_, err = bound.Refresh(context.Background(), pair.RefreshToken)
	require.NoError(t, err)
}

func TestRefresh_RecordBinderNeverReadsUser(t *testing.T) {
	binds := &userBinds{}
	issuer, pair, _, _ := newRefreshFixture(t, DefaultWebAuthnTenant, binds.bind)

	_, err := issuer.Refresh(context.Background(), pair.RefreshToken)
	require.NoError(t, err)
	require.Len(t, binds.tenants, 1, "the re-check runs on the user binder")

	// The bound resolver itself: a lookup refused on the record binder's
	// context succeeds, so the record binder never reached it.
	inner := token.UserResolver(userResolverFunc(func(ctx context.Context, id *auth.Identity) (*auth.Identity, error) {
		if ctx.Value(refreshBinderCtxKey{}) != nil {
			return nil, errUserReadOnRecordContext
		}
		return id, nil
	}))
	recordCtx, err := recordBind(context.Background())
	require.NoError(t, err)
	_, err = bindUserResolver(inner, func(context.Context, string) (context.Context, error) {
		return context.Background(), nil
	}, DefaultWebAuthnTenant).ResolveUser(recordCtx, &auth.Identity{Subject: "alice"})
	require.NoError(t, err)
}

func TestRefresh_UserBinderGetsTokenTenant(t *testing.T) {
	binds := &userBinds{}
	issuer, pair, _, _ := newRefreshFixture(t, "acme", binds.bind)

	// The request targets another tenant; the re-check binds the token's.
	reqCtx := qrdbsdk.ContextWithTenant(context.Background(), "other")
	_, err := issuer.Refresh(reqCtx, pair.RefreshToken)
	require.NoError(t, err)
	require.Equal(t, []string{"acme"}, binds.tenants)
}

// newBinderHost builds a REST host over a fake qrdb client holding an active
// user "alice" of tenant, with hc's binders, and mints her a pair.
func newBinderHost(t *testing.T, tenant string, hc HostConfig) (*Server, *token.Pair) {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"test": xkmsmocks.NewMockKeyStore()},
		DefaultBackend: "test",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	client, _ := newFakeQRDBClient(t)
	_, err = client.Users().CreateUser(context.Background(), &qrdbtransport.CreateUserRequest{
		Username: "alice", Email: "alice@example.com", TenantID: tenant,
	})
	require.NoError(t, err)
	hc.XKMSService = svc
	hc.QRDBClient = client
	srv, err := NewHostServer(context.Background(), &hc)
	require.NoError(t, err)
	require.NotNil(t, srv.tokenIssuer)
	pair, err := srv.tokenIssuer.Mint(context.Background(), &auth.Identity{
		Subject:  "alice",
		TenantID: tenant,
		Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUsername},
	})
	require.NoError(t, err)
	return srv, pair
}

// TestHostRefresh_NoBinderRefused pins that a host with neither a user
// re-check binder nor a service context refuses refresh with the typed
// error naming the option, instead of re-checking on the caller's context.
func TestHostRefresh_NoBinderRefused(t *testing.T) {
	srv, pair := newBinderHost(t, DefaultWebAuthnTenant, HostConfig{})

	_, err := srv.tokenIssuer.Refresh(context.Background(), pair.RefreshToken)
	require.ErrorIs(t, err, ErrRefreshUserBinderRequired)
	require.Contains(t, ErrRefreshUserBinderRequired.Error(), "HostConfig.UserCallContext")
}

// TestHostRefresh_UserCallContextGetsTokenTenant pins that a host's
// UserCallContext runs the re-check for the token's tenant, not the
// tenant the request names.
func TestHostRefresh_UserCallContextGetsTokenTenant(t *testing.T) {
	binds := &userBinds{}
	srv, pair := newBinderHost(t, DefaultWebAuthnTenant, HostConfig{UserCallContext: binds.bind})

	_, err := srv.tokenIssuer.Refresh(qrdbsdk.ContextWithTenant(context.Background(), "other"), pair.RefreshToken)
	require.NoError(t, err)
	require.Equal(t, []string{DefaultWebAuthnTenant}, binds.tenants)
}

// acmeTenant is the admitted non-system tenant of the tenant refresh tests.
const acmeTenant = "acme"

// errAcmeBind is the binder error the tenant refresh tests expect a refresh to
// return.
var errAcmeBind = errors.New("binder refuses tenant acme")

// newTenantRefreshFixture builds an issuer whose acmeTenant is admitted and
// whose users resolve through that tenant's own user client, and mints a
// session for alice of acmeTenant. The tenant's user client refuses a lookup
// not on the binder's context; admitted records whether admission ran on the
// caller's context (the caller's value, no binder value).
func newTenantRefreshFixture(t *testing.T, userBind func(context.Context, string) (context.Context, error)) (*token.Issuer, *token.Pair, *qrdbtransport.User, *qrdbsdk.Client, *[]bool) {
	t.Helper()
	client, _ := newFakeQRDBClient(t)
	u, err := client.Users().CreateUser(context.Background(), &qrdbtransport.CreateUserRequest{
		Username: "alice", Email: "alice@example.com", TenantID: acmeTenant,
	})
	require.NoError(t, err)
	var admitted []bool
	issuer, err := BuildTokenIssuer(context.Background(), TokenIssuerParams{
		Backend:          xkmsmocks.NewMockKeyStore(),
		BackendName:      "test",
		QRDBClient:       client,
		StoreCallContext: recordBind,
		UserCallContext:  userBind,
		TenantUsers: func(tenantID string) qrdbtransport.UserClient {
			return boundOnlyUsers{UserClient: client.Users(), tenant: tenantID}
		},
		TenantExists: func(ctx context.Context, tenantID string) (bool, error) {
			admitted = append(admitted, ctx.Value(callerKey{}) == "caller" && ctx.Value(userBoundKey{}) == nil)
			return tenantID == acmeTenant, nil
		},
	})
	require.NoError(t, err)
	pair, err := issuer.Mint(context.Background(), &auth.Identity{
		Subject:  "alice",
		TenantID: acmeTenant,
		Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUsername},
	})
	require.NoError(t, err)
	return issuer, pair, u, client, &admitted
}

// TestRefresh_TenantUserBinderErrorReachesCaller pins that the user re-check
// binder runs for a token of an admitted non-system tenant too: its error is
// the refresh's.
func TestRefresh_TenantUserBinderErrorReachesCaller(t *testing.T) {
	issuer, pair, _, _, _ := newTenantRefreshFixture(t, func(ctx context.Context, tenantID string) (context.Context, error) {
		if tenantID == acmeTenant {
			return nil, errAcmeBind
		}
		return ctx, nil
	})

	_, err := issuer.Refresh(callerContext(), pair.RefreshToken)
	require.ErrorIs(t, err, errAcmeBind)
}

// TestRefresh_TenantDisabledUserRefused pins that a disabled user of an
// admitted non-system tenant cannot refresh, that the re-check ran through
// the binder for that tenant, and that admission ran on the caller's context.
func TestRefresh_TenantDisabledUserRefused(t *testing.T) {
	binds := &userBinds{}
	issuer, pair, u, client, admitted := newTenantRefreshFixture(t, binds.bind)
	require.NoError(t, client.Users().DisableUser(context.Background(), u.ID))

	_, err := issuer.Refresh(callerContext(), pair.RefreshToken)
	require.ErrorIs(t, err, auth.ErrUserDisabled)
	require.Equal(t, []string{acmeTenant}, binds.tenants)
	require.Equal(t, []bool{true}, *admitted)
}

// TestRefresh_TenantUserRefreshes pins that an enabled user of an admitted
// non-system tenant still refreshes through the binder, with admission on
// the caller's context.
func TestRefresh_TenantUserRefreshes(t *testing.T) {
	binds := &userBinds{}
	issuer, pair, _, _, admitted := newTenantRefreshFixture(t, binds.bind)

	_, err := issuer.Refresh(callerContext(), pair.RefreshToken)
	require.NoError(t, err)
	require.Equal(t, []string{acmeTenant}, binds.tenants)
	require.Equal(t, []bool{true}, *admitted)
}

// TestRefresh_TenantLookupOffBinderContextRefused pins the tenant user
// client of the fixture: a binder that hands back a context it did not
// derive for the tenant gets the lookup refused, so the tests above prove
// the lookup ran on the binder's context.
func TestRefresh_TenantLookupOffBinderContextRefused(t *testing.T) {
	issuer, pair, _, _, _ := newTenantRefreshFixture(t, func(ctx context.Context, tenantID string) (context.Context, error) {
		return qrdbsdk.ContextWithTenant(ctx, tenantID), nil
	})

	_, err := issuer.Refresh(callerContext(), pair.RefreshToken)
	require.ErrorIs(t, err, errUnboundUserLookup)
}

// userResolverFunc adapts a function to token.UserResolver.
type userResolverFunc func(ctx context.Context, id *auth.Identity) (*auth.Identity, error)

func (f userResolverFunc) ResolveUser(ctx context.Context, id *auth.Identity) (*auth.Identity, error) {
	return f(ctx, id)
}
