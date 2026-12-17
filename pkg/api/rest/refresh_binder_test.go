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
	return qrdbsdk.ContextWithTenant(ctx, tenantID), nil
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
	require.Contains(t, ErrRefreshUserBinderRequired.Error(), "UserCallContext")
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

// userResolverFunc adapts a function to token.UserResolver.
type userResolverFunc func(ctx context.Context, id *auth.Identity) (*auth.Identity, error)

func (f userResolverFunc) ResolveUser(ctx context.Context, id *auth.Identity) (*auth.Identity, error) {
	return f(ctx, id)
}
