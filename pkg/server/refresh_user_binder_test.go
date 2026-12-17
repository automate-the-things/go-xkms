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

package server

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// TestRefreshUserCallContext_RemoteClientBindsTokenTenant pins that xkmsd
// with a remote qrdb client (no embedded node) sets the refresh re-check
// binder itself, so a refresh is not refused, and that the re-check runs in
// the token's tenant, not the request's.
func TestRefreshUserCallContext_RemoteClientBindsTokenTenant(t *testing.T) {
	client, _, err := testutil.NewQRDBFakeClient()
	require.NoError(t, err)
	s := &Server{qrdbClient: client}

	bind := s.refreshUserCallContext()
	require.NotNil(t, bind, "a remote client must set the re-check binder")

	reqCtx := qrdbsdk.ContextWithTenant(context.Background(), "other")
	bound, err := bind(reqCtx, "acme")
	require.NoError(t, err)
	tenant, ok := qrdbsdk.TenantFromContext(bound)
	require.True(t, ok)
	require.Equal(t, "acme", tenant)

	// The refresh of an "acme" user re-checks through that binder and passes.
	_, err = client.Users().CreateUser(context.Background(), &qrdbtransport.CreateUserRequest{
		Username: "alice", Email: "alice@example.com", TenantID: "acme",
	})
	require.NoError(t, err)
	var tenants []string
	issuer, err := rest.BuildTokenIssuer(context.Background(), rest.TokenIssuerParams{
		Backend:     xkmsmocks.NewMockKeyStore(),
		BackendName: "test",
		QRDBClient:  client,
		UserCallContext: func(ctx context.Context, tenantID string) (context.Context, error) {
			c, bindErr := bind(ctx, tenantID)
			if got, _ := qrdbsdk.TenantFromContext(c); bindErr == nil {
				tenants = append(tenants, got)
			}
			return c, bindErr
		},
	})
	require.NoError(t, err)
	pair, err := issuer.Mint(context.Background(), &auth.Identity{
		Subject:  "alice",
		TenantID: "acme",
		Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUsername},
	})
	require.NoError(t, err)
	_, err = issuer.Refresh(reqCtx, pair.RefreshToken)
	require.NoError(t, err)
	require.Equal(t, []string{"acme"}, tenants)
}

// TestRefreshUserCallContext_NoClientNoBinder pins that without a qrdb client
// no binder is built.
func TestRefreshUserCallContext_NoClientNoBinder(t *testing.T) {
	require.Nil(t, (&Server{}).refreshUserCallContext())
}
