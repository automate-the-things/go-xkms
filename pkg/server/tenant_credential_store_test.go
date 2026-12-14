// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package server

import (
	"context"
	"testing"

	"github.com/descope/virtualwebauthn"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// credentialsIn returns the credentials a DAO factory holds for a handle.
func credentialsIn(t *testing.T, server *Server, factory *qrdbsdk.DAOFactory, handle []byte) []*webauthn.Credential {
	t.Helper()
	ds := server.datastore.Load()
	require.NotNil(t, ds)
	_, creds, err := webauthn.NewQRDBUserStoreAdapter(webauthn.QRDBUserStoreOptions{
		Users:      ds.Client().Users(),
		DAOFactory: factory,
		TenantID:   "system",
	})
	require.NoError(t, err)
	got, err := creds.GetByUserID(context.Background(), handle)
	require.NoError(t, err)
	return got
}

// TestTenantLogin_TenantAdminRevocationEndsTheSessions proves a lifecycle
// revocation run from a tenant administrator's request context, which
// targets that tenant, reaches the refresh records the system storage
// holds, so the revoked family cannot refresh again.
func TestTenantLogin_TenantAdminRevocationEndsTheSessions(t *testing.T) {
	node := newTenantLoginNode(t)
	issuer := node.server.tokenIssuer
	require.NotNil(t, issuer)
	ctx := context.Background()
	pair, err := issuer.Mint(ctx, &auth.Identity{Subject: "bea", TenantID: "tenant-b"})
	require.NoError(t, err)

	adminCtx := qrdbsdk.ContextWithTenant(ctx, "tenant-b")
	require.NoError(t, issuer.RevokeBySubject(adminCtx, "tenant-b", "bea"))
	_, err = issuer.Refresh(ctx, pair.RefreshToken)
	require.Error(t, err, "a revoked family must not refresh")
}

// TestTenantLogin_CredentialsLiveInTheTenantStore proves a tenant account's
// passkey is stored in its tenant's own store, behind the tenant barrier,
// and never in the deployment-wide credential table the system relying
// party uses.
func TestTenantLogin_CredentialsLiveInTheTenantStore(t *testing.T) {
	node := newTenantLoginNode(t)
	server, svc, inviteToken := node.server, node.svc, node.inviteToken
	ctx := context.Background()

	rp := virtualwebauthn.RelyingParty{Name: "Test", ID: "localhost", Origin: "https://localhost"}
	authn := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	begin, err := svc.BeginInviteRegistration(ctx, &transport.BeginInviteRegistrationRequest{
		TenantID: "tenant-b",
		Token:    inviteToken,
	})
	require.NoError(t, err)
	attOpts, err := virtualwebauthn.ParseAttestationOptions(publicKeyOptions(t, begin.OptionsJSON))
	require.NoError(t, err)
	finished, err := svc.FinishInviteRegistration(ctx, &transport.FinishInviteRegistrationRequest{
		TenantID:        "tenant-b",
		Token:           inviteToken,
		SessionID:       begin.SessionID,
		AttestationJSON: virtualwebauthn.CreateAttestationResponse(rp, authn, cred, *attOpts),
	})
	require.NoError(t, err)
	handle := webauthn.HandleFromUserID(finished.UserID)

	shared := server.datastore.Load().DAOFactory()
	require.Empty(t, credentialsIn(t, server, shared, handle),
		"a tenant passkey must not be stored in the deployment-wide credential table")

	require.NotNil(t, server.tenantStores)
	kv, err := server.tenantStores.Resolve(ctx, "tenant-b")
	require.NoError(t, err)
	tenant := qrdbsdk.NewDAOFactory(func(uint64) qrdbsdk.KVStore { return kv })
	require.Len(t, credentialsIn(t, server, tenant, handle), 1,
		"the tenant passkey must be stored in the tenant's own store")
}
