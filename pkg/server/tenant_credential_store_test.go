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
	"encoding/base64"
	"testing"

	"github.com/descope/virtualwebauthn"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/auth/token"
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
	// An active account and a declared subject kind, as a passkey login
	// mints: the refresh then reaches the record, so only the revocation
	// can refuse it.
	handle := activateTenantPasskey(t, node)
	id := &auth.Identity{
		Subject:  base64.RawURLEncoding.EncodeToString(handle),
		TenantID: "tenant-b",
		Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUserHandle},
	}
	pair, err := issuer.Mint(ctx, id)
	require.NoError(t, err)
	current, err := issuer.Refresh(ctx, pair.RefreshToken)
	require.NoError(t, err, "the active account's session refreshes before revocation")

	adminCtx := qrdbsdk.ContextWithTenant(ctx, "tenant-b")
	require.NoError(t, issuer.RevokeBySubject(adminCtx, "tenant-b", id.Subject))
	_, err = issuer.Refresh(ctx, current.RefreshToken)
	var revoked *token.RefreshRevokedError
	require.ErrorAs(t, err, &revoked, "a revoked family must not refresh")
}

// activateTenantPasskey redeems bea's invitation with a new passkey and
// returns her user handle; the account is then active.
func activateTenantPasskey(t *testing.T, node *tenantLoginNode) []byte {
	t.Helper()
	ctx := context.Background()
	rp := virtualwebauthn.RelyingParty{Name: "Test", ID: "localhost", Origin: "https://localhost"}
	authn := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	begin, err := node.svc.BeginInviteRegistration(ctx, &transport.BeginInviteRegistrationRequest{
		TenantID: "tenant-b",
		Token:    node.inviteToken,
	})
	require.NoError(t, err)
	attOpts, err := virtualwebauthn.ParseAttestationOptions(publicKeyOptions(t, begin.OptionsJSON))
	require.NoError(t, err)
	finished, err := node.svc.FinishInviteRegistration(ctx, &transport.FinishInviteRegistrationRequest{
		TenantID:        "tenant-b",
		Token:           node.inviteToken,
		SessionID:       begin.SessionID,
		AttestationJSON: virtualwebauthn.CreateAttestationResponse(rp, authn, cred, *attOpts),
	})
	require.NoError(t, err)
	return webauthn.HandleFromUserID(finished.UserID)
}

// TestTenantLogin_CeremonyUsersCapturedAtWiring pins that the ceremony
// user callback keeps the node and client it was wired with: shutdown
// clears the server's fields while requests may still be served, and the
// callback must neither read them nor dereference a cleared client.
func TestTenantLogin_CeremonyUsersCapturedAtWiring(t *testing.T) {
	node := newTenantLoginNode(t)
	server := node.server
	users := server.ceremonyUsers()
	require.NotNil(t, users)

	savedNode, savedClient := server.qrdbNode, server.qrdbClient
	server.qrdbNode, server.qrdbClient = nil, nil
	t.Cleanup(func() { server.qrdbNode, server.qrdbClient = savedNode, savedClient })

	client := users("tenant-b")
	require.NotNil(t, client, "a wired callback must not depend on the server's fields")
	got, err := client.GetUserByUsername(context.Background(), "tenant-b", "bea")
	require.NoError(t, err)
	require.Equal(t, "bea", got.Username)
	require.Nil(t, server.ceremonyUsers(), "wiring after the node is gone yields no callback")
}

// TestTenantLogin_CredentialsLiveInTheTenantStore proves a tenant account's
// passkey is stored in its tenant's own store, behind the tenant barrier,
// and never in the deployment-wide credential table the system relying
// party uses.
func TestTenantLogin_CredentialsLiveInTheTenantStore(t *testing.T) {
	node := newTenantLoginNode(t)
	server := node.server
	ctx := context.Background()
	handle := activateTenantPasskey(t, node)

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
