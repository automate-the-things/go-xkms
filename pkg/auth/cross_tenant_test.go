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

package auth

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// otherTenantInvitee is a pending account of another tenant: the object an
// invite of that tenant redeems. The node serves it to any caller; only the
// ceremony's tenant confinement keeps a ceremony of tenant A away from it.
const otherTenantInvitee uint64 = 4

func newCrossTenantFixture() (*CeremonyUsers, *fakeNodeUsers, *recordingUserClient) {
	users, node, authorized := newCeremonyFixture()
	node.users[otherTenantInvitee] = &qrdbsdk.User{
		ID: otherTenantInvitee, Username: "invitee", Email: "invitee@example.com",
		TenantID: otherTenant, Lifecycle: qrdbsdk.LifecyclePending,
	}
	return users, node, authorized
}

// TestCrossTenant_PasskeyCeremonyNeverReadsAnotherTenantsUser: a passkey
// ceremony of one tenant looks a user up by ID, email and username; none of
// them returns another tenant's account, whichever tenant the lookup names.
func TestCrossTenant_PasskeyCeremonyNeverReadsAnotherTenantsUser(t *testing.T) {
	ctx := context.Background()
	users, _, authorized := newCrossTenantFixture()
	var notFound *qrdbtransport.UserNotFoundError

	_, err := users.GetUser(ctx, otherTenantInvitee)
	assert.ErrorAs(t, err, &notFound)
	for _, tenant := range []string{ceremonyTenant, otherTenant, "", qrdbsdk.SystemTenantID} {
		_, err = users.GetUserByEmail(ctx, tenant, "invitee@example.com")
		assert.ErrorAs(t, err, &notFound, "by email naming %q", tenant)
		_, err = users.GetUserByUsername(ctx, tenant, "invitee")
		assert.ErrorAs(t, err, &notFound, "by username naming %q", tenant)
	}
	assert.Empty(t, authorized.calls, "a refused lookup never falls through to the authorized client")
}

// TestCrossTenant_CeremonyNeverRedeemsAnotherTenantsInvite: activating,
// binding a credential to, or updating another tenant's pending account
// (redeeming its invite) is refused as not found, and the node activates and
// binds nothing.
func TestCrossTenant_CeremonyNeverRedeemsAnotherTenantsInvite(t *testing.T) {
	ctx := context.Background()
	users, node, authorized := newCrossTenantFixture()
	var notFound *qrdbtransport.UserNotFoundError

	_, err := users.ActivatePending(ctx, otherTenantInvitee)
	assert.ErrorAs(t, err, &notFound, "ActivatePending")
	_, err = users.ActivateWithCertBinding(ctx, otherTenantInvitee, "tp-cross", 0)
	assert.ErrorAs(t, err, &notFound, "ActivateWithCertBinding")
	_, err = users.AddCertBinding(ctx, otherTenantInvitee, "tp-cross", 0)
	assert.ErrorAs(t, err, &notFound, "AddCertBinding")
	_, err = users.UpdateUser(ctx, &qrdbtransport.UpdateUserRequest{ID: otherTenantInvitee, Lifecycle: string(qrdbsdk.LifecycleActive)})
	assert.ErrorAs(t, err, &notFound, "UpdateUser activation")
	_, err = users.UpdateUser(ctx, &qrdbtransport.UpdateUserRequest{ID: otherTenantInvitee, Name: "Mallory"})
	assert.ErrorAs(t, err, &notFound, "UpdateUser name")

	assert.Empty(t, node.activations, "no activation reached the node")
	assert.Empty(t, node.bindings, "no binding reached the node")
	assert.Empty(t, node.updates, "no update reached the node")
	assert.Empty(t, authorized.calls)

	invitee := node.users[otherTenantInvitee]
	assert.Equal(t, qrdbsdk.LifecyclePending, invitee.Lifecycle, "the other tenant's invitee stays pending")
	assert.Empty(t, invitee.CertBindings)
	for _, tenant := range node.tenants {
		assert.Equal(t, ceremonyTenant, tenant, "every node call runs in the ceremony's own tenant")
	}
}

// TestCrossTenant_RefreshResolverNeverResolvesThroughAnotherTenant: a token
// of one tenant re-checks its subject only through that tenant's user client.
func TestCrossTenant_RefreshResolverNeverResolvesThroughAnotherTenant(t *testing.T) {
	ctx := context.Background()
	var asked []string
	r := NewTenantUserResolver("system", &fakeRefreshResolver{}, func(tenantID string) qrdbtransport.UserClient {
		asked = append(asked, tenantID)
		return nil
	})

	_, err := r.ResolveUser(ctx, &Identity{Subject: "invitee", TenantID: ceremonyTenant})
	require.NoError(t, err)
	assert.Equal(t, []string{ceremonyTenant}, asked, "only the token's own tenant is asked")
}
