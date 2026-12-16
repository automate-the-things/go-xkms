package server

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// errListingEndpointUnused answers the endpoints this test never reaches.
var errListingEndpointUnused = errors.New("remote endpoint not used by this test")

// principalEndpoints is a network transport's RBAC surface: its
// own-permissions endpoint answers for the connection's principal, the
// daemon's service account, whoever the request context names.
type principalEndpoints struct{ ownCalls int }

func (e *principalEndpoints) ResolvePermissions(context.Context, *qrdbtransport.ResolvePermissionsRequest) (*qrdbtransport.ResolvePermissionsResponse, error) {
	return nil, errListingEndpointUnused
}

func (e *principalEndpoints) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	e.ownCalls++
	return []qrdbtransport.PermissionInfo{{Name: "tenants:create:cross", Scope: qrdbtransport.PermissionScopeCross}}, nil
}

func (e *principalEndpoints) EvaluateAuthorization(context.Context, *qrdbtransport.AuthorizeRequest) (*qrdbtransport.AuthorizeDecision, error) {
	return nil, errListingEndpointUnused
}

// TestNodeAuthorizer_ListsOnlyThroughCallerScopedClient proves the server's
// authorizer lists /auth/me permissions through the node's embedded RBAC
// client, and refuses a network transport's client, which would answer for
// its own principal, with auth's typed error.
func TestNodeAuthorizer_ListsOnlyThroughCallerScopedClient(t *testing.T) {
	ctx := context.Background()
	n, err := testutil.NewFirstBootNode(t)
	require.NoError(t, err)
	userRole, err := n.RoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameUser)
	require.NoError(t, err)
	caller := &auth.Identity{Subject: "alice", TenantID: qrdbsdk.SystemTenantID, Roles: []string{userRole}}

	embedded := newNodeAuthorizer(n.Client().RBAC(), &scopeDecider{})
	names, err := embedded.ListPermissions(ctx, caller)
	require.NoError(t, err)
	require.Contains(t, names, "keys:sign")
	require.NotContains(t, names, "tenants:create:cross")

	ep := &principalEndpoints{}
	remote := newNodeAuthorizer(qrdbtransport.NewRemoteRBACClient(ep), &scopeDecider{})
	names, err = remote.ListPermissions(ctx, caller)
	require.Nil(t, names)
	var scopeErr *auth.NotCallerScopedError
	require.ErrorAs(t, err, &scopeErr)
	require.Zero(t, ep.ownCalls)
}
