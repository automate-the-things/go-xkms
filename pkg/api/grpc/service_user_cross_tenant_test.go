package grpc

import (
	"context"
	"fmt"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// admitTargetAuthorizer stands in for a host whose target-tenant decision
// admits the call, so the refusal comes from go-qrdb's users client.
type admitTargetAuthorizer struct{}

func (admitTargetAuthorizer) AuthorizeTenantTarget(context.Context, string, qrdbsdk.Permission) error {
	return nil
}

// crossTenantUserClient refuses a create in another tenant as go-qrdb's
// users client does: with a *CrossTenantDeniedError, the system tenant
// included. It records the tenant the request carried and the caller's
// identity tenant, so the test proves the handler forwarded both.
type crossTenantUserClient struct {
	*grpcFakeUserClient
	calls             *int
	gotTenantID       *string
	gotIdentityTenant *string
}

func (c crossTenantUserClient) CreateUser(ctx context.Context, req *qrdbtransport.CreateUserRequest) (*qrdbtransport.User, error) {
	*c.calls++
	*c.gotTenantID = req.TenantID
	identityTenant := ""
	if id := auth.GetIdentity(ctx); id != nil {
		identityTenant = id.TenantID
	}
	*c.gotIdentityTenant = identityTenant
	return nil, fmt.Errorf("keystore: failed to create user: %w", &qrdbsdk.CrossTenantDeniedError{
		IdentityTenantID:  identityTenant,
		RequestedTenantID: req.TenantID,
		Op:                "create user",
	})
}

// TestCreateUser_CrossTenantDeniedIsPermissionDenied: the gRPC CreateUser
// forwards req.TenantId (SPEC row authz-tenant-iam) with the caller's
// identity, and go-qrdb refuses a system-tenant admin a user in another
// tenant. That refusal is the caller's, so gRPC answers PermissionDenied,
// as REST answers 403, not Internal.
func TestCreateUser_CrossTenantDeniedIsPermissionDenied(t *testing.T) {
	var calls int
	var gotTenantID, gotIdentityTenant string
	client := crossTenantUserClient{
		grpcFakeUserClient: newGRPCFakeUserClient(),
		calls:              &calls,
		gotTenantID:        &gotTenantID,
		gotIdentityTenant:  &gotIdentityTenant,
	}
	xkmsSvc := &xkms.XKMSService{}
	xkmsSvc.SetUserClients(client, &grpcFakeRoleClient{})
	xkmsSvc.SetAuthorizer(auth.NewAuthorizer(grpcInviteDenyRBAC{}))
	xkmsSvc.SetTenantTargetAuthorizer(admitTargetAuthorizer{})
	s := NewService(nil, nil, xkmsSvc)

	ctx := auth.WithIdentity(context.Background(),
		&auth.Identity{Subject: "admin", TenantID: qrdbsdk.SystemTenantID})
	_, err := s.CreateUser(ctx, &pb.CreateUserRequest{
		Username: "device-b", WithoutEmailLoginKey: true, TenantId: "tenant-b",
	})
	require.Equal(t, 1, calls, "the users client must receive the create")
	assert.Equal(t, "tenant-b", gotTenantID, "the requested tenant must reach the users client")
	assert.Equal(t, qrdbsdk.SystemTenantID, gotIdentityTenant, "the caller's system-tenant identity must reach the users client")
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "err: %v", err)
	assert.Equal(t, ErrAccessDenied.Error(), status.Convert(err).Message())
}

// TestCreateUser_CrossTenantRealNodeRefused: SPEC row authz-tenant-iam on a
// real go-qrdb node. The target authorizer admits the create, so the pinned
// go-qrdb users client is what decides it: a system-tenant administrator
// is refused a user in a provisioned second tenant, answered as
// PermissionDenied, and that tenant holds no such user afterwards. The
// same administrator creates a user in its own tenant, so the refusal is
// the tenant boundary, not a missing grant.
func TestCreateUser_CrossTenantRealNodeRefused(t *testing.T) {
	n, err := testutil.NewFirstBootNode(t)
	require.NoError(t, err)
	require.NoError(t, n.ProvisionTenant("tenant-b"))
	systemAdmin, err := n.RoleID(qrdbsdk.SystemTenantID, "admin")
	require.NoError(t, err)
	tenantBAdmin, err := n.RoleID("tenant-b", "admin")
	require.NoError(t, err)

	users := n.Client().Users()
	xkmsSvc := &xkms.XKMSService{}
	xkmsSvc.SetUserClients(users, n.Client().Roles())
	xkmsSvc.SetAuthorizer(auth.NewAuthorizer(nil))
	xkmsSvc.SetTenantTargetAuthorizer(admitTargetAuthorizer{})
	s := NewService(nil, nil, xkmsSvc)

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "admin", TenantID: qrdbsdk.SystemTenantID, Roles: []string{systemAdmin},
	})
	_, err = s.CreateUser(ctx, &pb.CreateUserRequest{
		Username: "device-b", WithoutEmailLoginKey: true, TenantId: "tenant-b",
	})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "err: %v", err)
	assert.Equal(t, ErrAccessDenied.Error(), status.Convert(err).Message())

	bctx := qrdbsdk.ContextWithTenant(auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "admin@tenant-b", TenantID: "tenant-b", Roles: []string{tenantBAdmin},
	}), "tenant-b")
	listed, err := users.ListUsers(bctx, &qrdbtransport.ListUsersRequest{TenantID: "tenant-b"})
	require.NoError(t, err)
	require.NotEmpty(t, listed.Users, "tenant-b lists its provisioned admin")
	for _, u := range listed.Users {
		assert.NotEqual(t, "device-b", u.Username, "tenant-b must hold no user the system administrator was refused")
	}

	_, err = s.CreateUser(ctx, &pb.CreateUserRequest{
		Username: "device-a", WithoutEmailLoginKey: true, TenantId: qrdbsdk.SystemTenantID,
	})
	require.NoError(t, err, "the administrator creates a user in its own tenant")
}
