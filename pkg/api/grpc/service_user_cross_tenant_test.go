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
