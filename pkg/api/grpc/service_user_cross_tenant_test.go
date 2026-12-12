package grpc

import (
	"context"
	"fmt"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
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
// included.
type crossTenantUserClient struct {
	*grpcFakeUserClient
}

func (c crossTenantUserClient) CreateUser(_ context.Context, req *qrdbtransport.CreateUserRequest) (*qrdbtransport.User, error) {
	return nil, fmt.Errorf("keystore: failed to create user: %w", &qrdbsdk.CrossTenantDeniedError{
		IdentityTenantID:  qrdbsdk.SystemTenantID,
		RequestedTenantID: req.TenantID,
		Op:                "create user",
	})
}

// TestCreateUser_CrossTenantDeniedIsPermissionDenied: the gRPC CreateUser
// forwards req.TenantId (SPEC row authz-tenant-iam), and go-qrdb refuses a
// system-tenant admin a user in another tenant. That refusal is the
// caller's, so gRPC answers PermissionDenied, as REST answers 403, not
// Internal.
func TestCreateUser_CrossTenantDeniedIsPermissionDenied(t *testing.T) {
	xkmsSvc := &xkms.XKMSService{}
	xkmsSvc.SetUserClients(crossTenantUserClient{newGRPCFakeUserClient()}, &grpcFakeRoleClient{})
	xkmsSvc.SetAuthorizer(auth.NewAuthorizer(grpcInviteDenyRBAC{}))
	xkmsSvc.SetTenantTargetAuthorizer(admitTargetAuthorizer{})
	s := NewService(nil, nil, xkmsSvc)

	ctx := auth.WithIdentity(context.Background(),
		&auth.Identity{Subject: "admin", TenantID: qrdbsdk.SystemTenantID})
	_, err := s.CreateUser(ctx, &pb.CreateUserRequest{
		Username: "device-b", WithoutEmailLoginKey: true, TenantId: "tenant-b",
	})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "err: %v", err)
}
