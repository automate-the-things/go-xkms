package rest

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// restInviteDenyRBAC grants everything but users:invite: a caller that
// passes the users:create transport gate and lacks the invite grant.
type restInviteDenyRBAC struct{}

func (restInviteDenyRBAC) Authorize(_ context.Context, _ *qrdbtransport.Identity, resource, action string) error {
	if resource+":"+action == string(qrdbsdk.PermissionUsersInvite) {
		return &qrdbsdk.PermissionDeniedError{}
	}
	return nil
}

func (restInviteDenyRBAC) ListPermissions(context.Context, *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (restInviteDenyRBAC) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

// TestHandleCreateUser_InviteDeniedIsForbidden is SPEC row
// authz-device-onboarding on REST: the service's users:invite refusal is
// the caller's missing grant, so it answers 403 as the RBAC gate does, not
// 500.
func TestHandleCreateUser_InviteDeniedIsForbidden(t *testing.T) {
	r := setupUserHandlerTest(t, &restMockUserClient{}, &restMockRoleClient{})
	svc, err := xkms.Get()
	require.NoError(t, err)
	svc.SetAuthorizer(auth.NewAuthorizer(restInviteDenyRBAC{}))

	req := httptest.NewRequest(http.MethodPost, "/users/",
		bytes.NewBufferString(`{"username":"invitee","email":"invitee@example.com"}`))
	req = req.WithContext(auth.WithIdentity(req.Context(),
		&auth.Identity{Subject: "creator", TenantID: qrdbsdk.SystemTenantID}))
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusForbidden, rr.Code, "body: %s", rr.Body.String())
}

// TestHandleCreateUser_CrossTenantDeniedIsForbidden: go-qrdb refuses a
// caller, the system tenant included, creating a user in another tenant
// with a *CrossTenantDeniedError, which it documents as 403 on REST. The
// refusal is the caller's, not a server fault, so the handler answers 403,
// not 500 (SPEC row hsm-device-protocol, #1573: found by the device node's
// second-tenant case).
func TestHandleCreateUser_CrossTenantDeniedIsForbidden(t *testing.T) {
	calls := 0
	users := &restMockUserClient{
		createUser: func(_ context.Context, req *qrdbtransport.CreateUserRequest) (*qrdbtransport.User, error) {
			calls++
			return nil, fmt.Errorf("keystore: failed to create user: %w", &qrdbsdk.CrossTenantDeniedError{
				IdentityTenantID:  qrdbsdk.SystemTenantID,
				RequestedTenantID: req.TenantID,
				Op:                "create user",
			})
		},
	}
	r := setupUserHandlerTest(t, users, &restMockRoleClient{})
	// The target authorizer admits the create, so the users client's
	// refusal is the one the handler maps.
	svc, err := xkms.Get()
	require.NoError(t, err)
	svc.SetTenantTargetAuthorizer(restAdmitTargetAuthorizer{})

	req := httptest.NewRequest(http.MethodPost, "/users/",
		bytes.NewBufferString(`{"username":"device-b","without_email_login_key":true,"tenant_id":"tenant-b"}`))
	req = req.WithContext(auth.WithIdentity(req.Context(),
		&auth.Identity{Subject: "admin", TenantID: qrdbsdk.SystemTenantID}))
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	require.Equal(t, 1, calls, "the users client must receive the create")
	assert.Equal(t, http.StatusForbidden, rr.Code, "body: %s", rr.Body.String())
	assert.NotContains(t, rr.Body.String(), "tenant-b", "the qrdb detail stays out of the response")
}

// restAdmitTargetAuthorizer admits every target-tenant decision.
type restAdmitTargetAuthorizer struct{}

func (restAdmitTargetAuthorizer) AuthorizeTenantTarget(context.Context, string, qrdbsdk.Permission) error {
	return nil
}
