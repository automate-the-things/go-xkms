package apimodule

import (
	"context"
	"errors"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// hostRBAC is the host's SDK RBAC client with its decisions made by the
// host's target-aware authorizer (the AuthMiddleware its transports gate on),
// which reads the full identity auth.Authorizer binds into ctx.
type hostRBAC struct {
	qrdbtransport.RBACClient
	target qrdbserver.TenantTargetAuthorizer
}

// Authorize decides resource:action in the identity's own tenant.
func (r hostRBAC) Authorize(ctx context.Context, identity *qrdbtransport.Identity, resource, action string) error {
	return r.target.AuthorizeTenantTarget(ctx, identity.TenantID, qrdbsdk.Permission(resource+":"+action))
}

// errNoHostRBACClient is returned when the host handed over no qrdb client to
// resolve an identity's permission set from.
var errNoHostRBACClient = errors.New("apimodule: no host qrdb RBAC client to list permissions")

// ListPermissions lists the identity's permissions through the host's SDK
// RBAC client, and fails closed when the host handed over none.
func (r hostRBAC) ListPermissions(ctx context.Context, identity *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	if r.RBACClient == nil {
		return nil, errNoHostRBACClient
	}
	return r.RBACClient.ListPermissions(ctx, identity)
}

// ListOwnPermissions lists the permissions of the caller ctx carries through
// the host's SDK RBAC client, and fails closed when the host handed over none.
func (r hostRBAC) ListOwnPermissions(ctx context.Context) ([]qrdbtransport.PermissionInfo, error) {
	if r.RBACClient == nil {
		return nil, errNoHostRBACClient
	}
	return r.RBACClient.ListOwnPermissions(ctx)
}
