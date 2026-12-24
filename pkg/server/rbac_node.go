package server

import (
	"context"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// nodeRBAC is the SDK RBAC client with its decisions made by the node's own
// authorizer on the full identity the decision context carries, so a
// delegated caller's ScopePermissions count; the SDK projection drops them.
type nodeRBAC struct {
	qrdbtransport.RBACClient
	node qrdbsdk.Authorizer
}

// Authorize decides on the identity auth.Authorizer bound into ctx.
func (r nodeRBAC) Authorize(ctx context.Context, _ *qrdbtransport.Identity, resource, action string) error {
	identity := auth.GetIdentity(ctx)
	if identity == nil {
		return auth.ErrUnauthenticated
	}
	return r.node.Authorize(ctx, identity, resource, action)
}

// CallerScopedListing reports whether the wrapped SDK client lists the
// caller on ctx (auth.IsCallerScoped): the node's embedded client does.
func (r nodeRBAC) CallerScopedListing() bool {
	return auth.IsCallerScoped(r.RBACClient)
}

// newNodeAuthorizer returns the server's authorizer: rbac lists permissions
// and sets the posture (nil disables authorization), and node, when set,
// makes every decision on the caller's full identity.
func newNodeAuthorizer(rbac qrdbtransport.RBACClient, node qrdbsdk.Authorizer) *auth.Authorizer {
	if rbac == nil || node == nil {
		return auth.NewAuthorizer(rbac)
	}
	return auth.NewAuthorizer(nodeRBAC{RBACClient: rbac, node: node})
}

// wireServiceAuthorization hands the composed XKMSService the decisions made
// below the route gate. It shares the transports' Authorizer for the
// caller's own tenant (XKMSService.AuthorizeCaller); a nil Authorizer means
// RBAC is disabled, as it does there. Independently of that setting, a
// request naming another tenant is the host's target-aware decision on that
// tenant: the authorizer the unified server handed the xkms module is wired
// onto the service, since the module serves this host's service and never
// composes its own (WithRESTServer).
func (s *Server) wireServiceAuthorization(svc *xkms.XKMSService) {
	svc.SetAuthorizer(s.rbacAuthorizer)
	if s.xkmsModule == nil {
		return
	}
	if target := s.xkmsModule.TenantTargetAuthorizer(); target != nil {
		svc.SetTenantTargetAuthorizer(target)
	}
}
