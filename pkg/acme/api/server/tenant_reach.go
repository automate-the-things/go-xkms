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

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// errTenantReachDenied refuses a system-tenant caller that names a tenant
// other than its own without the cross-tenant grant the REST route requires.
var errTenantReachDenied = errors.New("permission denied: acting on another tenant requires the cross-tenant grant")

// errMCPInvalidParams marks an MCP request whose params are missing or of the
// wrong JSON type; handleMCP answers it -32602.
var errMCPInvalidParams = errors.New("invalid params")

// authorizeTenantReach enforces, for an RPC that names its target tenant, the
// target-dependent grant the REST tenant lifecycle routes enforce
// (admin.PermissionGate.WrapTenant). On the caller's own tenant the RPC's
// declared permission, already authorized before dispatch, is enough. A
// system-tenant caller naming another tenant must also hold cross, the
// cross-scope grant: belonging to the system tenant does not establish it.
// A caller confined to its own tenant is left to the tenant service, which
// answers a foreign tenant as missing. The check lives in the handler, not
// only in a transport's interceptor, because the unified listeners authorize
// each RPC by its static descriptor permission and dispatch straight to the
// handler. It fails closed: no identity, or no gate, is refused.
func authorizeTenantReach(ctx context.Context, gate *admin.PermissionGate, rpc, targetTenantID string, cross qrdbsdk.Permission) error {
	identity := auth.GetIdentity(ctx)
	if identity == nil {
		return auth.ErrUnauthenticated
	}
	if targetTenantID == "" || identity.TenantID == targetTenantID || !auth.IsCrossTenant(identity) {
		return nil
	}
	if gate == nil {
		return fmt.Errorf("%w: %s requires %s", errTenantReachDenied, rpc, cross)
	}
	if err := gate.Authorize(ctx, qrdbsdk.PermissionResource(cross), qrdbsdk.PermissionAction(cross),
		slog.String("method", rpc)); err != nil {
		return fmt.Errorf("%w: %s requires %s", errTenantReachDenied, rpc, cross)
	}
	return nil
}

// tenantReachToGRPC maps an authorizeTenantReach refusal to its gRPC status.
func tenantReachToGRPC(rpc string, err error) error {
	if errors.Is(err, auth.ErrUnauthenticated) {
		return status.Errorf(codes.Unauthenticated, "authentication required for %s", rpc)
	}
	return status.Error(codes.PermissionDenied, err.Error())
}

// tenantStatusErrorToGRPC maps an UpdateTenantStatus refusal to its gRPC
// status. Malformed input answers InvalidArgument; a classified refusal keeps
// its text, which the client adapters read back into the typed error. Any
// other fault, such as a go-qrdb read or write failure, is logged here and
// answered with a fixed message, so no backend detail reaches the caller.
func (s *adminServiceServer) tenantStatusErrorToGRPC(ctx context.Context, err error) error {
	switch {
	case caerrors.IsType(err, caerrors.Malformed):
		return status.Error(codes.InvalidArgument, err.Error())
	case admin.IsNotFoundError(err),
		admin.IsValidationError(err),
		errors.Is(err, admin.ErrTenantStatusTransition),
		admin.IsUnauthorizedError(err):
		return convertAdminErrorToGRPC(err)
	}
	if s.logger != nil {
		s.logger.ErrorContext(ctx, "ACME admin gRPC internal error withheld from client",
			slog.String("method", adminv1.AdminService_UpdateTenantStatus_FullMethodName), slog.Any("error", err))
	}
	return status.Error(codes.Internal, "internal error")
}
