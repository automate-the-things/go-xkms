// Copyright (c) 2025 Jeremy Hahn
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
	"log/slog"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbv1 "github.com/jeremyhahn/go-qrdb/sdk/go/proto/qrdb/v1"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// adminRPCVocabulary is the permission of every AdminService method, named
// by go-qrdb's own qrdbsdk.Permission* constant, so the gRPC and MCP gates
// carry go-qrdb's vocabulary exactly as the ACME admin REST routes do.
// go-qrdb's SDK has no constant for tenants:update, tenants:delete,
// tenants:read and tenants:list (it re-exports only tenants:create and the
// cross-scoped variants), so those four are composed from pkg/auth, as the
// REST tenant routes compose them.
var adminRPCVocabulary = map[string]qrdbsdk.Permission{
	adminv1.AdminService_CreateTenant_FullMethodName:      qrdbsdk.PermissionTenantsCreate,
	adminv1.AdminService_UpdateTenant_FullMethodName:      tenantPermission(auth.ActionUpdate),
	adminv1.AdminService_DeleteTenant_FullMethodName:      tenantPermission(auth.ActionDelete),
	adminv1.AdminService_GetTenant_FullMethodName:         tenantPermission(auth.ActionRead),
	adminv1.AdminService_ListTenants_FullMethodName:       tenantPermission(auth.ActionList),
	adminv1.AdminService_CreateEAB_FullMethodName:         qrdbsdk.PermissionACMEEABCreate,
	adminv1.AdminService_DeleteEAB_FullMethodName:         qrdbsdk.PermissionACMEEABDelete,
	adminv1.AdminService_GetEAB_FullMethodName:            qrdbsdk.PermissionACMEEABRead,
	adminv1.AdminService_ListEABs_FullMethodName:          qrdbsdk.PermissionACMEEABList,
	adminv1.AdminService_CreateTenantRole_FullMethodName:  qrdbsdk.PermissionRolesCreate,
	adminv1.AdminService_UpdateTenantRole_FullMethodName:  qrdbsdk.PermissionRolesUpdate,
	adminv1.AdminService_DeleteTenantRole_FullMethodName:  qrdbsdk.PermissionRolesDelete,
	adminv1.AdminService_GetTenantRole_FullMethodName:     qrdbsdk.PermissionRolesRead,
	adminv1.AdminService_ListTenantRoles_FullMethodName:   qrdbsdk.PermissionRolesList,
	adminv1.AdminService_CreateTenantUser_FullMethodName:  qrdbsdk.PermissionUsersCreate,
	adminv1.AdminService_UpdateTenantUser_FullMethodName:  qrdbsdk.PermissionUsersUpdate,
	adminv1.AdminService_DeleteTenantUser_FullMethodName:  qrdbsdk.PermissionUsersDelete,
	adminv1.AdminService_GetTenantUser_FullMethodName:     qrdbsdk.PermissionUsersRead,
	adminv1.AdminService_ListTenantUsers_FullMethodName:   qrdbsdk.PermissionUsersList,
	adminv1.AdminService_RevokeCertificate_FullMethodName: qrdbsdk.PermissionCertsRevoke,
	adminv1.AdminService_GetCertificate_FullMethodName:    qrdbsdk.PermissionCertsRead,
	adminv1.AdminService_ListCertificates_FullMethodName:  qrdbsdk.PermissionCertsList,
	adminv1.AdminService_ListAccounts_FullMethodName:      qrdbsdk.PermissionACMEAccountsList,
	adminv1.AdminService_GetAccount_FullMethodName:        qrdbsdk.PermissionACMEAccountsRead,
	adminv1.AdminService_DisableAccount_FullMethodName:    qrdbsdk.PermissionACMEAccountsDisable,
	adminv1.AdminService_ListOrders_FullMethodName:        qrdbsdk.PermissionACMEOrdersList,
	adminv1.AdminService_GetOrder_FullMethodName:          qrdbsdk.PermissionACMEOrdersRead,
	adminv1.AdminService_GetStatus_FullMethodName:         qrdbsdk.PermissionAdminStatus,
	adminv1.AdminService_GetStats_FullMethodName:          qrdbsdk.PermissionAdminStatus,
}

// tenantPermission composes a tenants:<action> permission go-qrdb's SDK has
// no constant for.
func tenantPermission(action string) qrdbsdk.Permission {
	return qrdbsdk.Permission(auth.ResourceTenants + ":" + action)
}

// adminRPCPermissions maps every AdminService full method name
// ("/trustedca.admin.v1.AdminService/CreateTenant") to the permission the
// gRPC interceptor and the ACME MCP tools authorize it with. Each method
// still declares its permission with the go-qrdb method option
// (qrdb.v1.permission, api/proto/admin.proto), read once from the generated
// descriptor; the gate is the go-qrdb constant in adminRPCVocabulary, and a
// method whose option does not equal that constant is left out, so it is
// denied rather than gated on a name go-qrdb no longer uses. The ACME admin
// REST routes and MCP methods request the same permissions, so a grant
// means the same thing on every transport.
var adminRPCPermissions = vocabularyPermissions(descriptorPermissions(adminv1.File_api_proto_admin_proto), adminRPCVocabulary)

// vocabularyPermissions keeps each declared method whose descriptor option
// equals its vocabulary entry, valued by that entry.
func vocabularyPermissions(declared, vocabulary map[string]qrdbsdk.Permission) map[string]qrdbsdk.Permission {
	perms := make(map[string]qrdbsdk.Permission, len(declared))
	for method, option := range declared {
		if perm, ok := vocabulary[method]; ok && perm == option {
			perms[method] = perm
		}
	}
	return perms
}

// descriptorPermissions returns the qrdb.v1.permission option of every method
// of every service in file, keyed by the method's gRPC full method name. A
// method without the option is left out, so the interceptor denies it.
func descriptorPermissions(file protoreflect.FileDescriptor) map[string]qrdbsdk.Permission {
	perms := map[string]qrdbsdk.Permission{}
	services := file.Services()
	for i := 0; i < services.Len(); i++ {
		service := services.Get(i)
		methods := service.Methods()
		for j := 0; j < methods.Len(); j++ {
			method := methods.Get(j)
			if perm, ok := methodPermission(method); ok {
				perms["/"+string(service.FullName())+"/"+string(method.Name())] = perm
			}
		}
	}
	return perms
}

// methodPermission returns the permission method declares with the
// qrdb.v1.permission option, and false when it declares none.
func methodPermission(method protoreflect.MethodDescriptor) (qrdbsdk.Permission, bool) {
	opts, ok := method.Options().(*descriptorpb.MethodOptions)
	if !ok || !proto.HasExtension(opts, qrdbv1.E_Permission) {
		return "", false
	}
	perm, ok := proto.GetExtension(opts, qrdbv1.E_Permission).(string)
	if !ok || perm == "" {
		return "", false
	}
	return qrdbsdk.Permission(perm), true
}

// UnaryAuthorizationInterceptor returns a gRPC unary server interceptor that
// authorizes every AdminService call through the qrdb-backed PermissionGate —
// the same seam the ACME admin REST routes and the MCP surface use.
//
// The identity is resolved in this order:
//
//  1. An identity already on the context, published by an upstream
//     authenticating interceptor (UnaryMTLSIdentityInterceptor for TLS/TCP).
//  2. Unix peer credentials (SO_PEERCRED), mapped to go-qrdb system role IDs
//     by roleMapping. The kernel supplies these and the peer cannot forge them.
//
// A call with neither is Unauthenticated. This replaces the previous behavior
// where a connection without peer credentials — every TCP connection — was
// passed straight through to the handler on the assumption that "TLS client
// certificate authentication handles authorization at a different layer". No
// such layer existed, so the entire ACME admin gRPC TCP surface was
// unauthenticated and unauthorized.
func UnaryAuthorizationInterceptor(roleMapping *RoleMapping, gate *admin.PermissionGate, logger *slog.Logger) grpc.UnaryServerInterceptor {
	if roleMapping == nil {
		roleMapping = DefaultRoleMapping()
	}
	if logger == nil {
		logger = slog.Default()
	}

	return func(
		ctx context.Context,
		req interface{},
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (interface{}, error) {
		perm, mapped := adminRPCPermissions[info.FullMethod]
		if !mapped {
			logger.ErrorContext(ctx, "ACME admin gRPC method has no permission mapping; denying",
				slog.String("method", info.FullMethod))
			return nil, status.Error(codes.PermissionDenied, admin.ErrOperationUnmapped.Error())
		}

		ctx = withResolvedIdentity(ctx, roleMapping)

		if err := gate.Authorize(ctx, qrdbsdk.PermissionResource(perm), qrdbsdk.PermissionAction(perm),
			slog.String("method", info.FullMethod)); err != nil {
			if errors.Is(err, auth.ErrUnauthenticated) {
				return nil, status.Errorf(codes.Unauthenticated,
					"authentication required for %s", info.FullMethod)
			}
			return nil, status.Errorf(codes.PermissionDenied,
				"permission denied: %s requires %s", info.FullMethod, perm)
		}

		return handler(ctx, req)
	}
}

// withResolvedIdentity returns a context carrying the caller's canonical
// identity. An identity published upstream (mTLS) wins; otherwise Unix peer
// credentials are mapped to go-qrdb system role IDs. When neither is available the
// context is returned unchanged and the gate denies for want of an identity.
func withResolvedIdentity(ctx context.Context, roleMapping *RoleMapping) context.Context {
	if auth.GetIdentity(ctx) != nil {
		return ctx
	}
	creds := GetPeerCredentials(ctx)
	if creds == nil {
		return ctx
	}
	return auth.WithIdentity(ctx, roleMapping.Identity(creds))
}
