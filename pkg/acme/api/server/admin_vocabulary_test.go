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

//go:build !integration

package server

import (
	"fmt"
	"regexp"
	"sort"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// adminRPCVocabulary is go-qrdb's own qrdbsdk.Permission* constant for every
// AdminService method, the name the method's qrdb.v1.permission option must
// spell. go-qrdb's SDK has no constant for tenants:update, tenants:delete,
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

// adminVocabularyMismatches returns, sorted, every method whose declared
// option differs from its vocabulary entry or that one of the two lacks.
func adminVocabularyMismatches(declared, vocabulary map[string]qrdbsdk.Permission) []string {
	var mismatched []string
	for method, option := range declared {
		if perm, ok := vocabulary[method]; !ok || perm != option {
			mismatched = append(mismatched, method)
		}
	}
	for method := range vocabulary {
		if _, ok := declared[method]; !ok {
			mismatched = append(mismatched, method)
		}
	}
	sort.Strings(mismatched)
	return mismatched
}

var (
	protoPackageLine    = regexp.MustCompile(`^\s*package\s+([\w.]+)\s*;`)
	protoServiceLine    = regexp.MustCompile(`^\s*service\s+(\w+)\s*\{`)
	protoRPCLine        = regexp.MustCompile(`^\s*rpc\s+(\w+)\s*\(`)
	protoPermissionLine = regexp.MustCompile(`^\s*option\s+\(qrdb\.v1\.permission\)\s*=\s*"([^"]*)"\s*;`)
)

// sourceProtoPermissions reads the (qrdb.v1.permission) option of every
// rpc from .proto source text, keyed by gRPC full method name. An rpc
// without the option maps to "", so a comparison reports it.
func sourceProtoPermissions(src string) (map[string]qrdbsdk.Permission, error) {
	var pkg, service, method string
	perms := map[string]qrdbsdk.Permission{}
	for _, line := range regexp.MustCompile(`\r?\n`).Split(src, -1) {
		if m := protoPackageLine.FindStringSubmatch(line); m != nil {
			pkg = m[1]
			continue
		}
		if m := protoServiceLine.FindStringSubmatch(line); m != nil {
			service = m[1]
			continue
		}
		if m := protoRPCLine.FindStringSubmatch(line); m != nil {
			if pkg == "" || service == "" {
				return nil, fmt.Errorf("rpc %s outside a package and service", m[1])
			}
			method = "/" + pkg + "." + service + "/" + m[1]
			perms[method] = ""
			continue
		}
		if m := protoPermissionLine.FindStringSubmatch(line); m != nil && method != "" {
			if perms[method] != "" {
				return nil, fmt.Errorf("%s declares (qrdb.v1.permission) twice", method)
			}
			perms[method] = qrdbsdk.Permission(m[1])
		}
	}
	if len(perms) == 0 {
		return nil, fmt.Errorf("no rpc found")
	}
	return perms, nil
}
