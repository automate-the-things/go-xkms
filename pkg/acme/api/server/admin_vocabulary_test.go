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
	"sort"
	"strconv"
	"strings"
	"unicode"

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
	adminv1.AdminService_CreateKubernetesClusterCAs_FullMethodName: qrdbsdk.PermissionCACreate,
	adminv1.AdminService_GetKubernetesClusterCAs_FullMethodName:    qrdbsdk.PermissionCARead,
	adminv1.AdminService_RotateKubernetesClusterCAs_FullMethodName: qrdbsdk.PermissionCAUpdate,
	adminv1.AdminService_SweepKubernetesClusterCAs_FullMethodName:  qrdbsdk.PermissionCAUpdate,
	adminv1.AdminService_DeleteKubernetesClusterCAs_FullMethodName: qrdbsdk.PermissionCAUpdate,

	adminv1.AdminService_CreateTenant_FullMethodName:       qrdbsdk.PermissionTenantsCreate,
	adminv1.AdminService_UpdateTenant_FullMethodName:       tenantPermission(auth.ActionUpdate),
	adminv1.AdminService_UpdateTenantStatus_FullMethodName: tenantPermission(auth.ActionUpdate),
	adminv1.AdminService_DeleteTenant_FullMethodName:       tenantPermission(auth.ActionDelete),
	adminv1.AdminService_GetTenant_FullMethodName:          tenantPermission(auth.ActionRead),
	adminv1.AdminService_ListTenants_FullMethodName:        tenantPermission(auth.ActionList),
	adminv1.AdminService_CreateEAB_FullMethodName:          qrdbsdk.PermissionACMEEABCreate,
	adminv1.AdminService_DeleteEAB_FullMethodName:          qrdbsdk.PermissionACMEEABDelete,
	adminv1.AdminService_GetEAB_FullMethodName:             qrdbsdk.PermissionACMEEABRead,
	adminv1.AdminService_ListEABs_FullMethodName:           qrdbsdk.PermissionACMEEABList,
	adminv1.AdminService_CreateTenantRole_FullMethodName:   qrdbsdk.PermissionRolesCreate,
	adminv1.AdminService_UpdateTenantRole_FullMethodName:   qrdbsdk.PermissionRolesUpdate,
	adminv1.AdminService_DeleteTenantRole_FullMethodName:   qrdbsdk.PermissionRolesDelete,
	adminv1.AdminService_GetTenantRole_FullMethodName:      qrdbsdk.PermissionRolesRead,
	adminv1.AdminService_ListTenantRoles_FullMethodName:    qrdbsdk.PermissionRolesList,
	adminv1.AdminService_CreateTenantUser_FullMethodName:   qrdbsdk.PermissionUsersCreate,
	adminv1.AdminService_UpdateTenantUser_FullMethodName:   qrdbsdk.PermissionUsersUpdate,
	adminv1.AdminService_DeleteTenantUser_FullMethodName:   qrdbsdk.PermissionUsersDelete,
	adminv1.AdminService_GetTenantUser_FullMethodName:      qrdbsdk.PermissionUsersRead,
	adminv1.AdminService_ListTenantUsers_FullMethodName:    qrdbsdk.PermissionUsersList,
	adminv1.AdminService_RevokeCertificate_FullMethodName:  qrdbsdk.PermissionCertsRevoke,
	adminv1.AdminService_GetCertificate_FullMethodName:     qrdbsdk.PermissionCertsRead,
	adminv1.AdminService_ListCertificates_FullMethodName:   qrdbsdk.PermissionCertsList,
	adminv1.AdminService_ListAccounts_FullMethodName:       qrdbsdk.PermissionACMEAccountsList,
	adminv1.AdminService_GetAccount_FullMethodName:         qrdbsdk.PermissionACMEAccountsRead,
	adminv1.AdminService_DisableAccount_FullMethodName:     qrdbsdk.PermissionACMEAccountsDisable,
	adminv1.AdminService_ListOrders_FullMethodName:         qrdbsdk.PermissionACMEOrdersList,
	adminv1.AdminService_GetOrder_FullMethodName:           qrdbsdk.PermissionACMEOrdersRead,
	adminv1.AdminService_GetStatus_FullMethodName:          qrdbsdk.PermissionAdminStatus,
	adminv1.AdminService_GetStats_FullMethodName:           qrdbsdk.PermissionAdminStatus,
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

// sourceProtoPermissions reads the (qrdb.v1.permission) option of every
// rpc from .proto source text, keyed by gRPC full method name. An rpc
// without the option maps to "", so a comparison reports it.
func sourceProtoPermissions(src string) (map[string]qrdbsdk.Permission, error) {
	toks, err := protoTokens(src)
	if err != nil {
		return nil, err
	}
	at := func(i int) string {
		if i < len(toks) {
			return toks[i]
		}
		return ""
	}
	var pkg, service, method string
	depth := 0
	perms := map[string]qrdbsdk.Permission{}
	for i := 0; i < len(toks); i++ {
		switch tok := toks[i]; {
		case tok == "{":
			depth++
		case tok == "}":
			depth--
			if depth < 1 {
				service = ""
			}
			if depth < 2 {
				method = ""
			}
		case depth == 0 && tok == "package" && at(i+2) == ";":
			pkg = at(i + 1)
		case depth == 0 && tok == "service" && at(i+2) == "{":
			service = at(i + 1)
		case depth == 1 && service != "" && tok == "rpc" && at(i+2) == "(":
			if pkg == "" {
				return nil, fmt.Errorf("rpc %s before the package statement", at(i+1))
			}
			method = "/" + pkg + "." + service + "/" + at(i+1)
			perms[method] = ""
		case depth == 2 && method != "" && tok == "option" &&
			at(i+1) == "(" && at(i+2) == "qrdb.v1.permission" && at(i+3) == ")" && at(i+4) == "=" && at(i+6) == ";":
			value, err := strconv.Unquote(at(i + 5))
			if err != nil {
				return nil, fmt.Errorf("%s: (qrdb.v1.permission) value %s: %w", method, at(i+5), err)
			}
			if perms[method] != "" {
				return nil, fmt.Errorf("%s declares (qrdb.v1.permission) twice", method)
			}
			perms[method] = qrdbsdk.Permission(value)
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("unbalanced braces")
	}
	if len(perms) == 0 {
		return nil, fmt.Errorf("no rpc found")
	}
	return perms, nil
}

// protoTokens splits .proto source into the tokens of the protobuf
// language: identifiers (full, dotted names stay one token), quoted string
// literals (quotes kept) and single punctuation characters. Line and block
// comments are dropped, so an option inside a comment declares nothing.
func protoTokens(src string) ([]string, error) {
	var toks []string
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		case strings.HasPrefix(src[i:], "//"):
			end := strings.IndexByte(src[i:], '\n')
			if end < 0 {
				return toks, nil
			}
			i += end + 1
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return nil, fmt.Errorf("unterminated block comment at offset %d", i)
			}
			i += 2 + end + 2
		case c == '"' || c == '\'':
			j := i + 1
			for ; j < len(src) && src[j] != c; j++ {
				if src[j] == '\\' {
					j++
				}
				if j < len(src) && src[j] == '\n' {
					return nil, fmt.Errorf("newline in string literal at offset %d", i)
				}
			}
			if j >= len(src) {
				return nil, fmt.Errorf("unterminated string literal at offset %d", i)
			}
			lit := src[i : j+1]
			if c == '\'' {
				lit = strconv.Quote(lit[1 : len(lit)-1])
			}
			toks = append(toks, lit)
			i = j + 1
		case c == '_' || c == '.' || unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)):
			j := i
			for j < len(src) && (src[j] == '_' || src[j] == '.' || unicode.IsLetter(rune(src[j])) || unicode.IsDigit(rune(src[j]))) {
				j++
			}
			toks = append(toks, src[i:j])
			i = j
		default:
			toks = append(toks, string(c))
			i++
		}
	}
	return toks, nil
}
