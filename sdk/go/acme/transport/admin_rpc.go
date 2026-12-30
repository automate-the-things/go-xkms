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

package transport

import "strings"

// AdminServiceName is the fully qualified name of the ACME admin service
// (api/proto/admin.proto) that every admin transport other than REST reaches:
// gRPC invokes its methods and MCP calls one tool per method.
const AdminServiceName = "trustedca.admin.v1.AdminService"

// adminRPCByService maps the SDK admin client's service and method names to
// the AdminService RPC they invoke. Service-scoped entries come first so a
// short method name such as "create" resolves per service.
var adminRPCByService = map[string]map[string]string{
	// Tenant operations
	"admin.tenant": {
		"create":       "CreateTenant",
		"get":          "GetTenant",
		"update":       "UpdateTenant",
		"delete":       "DeleteTenant",
		"list":         "ListTenants",
		"updateStatus": "UpdateTenantStatus",
	},
	"tenant": {
		"create":       "CreateTenant",
		"get":          "GetTenant",
		"update":       "UpdateTenant",
		"delete":       "DeleteTenant",
		"list":         "ListTenants",
		"updateStatus": "UpdateTenantStatus",
	},

	// EAB operations
	"admin.eab": {
		"create": "CreateEAB",
		"get":    "GetEAB",
		"delete": "DeleteEAB",
		"list":   "ListEABs",
	},
	"eab": {
		"create": "CreateEAB",
		"get":    "GetEAB",
		"delete": "DeleteEAB",
		"list":   "ListEABs",
	},

	// Certificate operations
	"admin.certificate": {
		"list":              "ListCertificates",
		"get":               "GetCertificate",
		"revoke":            "RevokeCertificate",
		"listCertificates":  "ListCertificates",
		"getCertificate":    "GetCertificate",
		"revokeCertificate": "RevokeCertificate",
	},
	"certificate": {
		"list":              "ListCertificates",
		"get":               "GetCertificate",
		"revoke":            "RevokeCertificate",
		"listCertificates":  "ListCertificates",
		"getCertificate":    "GetCertificate",
		"revokeCertificate": "RevokeCertificate",
	},

	// Account operations
	"admin.account": {
		"list":           "ListAccounts",
		"get":            "GetAccount",
		"disable":        "DisableAccount",
		"listAccounts":   "ListAccounts",
		"getAccount":     "GetAccount",
		"disableAccount": "DisableAccount",
	},

	// Role operations (RBAC)
	"admin.role": {
		"create":     "CreateTenantRole",
		"get":        "GetTenantRole",
		"update":     "UpdateTenantRole",
		"delete":     "DeleteTenantRole",
		"list":       "ListTenantRoles",
		"createRole": "CreateTenantRole",
		"getRole":    "GetTenantRole",
		"updateRole": "UpdateTenantRole",
		"deleteRole": "DeleteTenantRole",
		"listRoles":  "ListTenantRoles",
	},

	// User operations (RBAC)
	"admin.user": {
		"create":     "CreateTenantUser",
		"get":        "GetTenantUser",
		"update":     "UpdateTenantUser",
		"delete":     "DeleteTenantUser",
		"list":       "ListTenantUsers",
		"createUser": "CreateTenantUser",
		"getUser":    "GetTenantUser",
		"updateUser": "UpdateTenantUser",
		"deleteUser": "DeleteTenantUser",
		"listUsers":  "ListTenantUsers",
	},

	// Order operations
	"admin.order": {
		"list":       "ListOrders",
		"get":        "GetOrder",
		"listOrders": "ListOrders",
		"getOrder":   "GetOrder",
	},

	// Tenant CA operations
	"admin.tenant.ca": {
		"createRootCA":               "CreateTenantRootCA",
		"getRootCA":                  "GetTenantRootCA",
		"createIntermediateCA":       "CreateTenantIntermediateCA",
		"listIntermediateCAs":        "ListTenantIntermediateCAs",
		"caStatus":                   "GetTenantCAStatus",
		"status":                     "GetTenantCAStatus",
		"updateIntermediateCAStatus": "UpdateTenantIntermediateCAStatus",
		"createKubernetesClusterCAs": "CreateKubernetesClusterCAs",
		"getKubernetesClusterCAs":    "GetKubernetesClusterCAs",
		"rotateKubernetesClusterCAs": "RotateKubernetesClusterCAs",
		"sweepKubernetesClusterCAs":  "SweepKubernetesClusterCAs",
		"deleteKubernetesClusterCAs": "DeleteKubernetesClusterCAs",
	},

	// Status operations
	"admin.status": {
		"status": "GetStatus",
		"stats":  "GetStats",
	},
	"status": {
		"status": "GetStatus",
		"stats":  "GetStats",
	},
}

// adminRPCFallback maps method names that are unambiguous across services.
var adminRPCFallback = map[string]string{
	"status":                     "GetStatus",
	"stats":                      "GetStats",
	"listCertificates":           "ListCertificates",
	"getCertificate":             "GetCertificate",
	"revokeCertificate":          "RevokeCertificate",
	"listAccounts":               "ListAccounts",
	"getAccount":                 "GetAccount",
	"disableAccount":             "DisableAccount",
	"createEAB":                  "CreateEAB",
	"getEAB":                     "GetEAB",
	"deleteEAB":                  "DeleteEAB",
	"listEABs":                   "ListEABs",
	"createRole":                 "CreateTenantRole",
	"getRole":                    "GetTenantRole",
	"updateRole":                 "UpdateTenantRole",
	"deleteRole":                 "DeleteTenantRole",
	"listRoles":                  "ListTenantRoles",
	"createUser":                 "CreateTenantUser",
	"getUser":                    "GetTenantUser",
	"updateUser":                 "UpdateTenantUser",
	"deleteUser":                 "DeleteTenantUser",
	"listUsers":                  "ListTenantUsers",
	"listOrders":                 "ListOrders",
	"getOrder":                   "GetOrder",
	"updateStatus":               "UpdateTenantStatus",
	"createRootCA":               "CreateTenantRootCA",
	"getRootCA":                  "GetTenantRootCA",
	"createIntermediateCA":       "CreateTenantIntermediateCA",
	"listIntermediateCAs":        "ListTenantIntermediateCAs",
	"caStatus":                   "GetTenantCAStatus",
	"updateIntermediateCAStatus": "UpdateTenantIntermediateCAStatus",
}

// AdminRPC returns the AdminService RPC that an SDK admin service and method
// invoke. A method the tables do not know is returned unchanged, so a caller
// may name an RPC directly.
func AdminRPC(service, method string) string {
	if byMethod, ok := adminRPCByService[service]; ok {
		if rpc, ok := byMethod[method]; ok {
			return rpc
		}
	}
	if rpc, ok := adminRPCFallback[method]; ok {
		return rpc
	}
	return method
}

// IsAdminService reports whether service names the ACME admin plane ("admin"
// or "admin.<resource>"), as the SDK admin client names it.
func IsAdminService(service string) bool {
	return service == "admin" || strings.HasPrefix(service, "admin.")
}
