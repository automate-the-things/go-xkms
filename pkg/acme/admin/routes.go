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

package admin

import (
	"net/http"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// Mount points of the two ACME admin route tables.
const (
	adminPathPrefix   = "/admin"
	tenantsPathPrefix = "/api/v1/tenants"
)

// Route is one ACME admin API route as a host mounts it: the HTTP method,
// the full path pattern ({name} segments, which gorilla/mux and chi both
// read), and the one qrdb permission a caller must hold to reach it.
//
// A tenant lifecycle route is gated by the tenant the call reaches, which a
// host cannot see: SelfPermission is set on such a route, and is what a call
// within the caller's own tenant needs, while Permission is what a call
// beyond it needs. A host mounts that route identity-gated and leaves its
// authorization to RegisterAuthorizedRoutes.
type Route struct {
	Method         string
	Path           string
	Permission     qrdbsdk.Permission
	SelfPermission qrdbsdk.Permission
}

// Routes returns every ACME admin route with its full path and permission,
// in registration order. It is the table a host that authorizes each route
// itself mounts — the unified server's admin module, through qrdb's
// HTTPRegistrar.Handle — and the same table RegisterRoutes and
// RegisterAuthorizedRoutes serve, so the two cannot drift.
func Routes() []Route {
	var out []Route
	out = appendRoutes(out, adminPathPrefix, adminRoutes())
	out = appendRoutes(out, tenantsPathPrefix, tenantRoutes())
	return out
}

// grant is the authorization a route requires: perm, or for a tenant
// lifecycle route (self set) self within the caller's own tenant and perm
// beyond it. list marks the tenant enumeration route, which names no
// tenant: a caller confined to its own tenant lists with self.
type grant struct {
	perm qrdbsdk.Permission
	self qrdbsdk.Permission
}

// route binds one table entry to the handler method that serves it. H is
// the handler set (*Handlers or *TenantHandlers) and path is relative to
// the table's mount point.
type route[H any] struct {
	method string
	path   string
	grant
	serve func(H, http.ResponseWriter, *http.Request)
}

// guardFunc wraps a route's handler with the authorization its host needs.
type guardFunc func(g grant, next http.HandlerFunc) http.Handler

// guardRoute is the guardFunc of a standalone host: the gate authorizes
// every route.
func (g *PermissionGate) guardRoute(gr grant, next http.HandlerFunc) http.Handler {
	if gr.self == "" {
		return g.WrapPermission(gr.perm, next)
	}
	return g.WrapTenant(qrdbsdk.PermissionResource(gr.self), qrdbsdk.PermissionAction(gr.self), gr.perm, next)
}

// guardReachRoute is the guardFunc of a host that authorizes every route
// against its Permission before dispatch and mounts a tenant lifecycle
// route identity-gated: only the tenant lifecycle routes are authorized
// here; every other route carries the host's go-qrdb answer alone.
func (g *PermissionGate) guardReachRoute(gr grant, next http.HandlerFunc) http.Handler {
	if gr.self == "" {
		return next
	}
	return g.guardRoute(gr, next)
}

// adminRoute declares a route under /admin gated on resource:action.
func adminRoute(method, path, resource, action string, serve func(*Handlers, http.ResponseWriter, *http.Request)) route[*Handlers] {
	return route[*Handlers]{
		method: method,
		path:   path,
		grant:  grant{perm: qrdbsdk.Permission(resource + ":" + action)},
		serve:  serve,
	}
}

// adminPermissionRoute declares a route under /admin gated on one whole qrdb
// permission: a go-qrdb constant such as qrdbsdk.PermissionCertsList, so the
// gate names go-qrdb's own vocabulary rather than an xkms resource/action
// pair (row #2610).
func adminPermissionRoute(method, path string, perm qrdbsdk.Permission, serve func(*Handlers, http.ResponseWriter, *http.Request)) route[*Handlers] {
	return route[*Handlers]{method: method, path: path, grant: grant{perm: perm}, serve: serve}
}

// tenantRoute declares a route under /api/v1/tenants gated on
// resource:action: an xkms-owned pair go-qrdb's SDK has no constant for
// (acme_endorsements:approve, acme_device_configurations:configure).
func tenantRoute(method, path, resource, action string, serve func(*TenantHandlers, http.ResponseWriter, *http.Request)) route[*TenantHandlers] {
	return route[*TenantHandlers]{
		method: method,
		path:   path,
		grant:  grant{perm: qrdbsdk.Permission(resource + ":" + action)},
		serve:  serve,
	}
}

// tenantPermissionRoute declares a route under /api/v1/tenants gated on one
// whole qrdb permission: a go-qrdb constant such as qrdbsdk.PermissionUsersList,
// so the gate names go-qrdb's own vocabulary rather than an xkms
// resource/action pair (row #2610).
func tenantPermissionRoute(method, path string, perm qrdbsdk.Permission, serve func(*TenantHandlers, http.ResponseWriter, *http.Request)) route[*TenantHandlers] {
	return route[*TenantHandlers]{method: method, path: path, grant: grant{perm: perm}, serve: serve}
}

// tenantReachRoute declares a tenant lifecycle route under
// /api/v1/tenants/{id}, gated by the tenant it reaches: resource:action
// within the caller's own tenant, cross beyond it (PermissionGate.WrapTenant).
func tenantReachRoute(method, path, resource, action string, cross qrdbsdk.Permission, serve func(*TenantHandlers, http.ResponseWriter, *http.Request)) route[*TenantHandlers] {
	return route[*TenantHandlers]{
		method: method,
		path:   path,
		grant:  grant{perm: cross, self: qrdbsdk.Permission(resource + ":" + action)},
		serve:  serve,
	}
}

// adminRoutes is the /admin route table.
func adminRoutes() []route[*Handlers] {
	return []route[*Handlers]{
		// Certificate management. /certificates/expiring must precede
		// /certificates/{serial}, or gorilla/mux matches "expiring" as a
		// serial number.
		adminPermissionRoute("GET", "/certificates", qrdbsdk.PermissionCertsList, (*Handlers).ListCertificates),
		adminPermissionRoute("GET", "/certificates/expiring", qrdbsdk.PermissionCertsList, (*Handlers).ListExpiringCertificates),
		adminPermissionRoute("GET", "/certificates/{serial}", qrdbsdk.PermissionCertsRead, (*Handlers).GetCertificate),
		adminPermissionRoute("POST", "/certificates/{serial}/revoke", qrdbsdk.PermissionCertsRevoke, (*Handlers).RevokeCertificate),

		// ACME account management. go-qrdb owns the acme_accounts:* and
		// acme_orders:* vocabulary, so these gates name its constants (row
		// #2610).
		adminPermissionRoute("GET", "/accounts", qrdbsdk.PermissionACMEAccountsList, (*Handlers).ListAccounts),
		adminPermissionRoute("GET", "/accounts/{id}", qrdbsdk.PermissionACMEAccountsRead, (*Handlers).GetAccount),
		adminPermissionRoute("DELETE", "/accounts/{id}", qrdbsdk.PermissionACMEAccountsDisable, (*Handlers).DisableAccount),

		// ACME order management.
		adminPermissionRoute("GET", "/orders", qrdbsdk.PermissionACMEOrdersList, (*Handlers).ListOrders),
		adminPermissionRoute("GET", "/orders/{id}", qrdbsdk.PermissionACMEOrdersRead, (*Handlers).GetOrder),

		// Audit trail.
		adminPermissionRoute("GET", "/audit", qrdbsdk.PermissionAuditRead, (*Handlers).ListAuditLogs),

		// CA status and statistics.
		adminPermissionRoute("GET", "/status", qrdbsdk.PermissionAdminStatus, (*Handlers).GetStatus),
		adminPermissionRoute("GET", "/stats", qrdbsdk.PermissionAdminStatus, (*Handlers).GetStats),

		// Algorithm capability discovery.
		adminRoute("GET", "/algorithms", auth.ResourceAdmin, auth.ActionCapabilities, (*Handlers).GetAlgorithms),
	}
}

// tenantRoutes is the /api/v1/tenants route table.
func tenantRoutes() []route[*TenantHandlers] {
	return []route[*TenantHandlers]{
		// Tenant record updates. Create, list, get and delete belong to the
		// core xkms module's /api/v1/tenants routes (go-xkms#794). A call
		// within the caller's own tenant needs the self-scoped tenants:*
		// grant; a call reaching any other tenant needs qrdb's cross-scope
		// grant, which only a system-tenant caller holds.
		tenantReachRoute("PUT", "/{id}", auth.ResourceTenants, auth.ActionUpdate, qrdbsdk.PermissionTenantsUpdateCross, (*TenantHandlers).UpdateTenant),
		tenantReachRoute("PUT", "/{id}/status", auth.ResourceTenants, auth.ActionUpdate, qrdbsdk.PermissionTenantsUpdateCross, (*TenantHandlers).UpdateTenantStatus),

		// Tenant CA hierarchy. Creating or retiring a signing CA is strictly
		// more privileged than issuing a leaf certificate, so it is gated on
		// ca:* rather than certs:*, named by go-qrdb's own constants (row
		// #2610).
		tenantPermissionRoute("POST", "/{id}/root-ca", qrdbsdk.PermissionCACreate, (*TenantHandlers).CreateTenantRootCA),
		tenantPermissionRoute("GET", "/{id}/intermediate-cas", qrdbsdk.PermissionCAList, (*TenantHandlers).ListTenantIntermediateCAs),
		tenantPermissionRoute("POST", "/{id}/intermediate-cas", qrdbsdk.PermissionCACreate, (*TenantHandlers).CreateTenantIntermediateCA),
		tenantPermissionRoute("GET", "/{id}/intermediate-cas/{caid}", qrdbsdk.PermissionCARead, (*TenantHandlers).GetTenantIntermediateCA),
		tenantPermissionRoute("PUT", "/{id}/intermediate-cas/{caid}/status", qrdbsdk.PermissionCAUpdate, (*TenantHandlers).UpdateTenantIntermediateCAStatus),
		tenantPermissionRoute("PUT", "/{id}/default-intermediate-ca", qrdbsdk.PermissionCAUpdate, (*TenantHandlers).SetTenantDefaultIntermediateCA),
		tenantPermissionRoute("GET", "/{id}/ca-status", qrdbsdk.PermissionCARead, (*TenantHandlers).GetTenantCAStatus),

		// CAs of a Kubernetes cluster (row kubernetes-pki). go-qrdb names no
		// permission to delete a CA, so a deletion asks for ca:update, as a
		// revocation of an intermediate CA does.
		tenantPermissionRoute("POST", "/{id}/kubernetes/clusters", qrdbsdk.PermissionCACreate, (*TenantHandlers).CreateTenantKubernetesClusterCAs),
		tenantPermissionRoute("GET", "/{id}/kubernetes/clusters/{cluster}", qrdbsdk.PermissionCARead, (*TenantHandlers).GetTenantKubernetesClusterCAs),
		tenantPermissionRoute("DELETE", "/{id}/kubernetes/clusters/{cluster}", qrdbsdk.PermissionCAUpdate, (*TenantHandlers).DeleteTenantKubernetesClusterCAs),
		tenantPermissionRoute("POST", "/{id}/kubernetes/clusters/{cluster}/rotate", qrdbsdk.PermissionCAUpdate, (*TenantHandlers).RotateTenantKubernetesClusterCAs),
		tenantPermissionRoute("POST", "/{id}/kubernetes/clusters/{cluster}/sweep", qrdbsdk.PermissionCAUpdate, (*TenantHandlers).SweepTenantKubernetesClusterCAs),

		// External Account Bindings. acme_eab:create is the "endorser"
		// authority; a deployment that needs an endorse-only principal
		// creates a qrdb role holding exactly that permission.
		tenantPermissionRoute("GET", "/{id}/eab", qrdbsdk.PermissionACMEEABList, (*TenantHandlers).ListTenantEABs),
		tenantPermissionRoute("POST", "/{id}/eab", qrdbsdk.PermissionACMEEABCreate, (*TenantHandlers).CreateTenantEAB),
		tenantPermissionRoute("GET", "/{id}/eab/{kid}", qrdbsdk.PermissionACMEEABRead, (*TenantHandlers).GetTenantEAB),
		tenantPermissionRoute("DELETE", "/{id}/eab/{kid}", qrdbsdk.PermissionACMEEABDelete, (*TenantHandlers).DeleteTenantEAB),

		// Device endorsement approval (endorse-01, #2616): an admin approves
		// the request a device shows in its QR code, or accepts a bootstrapped
		// node's EK TOFU. Gated on the endorse permission,
		// acme_endorsements:approve, which xkms registers in go-qrdb's
		// registry (pkg/apimodule endorsementPermissions); acme_eab:create
		// does not reach it.
		tenantRoute("POST", "/{id}/endorsements", auth.ResourceACMEEndorsements, auth.ActionApprove, (*TenantHandlers).ApproveTenantEndorsement),

		// Device configurations (enroll-01, #2615): an admin defines the
		// configuration a device downloads once enroll-01 matched its EK and
		// MAC, or deletes it. Gated on the configure-devices permission,
		// acme_device_configurations:configure, which xkms registers in
		// go-qrdb's registry (pkg/apimodule deviceConfigurationPermissions).
		tenantRoute("POST", "/{id}/device-configurations", auth.ResourceACMEDeviceConfigurations, auth.ActionConfigure, (*TenantHandlers).DefineTenantDeviceConfiguration),
		tenantRoute("DELETE", "/{id}/device-configurations/{configId}", auth.ResourceACMEDeviceConfigurations, auth.ActionConfigure, (*TenantHandlers).DeleteTenantDeviceConfiguration),

		// Tenant role management. go-qrdb owns the roles:* vocabulary, so
		// these gates name its constants (row #2610).
		tenantPermissionRoute("GET", "/{id}/roles", qrdbsdk.PermissionRolesList, (*TenantHandlers).ListTenantRoles),
		tenantPermissionRoute("POST", "/{id}/roles", qrdbsdk.PermissionRolesCreate, (*TenantHandlers).CreateTenantRole),
		tenantPermissionRoute("GET", "/{id}/roles/{roleID}", qrdbsdk.PermissionRolesRead, (*TenantHandlers).GetTenantRole),
		tenantPermissionRoute("PUT", "/{id}/roles/{roleID}", qrdbsdk.PermissionRolesUpdate, (*TenantHandlers).UpdateTenantRole),
		tenantPermissionRoute("DELETE", "/{id}/roles/{roleID}", qrdbsdk.PermissionRolesDelete, (*TenantHandlers).DeleteTenantRole),

		// Tenant user management. go-qrdb owns the users:* vocabulary, so
		// these gates name its constants (row #2610).
		tenantPermissionRoute("GET", "/{id}/users", qrdbsdk.PermissionUsersList, (*TenantHandlers).ListTenantUsers),
		tenantPermissionRoute("POST", "/{id}/users", qrdbsdk.PermissionUsersCreate, (*TenantHandlers).CreateTenantUser),
		tenantPermissionRoute("GET", "/{id}/users/{userID}", qrdbsdk.PermissionUsersRead, (*TenantHandlers).GetTenantUser),
		tenantPermissionRoute("PUT", "/{id}/users/{userID}", qrdbsdk.PermissionUsersUpdate, (*TenantHandlers).UpdateTenantUser),
		tenantPermissionRoute("DELETE", "/{id}/users/{userID}", qrdbsdk.PermissionUsersDelete, (*TenantHandlers).DeleteTenantUser),
	}
}

// appendRoutes appends routes to out as full-path Routes under prefix.
func appendRoutes[H any](out []Route, prefix string, routes []route[H]) []Route {
	for _, rt := range routes {
		out = append(out, Route{Method: rt.method, Path: prefix + rt.path, Permission: rt.perm, SelfPermission: rt.self})
	}
	return out
}

// mountRoutes registers routes, served by h, on a subrouter at prefix that
// runs authMiddleware first, with guard wrapping each handler.
func mountRoutes[H any](router *mux.Router, prefix string, authMiddleware AuthHandler, h H, routes []route[H], guard guardFunc) {
	sub := router.PathPrefix(prefix).Subrouter()
	if authMiddleware != nil {
		sub.Use(authMiddleware.Authenticate)
	}
	for _, rt := range routes {
		serve := rt.serve
		handler := func(w http.ResponseWriter, r *http.Request) { serve(h, w, r) }
		sub.Handle(rt.path, guard(rt.grant, handler)).Methods(rt.method)
	}
}
