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

package main

import (
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"sync/atomic"

	"github.com/gorilla/mux"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	adminserver "github.com/jeremyhahn/go-xkms/pkg/acme/api/server"
	adminweb "github.com/jeremyhahn/go-xkms/pkg/acme/web/packages/admin"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/server"
)

// ErrAdminQRDBClientRequired is returned by finalizeAdminModule when the
// embedded qrdb node has not published its SDK client
// (server.Server.QRDBClient returns nil). The ACME admin service delegates
// tenant identity, roles and users to that node, so construction is refused
// rather than publishing a surface that cannot serve them.
var ErrAdminQRDBClientRequired = errors.New("admin: qrdb client is required to build the ACME admin service")

// ErrAdminXKMSServiceRequired is returned by finalizeAdminModule when the
// server has not composed its XKMSService (server.Server.XKMSService returns
// nil). The admin plane's /admin/barrier/* routes operate the system barrier
// only through the XKMSService, whose platform-scope check refuses a
// tenant-scoped caller (go-xkms#1244); there is no other barrier handle to
// give them.
var ErrAdminXKMSServiceRequired = errors.New("admin: xkms service is required to mount the ACME admin barrier routes")

// adminUIPrefix is the admin SPA's mount prefix on the unified server.
// Deliberately distinct from the crypto-plane Module's "/ui" (WithWebUI in
// pkg/apimodule/module.go): the two SPAs are independent applications with
// independent asset bundles.
const adminUIPrefix = "/admin-ui"

// adminRoutes converts the ACME admin API's route table
// (pkg/acme/admin's Routes) into the routes apimodule.AdminModule mounts on
// the unified server, each with its own qrdb permission: qrdb's
// authentication chain refuses an anonymous caller and its RBAC decision
// refuses a caller without the route's grant before the admin router runs.
//
// The admin package binds the caller's tenant itself: its authentication
// boundary binds the caller's tenant as the context's qrdb tenant
// (pkg/acme/admin withUser), which confines every identity-plane call the
// admin service makes through the embedded client, and its service binds
// every tenant, role, user, account and certificate the request names to
// that tenant (pkg/acme/admin tenant_binding.go, go-xkms#1225).
func adminRoutes() []apimodule.AdminRoute {
	routes := admin.Routes()
	out := make([]apimodule.AdminRoute, len(routes))
	for i, rt := range routes {
		out[i] = apimodule.AdminRoute(rt)
	}
	return out
}

// adminRouterState holds the ACME admin surface's fully-assembled,
// self-authenticating http.Handler. It starts nil (every admin route answers
// 503) and is published once by finalizeAdminModule, after both server.New
// and startACMEServer have completed: the admin surface administers the
// same ACME CA and storage the ACME protocol listener uses, and delegates
// tenant identity to the same embedded qrdb node, so it cannot compose until
// both exist. AdminModule's RegisterHTTP runs during server.New itself
// (embedded qrdb node construction), long before either is ready, hence the
// same lazy-resolver pattern pkg/apimodule's ServiceResolver already uses
// for the crypto-plane module.
var adminRouterState atomic.Pointer[http.Handler]

// adminGRPCState holds the ACME AdminService gRPC implementation, published
// by finalizeAdminModule beside the admin router. Until it is stored every
// AdminService RPC on the unified listener answers Unavailable.
var adminGRPCState atomic.Pointer[adminv1.AdminServiceServer]

// newAdminModule constructs the ACME admin ServiceModule ahead of
// server.New, so it can be registered via server.WithExtraModules before the
// embedded qrdb node — and therefore the unified mTLS listener that module
// registration mounts routes on — exists. Never wired onto the ACME
// protocol listener (startACMEServer / acme.go), which binds its own
// dedicated net.Listener for public RFC 8555 traffic.
func newAdminModule() (*apimodule.AdminModule, error) {
	uiFS, err := fs.Sub(adminweb.Assets, "dist")
	if err != nil {
		return nil, &acmeInitError{Stage: "admin SPA assets", Err: err}
	}
	return apimodule.NewAdminModule(
		func() http.Handler {
			if h := adminRouterState.Load(); h != nil {
				return *h
			}
			return nil
		},
		adminRoutes(),
		apimodule.WithAdminWebUI(adminUIPrefix, uiFS, false),
		apimodule.WithAdminGRPCService(func() adminv1.AdminServiceServer {
			if s := adminGRPCState.Load(); s != nil {
				return *s
			}
			return nil
		}),
	)
}

// acmeEndorsementApprovals is the ACME server's endorsement approval store
// as the admin tenant handlers take it: nil when ACME is disabled or keeps
// no store, never an interface holding a nil pointer.
func acmeEndorsementApprovals(acme *acmeServer) admin.EndorsementApprovalStore {
	store := acme.EndorsementApprovals()
	if store == nil {
		return nil
	}
	return store
}

// newTenantHandlers returns the admin tenant handlers over service. The
// endorsement approvals they take go into the ACME server's approval store and
// audit trail; with ACME disabled they have neither.
func newTenantHandlers(service admin.TenantService, acme *acmeServer, logger *slog.Logger) *admin.TenantHandlers {
	handlers := admin.NewTenantHandlers(service, logger)
	if store := acmeEndorsementApprovals(acme); store != nil {
		handlers.WithEndorsementApprovals(store)
	}
	if trail := acme.AuditLogger(); trail != nil {
		handlers.WithAuditLogger(trail)
	}
	return handlers
}

// finalizeAdminModule builds the ACME admin surface's service, HTTP
// handlers and mTLS authentication, then publishes the resulting router so the AdminModule registered in newAdminModule
// starts serving it. Call once, after both srv (server.New) and acme
// (startACMEServer) have succeeded: the admin service administers the same
// TCG CA and ACME storage factory the ACME listener uses (acme.CA(),
// acme.StorageFactory()) and delegates tenant identity, roles, and users to
// the same embedded qrdb node (srv.TenantService(), srv.QRDBClient()).
//
// A nil acme (ACME disabled) is not an error here: the admin surface's CA-
// and storage-backed routes answer a typed "not configured" response
// (pkg/acme/admin's ErrCANotConfigured / ErrStorageNotConfigured, go-xkms#1075)
// instead of failing to mount. A nil qrdb client is a different case and IS
// an error: see ErrAdminQRDBClientRequired.
//
// The admin tenant handlers put device endorsement approvals into the ACME
// server's approval store (acme.EndorsementApprovals()), the one endorse-01
// finalize takes them from (go-xkms#2616).
func finalizeAdminModule(srv *server.Server, acme *acmeServer, logger *slog.Logger) error {
	qrdbClient := srv.QRDBClient()
	if qrdbClient == nil {
		return &acmeInitError{
			Stage:    "resolve qrdb client for admin authorization",
			Sentinel: ErrAdminQRDBClientRequired,
		}
	}

	adminSvc, err := admin.NewTenantAwareAdminService(
		acme.CA(),
		acme.StorageFactory(),
		qrdbClient,
		logger,
		Version,
		// The ACME listener signs with no tenant KMS (its RestService has
		// none), so the admin service resolves tenant issuers as it does.
		nil,
	)
	if err != nil {
		return &acmeInitError{Stage: "construct tenant-aware admin service", Err: err}
	}
	adminSvc.SetTenantService(srv.TenantService())
	adminSvc.SetTenantDAO(acme.Tenants())
	adminSvc.SetClusterTrustDomain(srv.TrustDomain())
	// Tenant CA keys are made in, and loaded from, the server's one tenant
	// CA key service: the instance ACME and XKMSService sign with.
	adminSvc.SetTenantCAKeys(srv.TenantCAKeys())
	// A tenant's endorse-01 evidence waiver has a permission of its own and
	// is recorded in the ACME server's audit trail (go-xkms#2819).
	gate := admin.NewPermissionGate(auth.NewAuthorizer(qrdbClient.RBAC()), logger)
	adminSvc.SetEvidenceWaiverControl(gate, acme.AuditLogger())

	// The core /api/v1/tenants routes own the tenant lifecycle; the admin
	// service keeps each tenant's CA record beside it (go-xkms#794).
	xkmsService := srv.XKMSService()
	if xkmsService == nil {
		return &acmeInitError{
			Stage:    "resolve xkms service for the tenant records",
			Sentinel: ErrAdminXKMSServiceRequired,
		}
	}
	xkmsService.SetTenantRecords(adminSvc)
	// A tenant's inspection authority signs under the crypto policies every
	// other issuer signs under.
	adminSvc.SetIssuerSignaturePolicy(xkmsService.PermitIssuerSignature)
	adminSvc.SetFirstAdminBinder(xkmsService.FirstAdminBinder)
	// The CA issues a Kubernetes certificate only under a cluster CA the
	// tenant's own record holds active.
	adminSvc.ServeKubernetesIssuers(acme.CA())

	handlers := admin.NewHandlers(adminSvc, logger)
	tenantHandlers := newTenantHandlers(adminSvc, acme, logger)

	// The client certificate is resolved to its qrdb user through the same
	// SPKI-thumbprint store the crypto plane's mTLS authenticator uses, so the
	// identity the handlers bind their tenant checks to carries the user's
	// tenant and qrdb role IDs (go-xkms#1069). The certificate's tenant is
	// read under the deployment's own trust domain, and its thumbprint is
	// looked up in that tenant only, so a tenant user authenticates in its
	// own tenant (go-xkms#1240).
	mtlsConfig := &auth.MTLSConfig{UserStore: srv.QRDBUserStore(), TrustDomain: srv.TrustDomain()}
	authHandler := admin.NewMTLSAuthHandler(auth.NewMTLSAuthenticator(mtlsConfig), srv.TrustDomain())

	// The unified server authorizes every route against its own permission
	// before this router runs (apimodule.AdminModule mounts adminRoutes), so
	// the routes are registered without a second, per-route gate. The tenant
	// lifecycle routes, gated by the tenant they reach, are mounted there
	// identity-gated and authorized here by gate.
	router := mux.NewRouter()
	handlers.RegisterAuthorizedRoutes(router, authHandler, gate)
	tenantHandlers.RegisterAuthorizedRoutes(router, authHandler, gate)

	var h http.Handler = router
	adminRouterState.Store(&h)

	// The same admin service backs trustedca.admin.v1.AdminService on the
	// unified listener's gRPC transport. Authentication and RBAC there are
	// qrdb's chain, each RPC authorized by its qrdb.v1.permission option,
	// so only the service implementation is taken from the ACME API server.
	// That chain grants ListTenants on tenants:list alone; the service
	// checks the system-tenant caller's tenants:list:cross through gate, on
	// gRPC and on the MCP tools that dispatch to it.
	grpcSvc := adminserver.NewAdminServiceServer(adminSvc, adminSvc, logger,
		adminserver.WithPermissionGate(gate))
	adminGRPCState.Store(&grpcSvc)

	logger.Info("ACME admin surface mounted on the unified mTLS listener",
		slog.Int("routes", len(admin.Routes())),
		slog.String("ui_prefix", adminUIPrefix))
	return nil
}
