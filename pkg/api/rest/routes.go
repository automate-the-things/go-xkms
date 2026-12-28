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

package rest

import (
	"net/http"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// RouteAuth classifies how a route is authenticated and authorized.
type RouteAuth int

const (
	// RouteAuthPublic serves without authentication.
	RouteAuthPublic RouteAuth = iota
	// RouteAuthSession requires an authenticated identity but no specific
	// RBAC permission.
	RouteAuthSession
	// RouteAuthPermission requires an authenticated identity holding the
	// route's Resource:Action permission when RBAC is enabled.
	RouteAuthPermission
	// RouteAuthTenant requires an authenticated identity holding the
	// permission the route's TenantReach selects: Resource:Action within the
	// caller's own tenant, CrossPermission beyond it. It is checked by the
	// TenantGate whether or not RBAC is enabled for the other routes.
	RouteAuthTenant
)

// TenantReach says which tenants a RouteAuthTenant route reaches, and so
// which permission its caller needs.
type TenantReach int

const (
	// TenantReachCross reaches beyond any one tenant (creating a tenant):
	// the caller always needs CrossPermission.
	TenantReachCross TenantReach = iota
	// TenantReachList reaches the tenant collection: a caller confined to
	// its own tenant needs Resource:Action, a cross-tenant caller
	// CrossPermission.
	TenantReachList
	// TenantReachTarget reaches the tenant the {tenantID} path parameter
	// names: the caller's own tenant needs Resource:Action, any other
	// CrossPermission.
	TenantReachTarget
)

// RouteGroup names the middleware profile a route is served under. The
// profiles mirror the historical registration groups in setupRouter.
type RouteGroup int

const (
	// GroupRoot routes carry no group middleware (health, discovery,
	// trust bootstrap).
	GroupRoot RouteGroup = iota
	// GroupAPIv1 routes carry authentication + tenant enforcement.
	GroupAPIv1
	// GroupAuthSession routes sit behind the login rate limiter; the
	// exchange endpoints are unauthenticated (they ARE the
	// authentication), the introspection endpoints require a session.
	GroupAuthSession
	// GroupWebAuthn routes sit behind the login rate limiter. The
	// ceremonies are unauthenticated (WebAuthn is the auth mechanism);
	// adding a passkey to an existing account requires a session.
	GroupWebAuthn
	// GroupUsers routes carry authentication only (no tenant middleware):
	// the user plane is identity-scoped, not tenant-scoped.
	GroupUsers
	// GroupSSH routes carry authentication + tenant enforcement; each
	// route additionally gates on its own ssh:* permission.
	GroupSSH
	// GroupInvite routes sit behind the login rate limiter, like
	// GroupWebAuthn: every route is unauthenticated by design (a
	// newly-provisioned account holds no credential yet to authenticate a
	// request with) and is authorized instead by possession of a
	// single-use invitation token (go-xkms#1294 part B).
	GroupInvite
)

// RouteSpec describes one REST route: the wire surface, its authorization
// contract, and how to bind its handler to a constructed *Server. This
// table is the single source of truth for the xkms REST surface — it is
// consumed by the legacy in-process server (setupRouter) and by the
// unified-API-server ServiceModule (pkg/apimodule), so a route exists on
// both paths, with the same permission, by construction.
type RouteSpec struct {
	Method  string
	Pattern string // full path, including any /api/v1 or /xkms/v1 prefix
	Group   RouteGroup
	Auth    RouteAuth

	// Resource and Action carry the RBAC permission for
	// RouteAuthPermission routes (pkg/auth vocabulary).
	Resource string
	Action   string

	// Reach and CrossPermission complete the permission of a
	// RouteAuthTenant route (TenantGate).
	Reach           TenantReach
	CrossPermission qrdbsdk.Permission

	// MaxBodyBytes bounds the request body; zero selects
	// DefaultMaxBodyBytes. Only routes that carry caller data set it
	// (BulkMaxBodyBytes); both mounts enforce it via BodyLimitMiddleware.
	MaxBodyBytes int64

	// Enabled reports whether the route's backing subsystem is configured
	// on s; nil means always enabled. The legacy server skips disabled
	// routes; the module registers the full surface and answers 501 for
	// routes whose subsystem is absent at request time.
	Enabled func(s *Server) bool

	// Handler binds the route's handler on a constructed server.
	Handler func(s *Server) http.HandlerFunc
}

// hostRoutePatterns are the routes a qrdb host's REST server serves itself,
// so a module never registers them: /health, its node health, and
// /v1/ca/bootstrap, first-contact trust, which it serves from the bundle the
// host supplies (qrdbserver.WithBootstrapCABundle -- xkmsd passes its CA
// bundle).
var hostRoutePatterns = map[string]bool{
	"/health":          true,
	"/v1/ca/bootstrap": true,
}

// IsHostRoute reports whether spec is a route the qrdb host serves itself
// when xkms runs as its ServiceModule (a route has exactly one owner; a
// second registration panics at boot). Every method of the path goes with
// it -- HEAD /health too -- so no two methods answer from different
// handlers. The standalone xkms REST server still serves them.
func IsHostRoute(spec RouteSpec) bool {
	return hostRoutePatterns[spec.Pattern]
}

// Routes returns the full REST route table. Order is stable and grouped by
// capability; the table is data, so tests can assert the exact surface.
func Routes() []RouteSpec {
	specs := []RouteSpec{
		// --- Root: health + discovery + trust bootstrap (public) ---
		{Method: "GET", Pattern: "/health", Group: GroupRoot, Auth: RouteAuthPublic, Handler: func(s *Server) http.HandlerFunc { return s.handlers.HealthHandler }},
		{Method: "HEAD", Pattern: "/health", Group: GroupRoot, Auth: RouteAuthPublic, Handler: func(s *Server) http.HandlerFunc { return s.handlers.HealthHandler }},
		{Method: "GET", Pattern: "/health/live", Group: GroupRoot, Auth: RouteAuthPublic, Handler: func(s *Server) http.HandlerFunc { return s.handlers.LivenessHandler }},
		{Method: "GET", Pattern: "/health/ready", Group: GroupRoot, Auth: RouteAuthPublic, Handler: func(s *Server) http.HandlerFunc { return s.handlers.ReadinessHandler }},
		{Method: "GET", Pattern: "/health/startup", Group: GroupRoot, Auth: RouteAuthPublic, Handler: func(s *Server) http.HandlerFunc { return s.handlers.StartupHandler }},
		{Method: "GET", Pattern: "/api/v1/algorithms", Group: GroupRoot, Auth: RouteAuthPublic, Handler: func(s *Server) http.HandlerFunc { return s.optionalIdentity(s.handlers.AlgorithmsHandler) }},
		{Method: "GET", Pattern: "/api/v1/capabilities", Group: GroupRoot, Auth: RouteAuthPublic, Handler: func(s *Server) http.HandlerFunc { return s.handleCapabilities }},
		{Method: "GET", Pattern: "/v1/ca/bootstrap", Group: GroupRoot, Auth: RouteAuthPublic, Handler: func(s *Server) http.HandlerFunc { return s.handlers.GetCABundleHandler }},
	}

	// apiv1 appends a permission-gated /api/v1 route.
	perm := func(method, pattern, resource, action string, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1" + pattern, Group: GroupAPIv1, Auth: RouteAuthPermission, Resource: resource, Action: action, Handler: h})
	}
	// permQRDB appends a permission-gated /api/v1 route whose permission is
	// a go-qrdb qrdbsdk.Permission* constant, so the name is go-qrdb's own
	// (row #2610).
	permQRDB := func(method, pattern string, p qrdbsdk.Permission, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1" + pattern, Group: GroupAPIv1, Auth: RouteAuthPermission, Resource: qrdbsdk.PermissionResource(p), Action: qrdbsdk.PermissionAction(p), Handler: h})
	}
	// permQRDBIf is permQRDB with an enable guard.
	permQRDBIf := func(method, pattern string, p qrdbsdk.Permission, enabled func(*Server) bool, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1" + pattern, Group: GroupAPIv1, Auth: RouteAuthPermission, Resource: qrdbsdk.PermissionResource(p), Action: qrdbsdk.PermissionAction(p), Enabled: enabled, Handler: h})
	}
	// session appends an authenticated-session /api/v1 route.
	session := func(method, pattern string, enabled func(*Server) bool, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1" + pattern, Group: GroupAPIv1, Auth: RouteAuthSession, Enabled: enabled, Handler: h})
	}
	// permQRDBBulk appends a /api/v1 data-plane route gated on one whole
	// go-qrdb permission whose body carries caller data and so gets
	// BulkMaxBodyBytes.
	permQRDBBulk := func(method, pattern string, p qrdbsdk.Permission, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1" + pattern, Group: GroupAPIv1, Auth: RouteAuthPermission, Resource: qrdbsdk.PermissionResource(p), Action: qrdbsdk.PermissionAction(p), MaxBodyBytes: BulkMaxBodyBytes, Handler: h})
	}
	// permIf appends a permission-gated /api/v1 route with an enable guard.
	permIf := func(method, pattern, resource, action string, enabled func(*Server) bool, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1" + pattern, Group: GroupAPIv1, Auth: RouteAuthPermission, Resource: resource, Action: action, Enabled: enabled, Handler: h})
	}
	// permBulkIf is permIf for an optional route whose body carries caller
	// data, so it gets BulkMaxBodyBytes.
	permBulkIf := func(method, pattern, resource, action string, enabled func(*Server) bool, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1" + pattern, Group: GroupAPIv1, Auth: RouteAuthPermission, Resource: resource, Action: action, Enabled: enabled, MaxBodyBytes: BulkMaxBodyBytes, Handler: h})
	}

	// --- Backends ---
	perm("GET", "/backends", auth.ResourceBackends, auth.ActionList, func(s *Server) http.HandlerFunc { return s.handlers.ListBackendsHandler })
	perm("GET", "/backends/{id}", auth.ResourceBackends, auth.ActionRead, func(s *Server) http.HandlerFunc { return s.handlers.GetBackendHandler })

	// --- Keys + crypto operations ---
	permQRDB("POST", "/keys", qrdbsdk.PermissionKeysCreate, func(s *Server) http.HandlerFunc { return s.handlers.GenerateKeyHandler })
	permQRDB("GET", "/keys", qrdbsdk.PermissionKeysList, func(s *Server) http.HandlerFunc { return s.handlers.ListKeysHandler })
	permQRDB("GET", "/keys/{id}", qrdbsdk.PermissionKeysGet, func(s *Server) http.HandlerFunc { return s.handlers.GetKeyHandler })
	permQRDB("DELETE", "/keys/{id}", qrdbsdk.PermissionKeysDelete, func(s *Server) http.HandlerFunc { return s.handlers.DeleteKeyHandler })
	permQRDBBulk("POST", "/keys/{id}/sign", qrdbsdk.PermissionKeysSign, func(s *Server) http.HandlerFunc { return s.handlers.SignHandler })
	permQRDBBulk("POST", "/keys/{id}/verify", qrdbsdk.PermissionKeysVerify, func(s *Server) http.HandlerFunc { return s.handlers.VerifyHandler })
	permQRDB("POST", "/keys/{id}/rotate", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.RotateKeyHandler })
	// OTA image-signing keys, one per trusted-firmware board: the key
	// operations under the board's key ID, so the key permissions apply.
	permQRDB("POST", "/ota-image-keys/{board}", qrdbsdk.PermissionKeysCreate, func(s *Server) http.HandlerFunc { return s.handlers.CreateOTAImageKeyHandler })
	permQRDB("POST", "/ota-image-keys/{board}/rotate", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.RotateOTAImageKeyHandler })
	permQRDB("GET", "/ota-image-keys/{board}/public-key", qrdbsdk.PermissionKeysGet, func(s *Server) http.HandlerFunc { return s.handlers.ExportOTAImagePublicKeyHandler })
	permQRDBBulk("POST", "/ota-image-keys/{board}/sign", qrdbsdk.PermissionKeysSign, func(s *Server) http.HandlerFunc { return s.handlers.SignOTAImageHandler })
	// Paired devices (device-registry) in the caller's tenant: the device:*
	// family, which go-qrdb grants to the tenant Admin and Owner roles.
	perm("POST", "/devices", auth.ResourceDevice, auth.ActionPair, func(s *Server) http.HandlerFunc { return s.handlers.PairDeviceHandler })
	perm("POST", "/devices/{id}/revoke", auth.ResourceDevice, auth.ActionRevoke, func(s *Server) http.HandlerFunc { return s.handlers.RevokeDeviceHandler })
	perm("POST", "/devices/{id}/share", auth.ResourceDevice, auth.ActionShare, func(s *Server) http.HandlerFunc { return s.handlers.ShareDeviceHandler })
	perm("POST", "/devices/{id}/unshare", auth.ResourceDevice, auth.ActionShare, func(s *Server) http.HandlerFunc { return s.handlers.UnshareDeviceHandler })
	perm("GET", "/devices", auth.ResourceDevice, auth.ActionSync, func(s *Server) http.HandlerFunc { return s.handlers.SyncDevicesHandler })
	// Key versions: listing reads like listing keys; enabling and disabling
	// versions is rotation lifecycle management; retiring destroys a
	// version's key material, as deleting a key does.
	permQRDB("GET", "/keys/{id}/versions", qrdbsdk.PermissionKeysList, func(s *Server) http.HandlerFunc { return s.handlers.ListKeyVersionsHandler })
	permQRDB("POST", "/keys/{id}/versions/enable-all", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.EnableAllKeyVersionsHandler })
	permQRDB("POST", "/keys/{id}/versions/disable-all", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.DisableAllKeyVersionsHandler })
	permQRDB("POST", "/keys/{id}/versions/{version}/enable", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.EnableKeyVersionHandler })
	permQRDB("POST", "/keys/{id}/versions/{version}/disable", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.DisableKeyVersionHandler })
	permQRDB("POST", "/keys/{id}/versions/{version}/retire", qrdbsdk.PermissionKeysDelete, func(s *Server) http.HandlerFunc { return s.handlers.RetireKeyVersionHandler })
	permQRDB("POST", "/keys/rotate-all", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.RotateScopeKeysHandler })
	permQRDBBulk("POST", "/keys/{id}/encrypt", qrdbsdk.PermissionKeysEncrypt, func(s *Server) http.HandlerFunc { return s.handlers.EncryptHandler })
	permQRDBBulk("POST", "/keys/{id}/decrypt", qrdbsdk.PermissionKeysDecrypt, func(s *Server) http.HandlerFunc { return s.handlers.DecryptHandler })
	permQRDB("POST", "/keys/rewrap", qrdbsdk.PermissionKeysDecrypt, func(s *Server) http.HandlerFunc { return s.handlers.RewrapHandler })
	permQRDBBulk("POST", "/keys/{id}/encrypt-batch", qrdbsdk.PermissionKeysEncrypt, func(s *Server) http.HandlerFunc { return s.handlers.EncryptBatchHandler })
	permQRDBBulk("POST", "/keys/{id}/decrypt-batch", qrdbsdk.PermissionKeysDecrypt, func(s *Server) http.HandlerFunc { return s.handlers.DecryptBatchHandler })
	permQRDB("POST", "/keys/{id}/data-key", qrdbsdk.PermissionKeysEncrypt, func(s *Server) http.HandlerFunc { return s.handlers.GenerateDataKeyHandler })
	permQRDB("POST", "/keys/{id}/wrapped-data-key", qrdbsdk.PermissionKeysEncrypt, func(s *Server) http.HandlerFunc { return s.handlers.GenerateWrappedDataKeyHandler })
	permQRDBBulk("POST", "/keys/{id}/hmac", qrdbsdk.PermissionKeysSign, func(s *Server) http.HandlerFunc { return s.handlers.GenerateHMACHandler })
	permQRDBBulk("POST", "/keys/{id}/hmac/verify", qrdbsdk.PermissionKeysVerify, func(s *Server) http.HandlerFunc { return s.handlers.VerifyHMACHandler })
	permQRDB("POST", "/random", qrdbsdk.PermissionKeysVerify, func(s *Server) http.HandlerFunc { return s.handlers.GenerateRandomHandler })
	permQRDBBulk("POST", "/hash", qrdbsdk.PermissionKeysVerify, func(s *Server) http.HandlerFunc { return s.handlers.HashHandler })
	// go-xkms#1681: key management. Reads are keys:get, removals keys:delete,
	// changes keys:rotate; backend probes are backends:read.
	permQRDB("GET", "/keys/{id}/public-key", qrdbsdk.PermissionKeysGet, func(s *Server) http.HandlerFunc { return s.handlers.GetPublicKeyHandler })
	permQRDB("POST", "/keys/{id}/revoke", qrdbsdk.PermissionKeysDelete, func(s *Server) http.HandlerFunc { return s.handlers.RevokeKeyHandler })
	permQRDB("POST", "/keys/{id}/status", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.UpdateKeyStatusHandler })
	permQRDB("POST", "/keys/{id}/deletion", qrdbsdk.PermissionKeysDelete, func(s *Server) http.HandlerFunc { return s.handlers.ScheduleKeyDeletionHandler })
	permQRDB("DELETE", "/keys/{id}/deletion", qrdbsdk.PermissionKeysDelete, func(s *Server) http.HandlerFunc { return s.handlers.CancelKeyDeletionHandler })
	permQRDB("GET", "/keys/{id}/metadata", qrdbsdk.PermissionKeysGet, func(s *Server) http.HandlerFunc { return s.handlers.GetKeyMetadataHandler })
	permQRDB("PUT", "/keys/{id}/metadata", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.UpdateKeyMetadataHandler })
	permQRDB("PUT", "/keys/{id}/policy", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.SetKeyPolicyHandler })
	permQRDB("GET", "/keys/{id}/policy", qrdbsdk.PermissionKeysGet, func(s *Server) http.HandlerFunc { return s.handlers.GetKeyPolicyHandler })
	permQRDB("DELETE", "/keys/{id}/policy", qrdbsdk.PermissionKeysDelete, func(s *Server) http.HandlerFunc { return s.handlers.DeleteKeyPolicyHandler })
	permQRDB("PUT", "/keys/{id}/rotation-policy", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.SetKeyRotationPolicyHandler })
	permQRDB("GET", "/keys/{id}/rotation-policy", qrdbsdk.PermissionKeysGet, func(s *Server) http.HandlerFunc { return s.handlers.GetKeyRotationPolicyHandler })
	permQRDB("DELETE", "/keys/{id}/rotation-policy", qrdbsdk.PermissionKeysDelete, func(s *Server) http.HandlerFunc { return s.handlers.DeleteKeyRotationPolicyHandler })
	permQRDB("PUT", "/keys/{id}/safety", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.SetKeySafetyHandler })
	permQRDB("DELETE", "/keys/{id}/safety", qrdbsdk.PermissionKeysRotate, func(s *Server) http.HandlerFunc { return s.handlers.ClearKeySafetyHandler })
	permQRDB("GET", "/safety/check", qrdbsdk.PermissionKeysGet, func(s *Server) http.HandlerFunc { return s.handlers.SafetyCheckHandler })
	permQRDB("GET", "/safety/report", qrdbsdk.PermissionKeysGet, func(s *Server) http.HandlerFunc { return s.handlers.SafetyReportHandler })
	permQRDB("GET", "/backend/algorithms", qrdbsdk.PermissionKeysList, func(s *Server) http.HandlerFunc { return s.handlers.GetSupportedAlgorithmsHandler })
	perm("GET", "/backend/status", auth.ResourceBackends, auth.ActionRead, func(s *Server) http.HandlerFunc { return s.handlers.BackendStatusHandler })
	perm("POST", "/backend/test", auth.ResourceBackends, auth.ActionRead, func(s *Server) http.HandlerFunc { return s.handlers.BackendTestHandler })
	permQRDB("POST", "/keys/{id}/encrypt-asym", qrdbsdk.PermissionKeysEncrypt, func(s *Server) http.HandlerFunc { return s.handlers.EncryptAsymHandler })
	permQRDB("POST", "/keys/import-params", qrdbsdk.PermissionKeysImport, func(s *Server) http.HandlerFunc { return s.handlers.GetImportParametersHandler })
	// go-xkms#1232: these two carried keys:encrypt/keys:decrypt, even
	// though WrapKeyHandler and UnwrapKeyHandler invoke the identical
	// operation pkg/api/grpc/service.go's WrapKey/UnwrapKey RPCs and
	// pkg/api/mcp's xkms.wrapKey/xkms.unwrapKey gate with
	// keys:wrap/keys:unwrap — the same pair the by-id variants below
	// already use. Corrected so the capability requires the same permission
	// on every transport.
	permQRDB("POST", "/keys/wrap", qrdbsdk.PermissionKeysWrap, func(s *Server) http.HandlerFunc { return s.handlers.WrapKeyHandler })
	permQRDB("POST", "/keys/unwrap", qrdbsdk.PermissionKeysUnwrap, func(s *Server) http.HandlerFunc { return s.handlers.UnwrapKeyHandler })
	permQRDB("POST", "/keys/import", qrdbsdk.PermissionKeysImport, func(s *Server) http.HandlerFunc { return s.handlers.ImportKeyHandler })
	permQRDB("POST", "/keys/{id}/export", qrdbsdk.PermissionKeysExport, func(s *Server) http.HandlerFunc { return s.handlers.ExportKeyHandler })
	permQRDB("POST", "/keys/copy", qrdbsdk.PermissionKeysCreate, func(s *Server) http.HandlerFunc { return s.handlers.CopyKeyHandler })
	// Hardware-capability key operations. qrdbsdk.PermissionKeysDerive/
	// PermissionKeysWrap/PermissionKeysUnwrap are the canonical go-qrdb
	// keys:derive / keys:wrap / keys:unwrap permissions, matching pkg/api/grpc/service.go's authorize calls.
	permQRDB("POST", "/attest", qrdbsdk.PermissionKeysGet, func(s *Server) http.HandlerFunc { return s.handlers.AttestKeyHandler })
	permQRDB("POST", "/keys/derive-ecdh", qrdbsdk.PermissionKeysDerive, func(s *Server) http.HandlerFunc { return s.handlers.DeriveKeyECDHHandler })
	permQRDB("POST", "/keys/{id}/export-material", qrdbsdk.PermissionKeysExport, func(s *Server) http.HandlerFunc { return s.handlers.ExportKeyMaterialHandler })
	permQRDB("POST", "/keys/wrap-by-id", qrdbsdk.PermissionKeysWrap, func(s *Server) http.HandlerFunc { return s.handlers.WrapKeyByIDHandler })
	permQRDB("POST", "/keys/unwrap-by-id", qrdbsdk.PermissionKeysUnwrap, func(s *Server) http.HandlerFunc { return s.handlers.UnwrapKeyByIDHandler })

	// --- Certificates + TLS ---
	permQRDB("POST", "/certs", qrdbsdk.PermissionCertsEnroll, func(s *Server) http.HandlerFunc { return s.handlers.SaveCertHandler })
	permQRDB("GET", "/certs", qrdbsdk.PermissionCertsList, func(s *Server) http.HandlerFunc { return s.handlers.ListCertsHandler })
	permQRDB("GET", "/certs/{id}", qrdbsdk.PermissionCertsRead, func(s *Server) http.HandlerFunc { return s.handlers.GetCertHandler })
	permQRDB("DELETE", "/certs/{id}", qrdbsdk.PermissionCertsRevoke, func(s *Server) http.HandlerFunc { return s.handlers.DeleteCertHandler })
	permQRDB("HEAD", "/certs/{id}", qrdbsdk.PermissionCertsRead, func(s *Server) http.HandlerFunc { return s.handlers.CertExistsHandler })
	permQRDB("POST", "/certs/{id}/chain", qrdbsdk.PermissionCertsEnroll, func(s *Server) http.HandlerFunc { return s.handlers.SaveCertChainHandler })
	permQRDB("GET", "/certs/{id}/chain", qrdbsdk.PermissionCertsRead, func(s *Server) http.HandlerFunc { return s.handlers.GetCertChainHandler })
	permQRDB("GET", "/tls/{id}", qrdbsdk.PermissionCertsRead, func(s *Server) http.HandlerFunc { return s.handlers.GetTLSCertificateHandler })

	// --- Sealing (hardware-backed data protection) ---
	permQRDBBulk("POST", "/seal", qrdbsdk.PermissionKeysEncrypt, func(s *Server) http.HandlerFunc { return s.handlers.SealHandler })
	permQRDBBulk("POST", "/unseal", qrdbsdk.PermissionKeysDecrypt, func(s *Server) http.HandlerFunc { return s.handlers.UnsealHandler })
	permQRDB("GET", "/seal/capability", qrdbsdk.PermissionKeysGet, func(s *Server) http.HandlerFunc { return s.handlers.CanSealHandler })

	// --- FROST threshold signatures. Threshold key material carries the
	// keys:* permission of its single-key equivalent; the signing rounds
	// take keys:sign exactly as QUIC and MCP gate them. ---
	permQRDB("POST", "/frost/keys", qrdbsdk.PermissionKeysCreate, func(s *Server) http.HandlerFunc { return s.handlers.FrostGenerateKeyHandler })
	permQRDB("POST", "/frost/keys/import", qrdbsdk.PermissionKeysImport, func(s *Server) http.HandlerFunc { return s.handlers.FrostImportKeyHandler })
	permQRDB("GET", "/frost/keys", qrdbsdk.PermissionKeysList, func(s *Server) http.HandlerFunc { return s.handlers.FrostListKeysHandler })
	permQRDB("GET", "/frost/keys/{id}", qrdbsdk.PermissionKeysGet, func(s *Server) http.HandlerFunc { return s.handlers.FrostGetKeyHandler })
	permQRDB("DELETE", "/frost/keys/{id}", qrdbsdk.PermissionKeysDelete, func(s *Server) http.HandlerFunc { return s.handlers.FrostDeleteKeyHandler })
	permQRDB("POST", "/frost/keys/{id}/nonces", qrdbsdk.PermissionKeysSign, func(s *Server) http.HandlerFunc { return s.handlers.FrostGenerateNoncesHandler })
	permQRDB("POST", "/frost/keys/{id}/sign", qrdbsdk.PermissionKeysSign, func(s *Server) http.HandlerFunc { return s.handlers.FrostSignRoundHandler })
	permQRDB("POST", "/frost/aggregate", qrdbsdk.PermissionKeysSign, func(s *Server) http.HandlerFunc { return s.handlers.FrostAggregateHandler })
	permQRDB("POST", "/frost/verify", qrdbsdk.PermissionKeysVerify, func(s *Server) http.HandlerFunc { return s.handlers.FrostVerifyHandler })

	// --- Trust bootstrap listener (go-xkms#632): the listener's own public
	// keys, admin-read-only. Distinct from /v1/ca/bootstrap above, which is
	// the public CA-bundle fetch endpoint. ---
	hasBootstrapHandlers := func(s *Server) bool { return s.bootstrapHandlers != nil }
	permIf("GET", "/bootstrap/keys", auth.ResourceBootstrap, auth.ActionRead, hasBootstrapHandlers, func(s *Server) http.HandlerFunc { return s.bootstrapHandlers.ShowKeysHandler })

	// --- PIN management. Every route carries exactly the pin:* pair
	// pkg/api/grpc/service_pin.go authorizes (and the proto's
	// qrdb.v1.permission option declares) for the same operation: setting,
	// changing, or resetting a PIN's lockout is pin:write; verifying a PIN
	// or reading the lockout counters is pin:read. An authenticated session
	// alone never reaches the token's PIN surface (go-xkms#780). ---
	permQRDB("POST", "/pin/so/set", qrdbsdk.PermissionPINWrite, func(s *Server) http.HandlerFunc { return s.handlers.SetSOPINHandler })
	permQRDB("POST", "/pin/user/set", qrdbsdk.PermissionPINWrite, func(s *Server) http.HandlerFunc { return s.handlers.SetUserPINHandler })
	permQRDB("POST", "/pin/so/change", qrdbsdk.PermissionPINWrite, func(s *Server) http.HandlerFunc { return s.handlers.ChangeSOPINHandler })
	permQRDB("POST", "/pin/user/change", qrdbsdk.PermissionPINWrite, func(s *Server) http.HandlerFunc { return s.handlers.ChangeUserPINHandler })
	permQRDB("POST", "/pin/so/verify", qrdbsdk.PermissionPINRead, func(s *Server) http.HandlerFunc { return s.handlers.VerifySOPINHandler })
	permQRDB("POST", "/pin/user/verify", qrdbsdk.PermissionPINRead, func(s *Server) http.HandlerFunc { return s.handlers.VerifyUserPINHandler })
	permQRDB("GET", "/pin/lockout", qrdbsdk.PermissionPINRead, func(s *Server) http.HandlerFunc { return s.handlers.GetLockoutStatusHandler })
	permQRDB("POST", "/pin/lockout/reset", qrdbsdk.PermissionPINWrite, func(s *Server) http.HandlerFunc { return s.handlers.ResetLockoutHandler })

	// --- PIV. The piv:* pairs of pkg/api/grpc/service_piv.go and the MCP
	// xkms.*PIV* methods: reads are piv:read, certificate and key
	// provisioning piv:write, deletion piv:delete, and CSR generation —
	// a signature by a slot key that never leaves the card — piv:use. ---
	permQRDB("GET", "/piv/slots", qrdbsdk.PermissionPIVRead, func(s *Server) http.HandlerFunc { return s.handlers.ListPIVSlotsHandler })
	permQRDB("GET", "/piv/slots/{slot}/certificate", qrdbsdk.PermissionPIVRead, func(s *Server) http.HandlerFunc { return s.handlers.GetPIVCertificateHandler })
	permQRDB("POST", "/piv/slots/{slot}/certificate", qrdbsdk.PermissionPIVWrite, func(s *Server) http.HandlerFunc { return s.handlers.StorePIVCertificateHandler })
	permQRDB("DELETE", "/piv/slots/{slot}/certificate", qrdbsdk.PermissionPIVDelete, func(s *Server) http.HandlerFunc { return s.handlers.DeletePIVCertificateHandler })
	permQRDB("POST", "/piv/slots/{slot}/generate", qrdbsdk.PermissionPIVWrite, func(s *Server) http.HandlerFunc { return s.handlers.GeneratePIVKeyHandler })
	permQRDB("POST", "/piv/slots/{slot}/import", qrdbsdk.PermissionPIVWrite, func(s *Server) http.HandlerFunc { return s.handlers.ImportPIVCertificateHandler })
	permQRDB("GET", "/piv/slots/{slot}/export", qrdbsdk.PermissionPIVRead, func(s *Server) http.HandlerFunc { return s.handlers.ExportPIVCertificateHandler })
	permQRDB("POST", "/piv/slots/{slot}/csr", qrdbsdk.PermissionPIVUse, func(s *Server) http.HandlerFunc { return s.handlers.GeneratePIVCSRHandler })

	// --- CA. When the full CA subsystem is absent the legacy bundle
	// endpoint serves bootstrap alone; both variants of GET /ca/bundle carry
	// the same pair, because the unified-server module registers a
	// multi-variant route once under its first variant's permission. The
	// certs:* pairs are pkg/api/grpc/service_ca*.go's and the MCP xkms.ca.*
	// methods'. Unauthenticated first-contact trust stays on the public
	// /v1/ca/bootstrap route. GET /ca/crl has no counterpart on any other
	// transport (go-xkms#275), so it has no canonical pair to adopt and stays
	// session-authenticated until one is defined. ---
	hasCA := func(s *Server) bool { return s.caHandlers != nil }
	noCA := func(s *Server) bool { return s.caHandlers == nil }
	permQRDBIf("GET", "/ca/bundle", qrdbsdk.PermissionCertsRead, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleGetCABundle })
	permQRDBIf("GET", "/ca/certificate", qrdbsdk.PermissionCertsRead, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleGetCACertificate })
	permQRDBIf("POST", "/ca/sign-csr", qrdbsdk.PermissionCertsIssue, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleSignCSR })
	permQRDBIf("POST", "/ca/issue", qrdbsdk.PermissionCertsIssue, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleIssueCertificate })
	permQRDBIf("POST", "/ca/revoke", qrdbsdk.PermissionCertsRevoke, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleRevokeCertificate })
	permQRDBIf("POST", "/ca/crl", qrdbsdk.PermissionCertsRead, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleGenerateCRL })
	permQRDBIf("GET", "/ca/offline/requests", qrdbsdk.PermissionCertsRead, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleOfflineSigningRequests })
	permQRDBIf("POST", "/ca/offline/import", qrdbsdk.PermissionCertsIssue, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleImportIssuedCA })
	session("GET", "/ca/crl", hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleGetCRL })
	permQRDBIf("GET", "/ca/revoked/{serial}", qrdbsdk.PermissionCertsRead, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleIsRevoked })
	permQRDBIf("POST", "/ca/tcg/ek", qrdbsdk.PermissionCertsIssue, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleIssueEKCertificate })
	// Disabled by owner ruling 2026: the standalone AK certificate command issues without TPM-residency proof (#3013).
	// permQRDBIf("POST", "/ca/tcg/ak", qrdbsdk.PermissionCertsIssue, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleIssueAKCertificate })
	permQRDBIf("POST", "/ca/tcg/sign-csr", qrdbsdk.PermissionCertsIssue, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleSignTCGCSR })
	permQRDBIf("POST", "/ca/tcg/enroll", qrdbsdk.PermissionCertsIssue, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleEnrollDevice })
	permQRDBIf("POST", "/ca/tcg/enroll/complete", qrdbsdk.PermissionCertsIssue, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleCompleteDeviceEnrollment })
	permQRDBIf("POST", "/ca/tcg/lak", qrdbsdk.PermissionCertsIssue, hasCA, func(s *Server) http.HandlerFunc { return s.caHandlers.HandleIssueLAKCertificate })
	permQRDBIf("GET", "/ca/bundle", qrdbsdk.PermissionCertsRead, noCA, func(s *Server) http.HandlerFunc { return s.handlers.GetCABundleHandler })

	// --- Tenants. Tenant metadata carries tenants:*. The permission gate
	// runs before the handler, so it answers 403 regardless of which
	// tenantID was named; a caller holding the grant still gets the
	// cross-tenant 404 from XKMSService's tenant binding
	// (pkg/xkms/tenant_binding.go), which never distinguishes "belongs to
	// another tenant" from "does not exist". Entitlements and quotas are plan
	// management and carry their own qrdb permissions
	// (tenants:set_entitlements, tenants:set_quotas), never tenants:update. ---
	hasTenants := func(s *Server) bool { return s.tenantHandlers != nil }
	// The tenant lifecycle has one owner, this table (go-xkms#794): the ACME
	// admin plane keeps only its record updates under /api/v1/tenants/{id}.
	// Each route is gated by the tenants it reaches (TenantGate).
	tenant := func(method, pattern, action string, reach TenantReach, cross qrdbsdk.Permission, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1" + pattern, Group: GroupAPIv1, Auth: RouteAuthTenant, Resource: auth.ResourceTenants, Action: action, Reach: reach, CrossPermission: cross, Enabled: hasTenants, Handler: h})
	}
	tenant("POST", "/tenants/", auth.ActionCreate, TenantReachCross, qrdbsdk.PermissionTenantsCreateCross, func(s *Server) http.HandlerFunc { return s.tenantHandlers.CreateTenantHandler })
	tenant("GET", "/tenants/", auth.ActionList, TenantReachList, qrdbsdk.PermissionTenantsListCross, func(s *Server) http.HandlerFunc { return s.tenantHandlers.ListTenantsHandler })
	tenant("GET", "/tenants/{tenantID}", auth.ActionRead, TenantReachTarget, qrdbsdk.PermissionTenantsReadCross, func(s *Server) http.HandlerFunc { return s.tenantHandlers.GetTenantHandler })
	tenant("DELETE", "/tenants/{tenantID}", auth.ActionDelete, TenantReachTarget, qrdbsdk.PermissionTenantsDeleteCross, func(s *Server) http.HandlerFunc { return s.tenantHandlers.DeleteTenantHandler })
	permIf("PUT", "/tenants/{tenantID}/entitlements", auth.ResourceTenants, auth.ActionSetEntitlements, hasTenants, func(s *Server) http.HandlerFunc { return s.tenantHandlers.UpdateTenantEntitlementsHandler })
	permIf("PUT", "/tenants/{tenantID}/quotas", auth.ResourceTenants, auth.ActionSetQuotas, hasTenants, func(s *Server) http.HandlerFunc { return s.tenantHandlers.UpdateTenantQuotasHandler })

	// --- Passwords. The passwords:* pairs of pkg/api/grpc/service_password.go
	// and the MCP password.* methods; go-qrdb's coarse read/write model for
	// this family (qrdbsdk.PermissionPasswords*), not per-verb CRUD. POST
	// /passwords/access-mode gates on passwords:write, matching gRPC's
	// PasswordStoreSetAccessMode and MCP's password.setAccessMode
	// (go-xkms#1249: it used to be the one route on this family left
	// session-authenticated with no RBAC permission of its own). ---
	hasPasswords := func(s *Server) bool { return s.passwordHandlers != nil }
	// password appends an optional password route gated on one whole
	// go-qrdb permission, so the pair is go-qrdb's own constant (#2610).
	password := func(method, pattern string, perm qrdbsdk.Permission, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1" + pattern, Group: GroupAPIv1, Auth: RouteAuthPermission, Resource: qrdbsdk.PermissionResource(perm), Action: qrdbsdk.PermissionAction(perm), Enabled: hasPasswords, Handler: h})
	}
	password("POST", "/passwords/", qrdbsdk.PermissionPasswordsWrite, func(s *Server) http.HandlerFunc { return s.passwordHandlers.AddPasswordHandler })
	password("GET", "/passwords/", qrdbsdk.PermissionPasswordsRead, func(s *Server) http.HandlerFunc { return s.passwordHandlers.ListPasswordsHandler })
	password("GET", "/passwords/{id}", qrdbsdk.PermissionPasswordsRead, func(s *Server) http.HandlerFunc { return s.passwordHandlers.GetPasswordHandler })
	password("PUT", "/passwords/{id}", qrdbsdk.PermissionPasswordsWrite, func(s *Server) http.HandlerFunc { return s.passwordHandlers.UpdatePasswordHandler })
	password("DELETE", "/passwords/{id}", qrdbsdk.PermissionPasswordsDelete, func(s *Server) http.HandlerFunc { return s.passwordHandlers.DeletePasswordHandler })
	password("POST", "/passwords/access-mode", qrdbsdk.PermissionPasswordsWrite, func(s *Server) http.HandlerFunc { return s.passwordHandlers.SetAccessModeHandler })
	password("POST", "/passwords/generate", qrdbsdk.PermissionPasswordsGenerate, func(s *Server) http.HandlerFunc { return s.passwordHandlers.GeneratePasswordHandler })
	// The caller's personal vault and its session. They live beside the
	// entries, not under /passwords, so every entry name -- "vault" and
	// "status" included -- is fetchable on GET /passwords/{id}. Reading the
	// vault or the session is passwords:read; opening and closing the
	// session and managing one's own factors use the session verbs -- the
	// same pairs as gRPC's PasswordStore*/PasswordVault* RPCs and MCP's
	// password.unlock/lock/status and password.vault.* methods.
	password("GET", "/password-vault", qrdbsdk.PermissionPasswordsRead, func(s *Server) http.HandlerFunc { return s.passwordHandlers.VaultStatusHandler })
	password("GET", "/password-vault/session", qrdbsdk.PermissionPasswordsRead, func(s *Server) http.HandlerFunc { return s.passwordHandlers.StatusHandler })
	password("POST", "/password-vault/unlock", qrdbsdk.PermissionPasswordsUnlock, func(s *Server) http.HandlerFunc { return s.passwordHandlers.UnlockHandler })
	password("POST", "/password-vault/lock", qrdbsdk.PermissionPasswordsLock, func(s *Server) http.HandlerFunc { return s.passwordHandlers.LockHandler })
	password("POST", "/password-vault/factors", qrdbsdk.PermissionPasswordsUnlock, func(s *Server) http.HandlerFunc { return s.passwordHandlers.VaultEnrollHandler })
	password("PUT", "/password-vault/factors/{id}", qrdbsdk.PermissionPasswordsUnlock, func(s *Server) http.HandlerFunc { return s.passwordHandlers.VaultRotateHandler })
	password("DELETE", "/password-vault/factors/{id}", qrdbsdk.PermissionPasswordsUnlock, func(s *Server) http.HandlerFunc { return s.passwordHandlers.VaultRemoveFactorHandler })
	password("POST", "/password-vault/recover", qrdbsdk.PermissionPasswordsUnlock, func(s *Server) http.HandlerFunc { return s.passwordHandlers.VaultRecoverHandler })

	// --- PKCS#11 remote state. Records are a token's key/object state, so
	// they gate on the keys resource. All POST so opaque binary values
	// never ride in a URL. ---
	hasP11 := func(s *Server) bool { return s.pkcs11StateHandlers != nil }
	permQRDBIf("POST", "/pkcs11state/put", qrdbsdk.PermissionKeysCreate, hasP11, func(s *Server) http.HandlerFunc { return s.pkcs11StateHandlers.PutHandler })
	permQRDBIf("POST", "/pkcs11state/put-if-absent", qrdbsdk.PermissionKeysCreate, hasP11, func(s *Server) http.HandlerFunc { return s.pkcs11StateHandlers.PutIfAbsentHandler })
	permQRDBIf("POST", "/pkcs11state/compare-and-swap", xkms.PermissionKeysUpdate, hasP11, func(s *Server) http.HandlerFunc { return s.pkcs11StateHandlers.CASHandler })
	permQRDBIf("POST", "/pkcs11state/compare-and-delete", qrdbsdk.PermissionKeysDelete, hasP11, func(s *Server) http.HandlerFunc { return s.pkcs11StateHandlers.CADHandler })
	permQRDBIf("POST", "/pkcs11state/get", qrdbsdk.PermissionKeysGet, hasP11, func(s *Server) http.HandlerFunc { return s.pkcs11StateHandlers.GetHandler })
	permQRDBIf("POST", "/pkcs11state/delete", qrdbsdk.PermissionKeysDelete, hasP11, func(s *Server) http.HandlerFunc { return s.pkcs11StateHandlers.DeleteHandler })
	permQRDBIf("POST", "/pkcs11state/list", qrdbsdk.PermissionKeysList, hasP11, func(s *Server) http.HandlerFunc { return s.pkcs11StateHandlers.ListHandler })

	// --- Platform store (sealed secrets). Placeholder must be {name}: the
	// handlers read chi.URLParam(r, "name"). Secrets sealed here are
	// key-protection material (the same trust class as pkcs11state above),
	// so the routes carry the same per-verb keys:* permissions as
	// /api/v1/pkcs11state/* rather than a bare authenticated-session gate:
	// put stores a new value under a name (create, matching
	// PKCS11StatePut), reseal re-wraps an existing value in place without
	// changing it (update), and status reports store-wide state the same
	// way get reports one secret's. ---
	hasPlatform := func(s *Server) bool { return s.platformHandlers != nil }
	permQRDBIf("PUT", "/platform/secrets/{name}", qrdbsdk.PermissionKeysCreate, hasPlatform, func(s *Server) http.HandlerFunc { return s.platformHandlers.PutSecretHandler })
	permQRDBIf("GET", "/platform/secrets/{name}", qrdbsdk.PermissionKeysGet, hasPlatform, func(s *Server) http.HandlerFunc { return s.platformHandlers.GetSecretHandler })
	permQRDBIf("DELETE", "/platform/secrets/{name}", qrdbsdk.PermissionKeysDelete, hasPlatform, func(s *Server) http.HandlerFunc { return s.platformHandlers.DeleteSecretHandler })
	permQRDBIf("GET", "/platform/secrets", qrdbsdk.PermissionKeysList, hasPlatform, func(s *Server) http.HandlerFunc { return s.platformHandlers.ListSecretsHandler })
	permQRDBIf("POST", "/platform/secrets/{name}/reseal", xkms.PermissionKeysUpdate, hasPlatform, func(s *Server) http.HandlerFunc { return s.platformHandlers.ResealSecretHandler })
	permQRDBIf("GET", "/platform/status", qrdbsdk.PermissionKeysGet, hasPlatform, func(s *Server) http.HandlerFunc { return s.platformHandlers.StatusHandler })

	// --- TPM policies (pkg/tpmpolicy). tpm_policy:* is an xkms-owned
	// permission family (pkg/auth.ResourceTPMPolicy) whose tenancy scope
	// pkg/apimodule/module_scopes.go declares; the service binds each call
	// to the caller's tenant. A tenant's TPM mode and vTPM are system-scope
	// only: tenants:set_tpm_mode is a cross-tenant permission, and the
	// service refuses a tenant-scoped caller of the read routes too. ---
	hasTPMPolicies := func(s *Server) bool { return s.tpmPolicyHandlers != nil }
	permIf("POST", "/tpm/policies", auth.ResourceTPMPolicy, auth.ActionCreate, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.CreatePolicyHandler })
	permIf("GET", "/tpm/policies", auth.ResourceTPMPolicy, auth.ActionList, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.ListPoliciesHandler })
	permIf("GET", "/tpm/policies/{name}", auth.ResourceTPMPolicy, auth.ActionGet, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.GetPolicyHandler })
	permIf("DELETE", "/tpm/policies/{name}", auth.ResourceTPMPolicy, auth.ActionDelete, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.DeletePolicyHandler })
	permIf("POST", "/tpm/policies/{name}/update", auth.ResourceTPMPolicy, auth.ActionUpdate, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.UpdatePolicyHandler })
	permIf("POST", "/tpm/policies/{name}/revoke", auth.ResourceTPMPolicy, auth.ActionRevoke, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.RevokePolicyHandler })
	permIf("POST", "/tpm/policies/{name}/verify", auth.ResourceTPMPolicy, auth.ActionVerify, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.VerifyPolicyHandler })
	permIf("GET", "/tpm/policies/{name}/objects", auth.ResourceTPMPolicy, auth.ActionGet, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.ObjectsHandler })
	permIf("POST", "/tpm/policies/{name}/auto-unseal", auth.ResourceTPMPolicy, auth.ActionUpdate, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.AutoUnsealHandler })
	permIf("POST", "/tpm/policies/{name}/description", auth.ResourceTPMPolicy, auth.ActionUpdate, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.DescriptionHandler })
	permIf("POST", "/tpm/authority/rotate", auth.ResourceTPMPolicy, auth.ActionRotate, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.RotateAuthorityHandler })
	permIf("GET", "/keys/{id}/tpm-policy", auth.ResourceTPMPolicy, auth.ActionGet, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.ObjectPolicyHandler })
	permIf("GET", "/tenants/{tenantID}/tpm", auth.ResourceTenants, auth.ActionRead, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.GetTenantModeHandler })
	permIf("PUT", "/tenants/{tenantID}/tpm", auth.ResourceTenants, auth.ActionSetTPMMode, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.SetTenantModeHandler })
	permIf("GET", "/tenants/{tenantID}/tpm/vtpm", auth.ResourceTenants, auth.ActionRead, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.VTPMStatusHandler })
	permIf("POST", "/tenants/{tenantID}/tpm/vtpm/start", auth.ResourceTenants, auth.ActionSetTPMMode, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.VTPMStartHandler })
	permIf("POST", "/tenants/{tenantID}/tpm/vtpm/stop", auth.ResourceTenants, auth.ActionSetTPMMode, hasTPMPolicies, func(s *Server) http.HandlerFunc { return s.tpmPolicyHandlers.VTPMStopHandler })

	// --- Platform trust roots (pkg/attestation/truststore). trust_roots:*
	// is an xkms-owned permission family whose tenancy scope
	// pkg/apimodule/module_scopes.go declares; the service refuses a
	// tenant-scoped caller, the store being process-wide.
	hasTrustRoots := func(s *Server) bool { return s.trustRootHandlers != nil }
	permIf("GET", "/trust-roots", auth.ResourceTrustRoots, auth.ActionList, hasTrustRoots, func(s *Server) http.HandlerFunc { return s.trustRootHandlers.ListHandler })
	permIf("POST", "/trust-roots", auth.ResourceTrustRoots, auth.ActionImport, hasTrustRoots, func(s *Server) http.HandlerFunc { return s.trustRootHandlers.ImportHandler })
	permIf("GET", "/trust-roots/{fingerprint}", auth.ResourceTrustRoots, auth.ActionGet, hasTrustRoots, func(s *Server) http.HandlerFunc { return s.trustRootHandlers.GetHandler })
	permIf("DELETE", "/trust-roots/{fingerprint}", auth.ResourceTrustRoots, auth.ActionDelete, hasTrustRoots, func(s *Server) http.HandlerFunc { return s.trustRootHandlers.RemoveHandler })
	permIf("POST", "/trust-roots/{fingerprint}/quarantine", auth.ResourceTrustRoots, auth.ActionUpdate, hasTrustRoots, func(s *Server) http.HandlerFunc { return s.trustRootHandlers.QuarantineHandler })

	// Crypto policies (pkg/cryptoagility/policystore): the operator policy
	// and the caller's tenant policy. The service binds the tenant.
	hasCryptoPolicies := func(s *Server) bool { return s.cryptoPolicyHandlers != nil }
	permIf("GET", "/crypto-policy", auth.ResourceCryptoPolicy, auth.ActionGet, hasCryptoPolicies, func(s *Server) http.HandlerFunc { return s.cryptoPolicyHandlers.GetHandler })
	permIf("PUT", "/crypto-policy", auth.ResourceCryptoPolicy, auth.ActionUpdate, hasCryptoPolicies, func(s *Server) http.HandlerFunc { return s.cryptoPolicyHandlers.SetHandler })

	// --- Repository signing keys (go-xkms#1697). attestation_signing_keys:*
	// is an xkms-owned permission family whose tenancy scope
	// pkg/apimodule/module_scopes.go declares; the service binds each call to
	// the caller's tenant. Changing a binding is bind; the service checks it
	// below the gate too. A repository path holds slashes, so the routes that
	// name one take it in the repository query parameter. ---
	hasSigningKeys := func(s *Server) bool { return s.signingKeyHandlers != nil }
	permIf("PUT", "/attestation/signing-keys", auth.ResourceAttestationSigningKeys, auth.ActionBind, hasSigningKeys, func(s *Server) http.HandlerFunc { return s.signingKeyHandlers.SetHandler })
	permIf("GET", "/attestation/signing-keys", auth.ResourceAttestationSigningKeys, auth.ActionList, hasSigningKeys, func(s *Server) http.HandlerFunc { return s.signingKeyHandlers.ListHandler })
	permIf("GET", "/attestation/signing-keys/binding", auth.ResourceAttestationSigningKeys, auth.ActionGet, hasSigningKeys, func(s *Server) http.HandlerFunc { return s.signingKeyHandlers.GetHandler })
	permIf("DELETE", "/attestation/signing-keys/binding", auth.ResourceAttestationSigningKeys, auth.ActionBind, hasSigningKeys, func(s *Server) http.HandlerFunc { return s.signingKeyHandlers.DeleteHandler })
	permIf("GET", "/attestation/signing-keys/resolve", auth.ResourceAttestationSigningKeys, auth.ActionGet, hasSigningKeys, func(s *Server) http.HandlerFunc { return s.signingKeyHandlers.ResolveHandler })
	// A release CoRIM is caller data, signed whole: the sign route takes the
	// data-plane bound.
	permBulkIf("POST", "/attestation/signing-keys/sign", auth.ResourceAttestationSigningKeys, auth.ActionSign, hasSigningKeys, func(s *Server) http.HandlerFunc { return s.signingKeyHandlers.SignHandler })
	// The attestation Verifier (go-xkms#1660): a tenant's endorsements and
	// reference values, and quote appraisal. Served only when the server
	// wires the appraisal handlers.
	hasAppraiser := func(s *Server) bool { return s.attestationAppraisalHandlers != nil }
	permIf("PUT", "/attestation/endorsements", auth.ResourceAttestationEndorsements, auth.ActionCreate, hasAppraiser, func(s *Server) http.HandlerFunc { return s.attestationAppraisalHandlers.PutEndorsementHandler })
	permIf("GET", "/attestation/endorsements", auth.ResourceAttestationEndorsements, auth.ActionList, hasAppraiser, func(s *Server) http.HandlerFunc { return s.attestationAppraisalHandlers.ListEndorsementsHandler })
	permIf("DELETE", "/attestation/endorsements", auth.ResourceAttestationEndorsements, auth.ActionDelete, hasAppraiser, func(s *Server) http.HandlerFunc { return s.attestationAppraisalHandlers.DeleteEndorsementHandler })
	permIf("PUT", "/attestation/reference-values", auth.ResourceAttestationReferenceValues, auth.ActionCreate, hasAppraiser, func(s *Server) http.HandlerFunc { return s.attestationAppraisalHandlers.PutReferenceValuesHandler })
	permIf("GET", "/attestation/reference-values", auth.ResourceAttestationReferenceValues, auth.ActionList, hasAppraiser, func(s *Server) http.HandlerFunc { return s.attestationAppraisalHandlers.ListReferenceValuesHandler })
	permIf("GET", "/attestation/reference-values/entry", auth.ResourceAttestationReferenceValues, auth.ActionGet, hasAppraiser, func(s *Server) http.HandlerFunc { return s.attestationAppraisalHandlers.GetReferenceValuesHandler })
	permIf("DELETE", "/attestation/reference-values/entry", auth.ResourceAttestationReferenceValues, auth.ActionDelete, hasAppraiser, func(s *Server) http.HandlerFunc { return s.attestationAppraisalHandlers.DeleteReferenceValuesHandler })
	// Appraisal evidence carries a whole event log, so it takes the bulk bound.
	permBulkIf("POST", "/attestation/appraise", auth.ResourceAttestationVerifier, auth.ActionVerify, hasAppraiser, func(s *Server) http.HandlerFunc { return s.attestationAppraisalHandlers.AppraiseHandler })

	// --- Transparency log (go-xkms#1601). The append gates on get as the
	// reads do: its own permission depends on the kind in the body, and the
	// service requires it.
	hasTransparencyLog := func(s *Server) bool { return s.transparencyLogHandlers != nil }
	permIf("POST", "/transparency-log/{log}/entries", auth.ResourceTransparencyLog, auth.ActionGet, hasTransparencyLog, func(s *Server) http.HandlerFunc { return s.transparencyLogHandlers.AppendHandler })
	permIf("GET", "/transparency-log/{log}/head", auth.ResourceTransparencyLog, auth.ActionGet, hasTransparencyLog, func(s *Server) http.HandlerFunc { return s.transparencyLogHandlers.HeadHandler })
	permIf("GET", "/transparency-log/{log}/inclusion-proof", auth.ResourceTransparencyLog, auth.ActionGet, hasTransparencyLog, func(s *Server) http.HandlerFunc { return s.transparencyLogHandlers.InclusionProofHandler })
	permIf("GET", "/transparency-log/{log}/consistency-proof", auth.ResourceTransparencyLog, auth.ActionGet, hasTransparencyLog, func(s *Server) http.HandlerFunc { return s.transparencyLogHandlers.ConsistencyProofHandler })

	// --- Server-side OIDC credentials (pkg/oidc/credential).
	// oidc_credentials:* is an xkms-owned permission family
	// (pkg/auth.ResourceOIDCCredentials) whose tenancy scope
	// pkg/apimodule/module_scopes.go declares; the credential service binds
	// each call to the caller's tenant and a personal credential to its
	// owner. Reading a current access token is its own action, token, so a
	// consumer can be granted tokens without managing credentials; the
	// token route is a POST so a token never answers a cacheable GET. ---
	hasOIDCCredentials := func(s *Server) bool { return s.oidcCredentialHandlers != nil }
	permIf("POST", "/oidc/credentials", auth.ResourceOIDCCredentials, auth.ActionCreate, hasOIDCCredentials, func(s *Server) http.HandlerFunc { return s.oidcCredentialHandlers.CreateHandler })
	permIf("GET", "/oidc/credentials", auth.ResourceOIDCCredentials, auth.ActionList, hasOIDCCredentials, func(s *Server) http.HandlerFunc { return s.oidcCredentialHandlers.ListHandler })
	permIf("GET", "/oidc/credentials/{scope}/{name}", auth.ResourceOIDCCredentials, auth.ActionGet, hasOIDCCredentials, func(s *Server) http.HandlerFunc { return s.oidcCredentialHandlers.GetHandler })
	permIf("DELETE", "/oidc/credentials/{scope}/{name}", auth.ResourceOIDCCredentials, auth.ActionDelete, hasOIDCCredentials, func(s *Server) http.HandlerFunc { return s.oidcCredentialHandlers.DeleteHandler })
	permIf("POST", "/oidc/credentials/{scope}/{name}/import", auth.ResourceOIDCCredentials, auth.ActionUpdate, hasOIDCCredentials, func(s *Server) http.HandlerFunc { return s.oidcCredentialHandlers.ImportHandler })
	permIf("POST", "/oidc/credentials/{scope}/{name}/refresh", auth.ResourceOIDCCredentials, auth.ActionUpdate, hasOIDCCredentials, func(s *Server) http.HandlerFunc { return s.oidcCredentialHandlers.RefreshHandler })
	permIf("POST", "/oidc/credentials/{scope}/{name}/token", auth.ResourceOIDCCredentials, auth.ActionToken, hasOIDCCredentials, func(s *Server) http.HandlerFunc { return s.oidcCredentialHandlers.TokenHandler })
	permIf("POST", "/oidc/credentials/{scope}/{name}/device", auth.ResourceOIDCCredentials, auth.ActionUpdate, hasOIDCCredentials, func(s *Server) http.HandlerFunc { return s.oidcCredentialHandlers.DeviceStartHandler })
	permIf("POST", "/oidc/credentials/{scope}/{name}/device/poll", auth.ResourceOIDCCredentials, auth.ActionUpdate, hasOIDCCredentials, func(s *Server) http.HandlerFunc { return s.oidcCredentialHandlers.DevicePollHandler })

	// --- Attested-caller evidence (pkg/attestation/peergate). A caller
	// asks for a nonce and answers it with a TPM quote; both identify the
	// caller by the connection's verified client certificate, so they answer
	// only over mutual TLS. peer_attestation:* is an xkms-owned permission
	// family (pkg/auth.ResourcePeerAttestation) the gate itself exempts, so
	// an unattested caller can attest. A server without the gate answers 503. ---
	hasPeerAttestation := func(s *Server) bool { return s.peerAttestationHandlers != nil }
	permIf("POST", "/peer-attestation/challenge", auth.ResourcePeerAttestation, auth.ActionChallenge, hasPeerAttestation, func(s *Server) http.HandlerFunc { return s.peerAttestationHandlers.ChallengeHandler })
	permIf("POST", "/peer-attestation/evidence", auth.ResourcePeerAttestation, auth.ActionSubmit, hasPeerAttestation, func(s *Server) http.HandlerFunc { return s.peerAttestationHandlers.EvidenceHandler })

	// --- Credentials. Every route carries a credentials:* pair the MCP
	// credentials.* methods are gated with, checked through the authorizer
	// and refused when it denies (#2451). None is on the pre-operational
	// ceremony allowlist, so gating them never blocks an account-less
	// officer. GET /credentials reuses credentials:strategy rather than a new
	// pair, so that grant permits two reads: the strategy route's seal
	// strategy, auto-unseal availability and backend PIN strategy, and here,
	// for a platform caller, the names (never the values) of the stored
	// credentials. The gate answers 403 before ListCredentials refuses a
	// tenant-scoped caller with not-found. It is the collection path
	// with no trailing slash, the one xkmsctl calls (go-xkms#1464). ---
	hasCreds := func(s *Server) bool { return s.credentialHandlers != nil }
	permIf("POST", "/credentials/submit", auth.ResourceCredentials, auth.ActionSubmit, hasCreds, func(s *Server) http.HandlerFunc { return s.credentialHandlers.HandleSubmit })
	permIf("GET", "/credentials/strategy", auth.ResourceCredentials, auth.ActionStrategy, hasCreds, func(s *Server) http.HandlerFunc { return s.credentialHandlers.HandleGetStrategy })
	permIf("GET", "/credentials", auth.ResourceCredentials, auth.ActionStrategy, hasCreds, func(s *Server) http.HandlerFunc { return s.credentialHandlers.HandleList })

	// --- Session endpoints. Exchange endpoints are unauthenticated (they
	// ARE the authentication); introspection requires a live session. ---
	hasIssuer := func(s *Server) bool { return s.tokenIssuer != nil }
	specs = append(specs,
		RouteSpec{Method: "POST", Pattern: "/api/v1/auth/login/piv", Group: GroupAuthSession, Auth: RouteAuthPublic, Enabled: hasIssuer, Handler: func(s *Server) http.HandlerFunc { return s.handlePIVLogin }},
		RouteSpec{Method: "POST", Pattern: "/api/v1/auth/refresh", Group: GroupAuthSession, Auth: RouteAuthPublic, Enabled: hasIssuer, Handler: func(s *Server) http.HandlerFunc { return s.handleAuthRefresh }},
		RouteSpec{Method: "GET", Pattern: "/api/v1/auth/me", Group: GroupAuthSession, Auth: RouteAuthSession, Enabled: hasIssuer, Handler: func(s *Server) http.HandlerFunc { return s.handleAuthMe }},
		RouteSpec{Method: "GET", Pattern: "/api/v1/auth/validate", Group: GroupAuthSession, Auth: RouteAuthSession, Enabled: hasIssuer, Handler: func(s *Server) http.HandlerFunc { return s.handleAuthValidate }},
		RouteSpec{Method: "POST", Pattern: "/api/v1/auth/logout", Group: GroupAuthSession, Auth: RouteAuthSession, Enabled: hasIssuer, Handler: func(s *Server) http.HandlerFunc { return s.handleAuthLogout }},
	)

	// --- WebAuthn. The ceremonies are unauthenticated (WebAuthn IS the auth
	// mechanism), except adding a passkey to an account that already has
	// one: that requires a session authenticated as that account
	// (go-xkms#1294). Browser ceremony routes mirror pkg/webauthn/http
	// MountChi; the SDK ceremony routes delegate to the XKMSService. ---
	hasWebAuthn := func(s *Server) bool { return s.webauthnHandler != nil }
	wa := func(method, pattern string, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1/webauthn" + pattern, Group: GroupWebAuthn, Auth: RouteAuthPublic, Enabled: hasWebAuthn, Handler: h})
	}
	wa("POST", "/registration/begin", func(s *Server) http.HandlerFunc { return s.webauthnHandler.BeginRegistration })
	wa("POST", "/registration/finish", func(s *Server) http.HandlerFunc { return s.webauthnHandler.FinishRegistration })
	wa("POST", "/login/begin", func(s *Server) http.HandlerFunc { return s.webauthnHandler.BeginLogin })
	wa("POST", "/login/finish", func(s *Server) http.HandlerFunc { return s.webauthnHandler.FinishLogin })
	wa("POST", "/sdk/registration/begin", func(s *Server) http.HandlerFunc { return s.handleSDKBeginRegistration })
	wa("POST", "/sdk/registration/finish", func(s *Server) http.HandlerFunc { return s.handleSDKFinishRegistration })
	wa("POST", "/sdk/authentication/begin", func(s *Server) http.HandlerFunc { return s.handleSDKBeginAuthentication })
	wa("POST", "/sdk/authentication/finish", func(s *Server) http.HandlerFunc { return s.handleSDKFinishAuthentication })
	specs = append(specs, RouteSpec{Method: "POST", Pattern: "/api/v1/webauthn/credentials/begin", Group: GroupWebAuthn, Auth: RouteAuthSession, Enabled: hasWebAuthn, Handler: func(s *Server) http.HandlerFunc { return s.webauthnHandler.BeginAddCredential }})

	// --- Invite redemption (go-xkms#1294 part B): how an account CreateUser
	// provisioned with zero credentials enrolls its first one. Every route
	// is unauthenticated by design (there is no credential yet to
	// authenticate a request with) and is authorized instead by possession
	// of the single-use invitation token; see pkg/api/rest/handlers_invite.go. ---
	hasUsers := func(s *Server) bool { return s.xkmsService != nil }
	invite := func(method, pattern string, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1/invites" + pattern, Group: GroupInvite, Auth: RouteAuthPublic, Enabled: hasUsers, Handler: h})
	}
	invite("GET", "/{tenant_id}/{token}", func(s *Server) http.HandlerFunc { return s.handleGetInvite })
	invite("POST", "/{tenant_id}/{token}/fido2/begin", func(s *Server) http.HandlerFunc { return s.handleInviteBeginFIDO2 })
	invite("POST", "/{tenant_id}/{token}/fido2/finish", func(s *Server) http.HandlerFunc { return s.handleInviteFinishFIDO2 })
	invite("POST", "/{tenant_id}/{token}/piv/activate", func(s *Server) http.HandlerFunc { return s.handleInviteActivatePIV })

	// --- Users. xkms presents its own user API backed by the embedded
	// qrdb node; authentication only, no tenant middleware. The user
	// gates name go-qrdb's users permissions (qrdbsdk.PermissionUsers*),
	// so the name is go-qrdb's and no local pair can drift from it. ---
	user := func(method, pattern string, perm qrdbsdk.Permission, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/api/v1/users" + pattern, Group: GroupUsers, Auth: RouteAuthPermission, Resource: qrdbsdk.PermissionResource(perm), Action: qrdbsdk.PermissionAction(perm), Handler: h})
	}
	user("POST", "/", qrdbsdk.PermissionUsersCreate, func(s *Server) http.HandlerFunc { return s.handleCreateUser })
	user("GET", "/", qrdbsdk.PermissionUsersList, func(s *Server) http.HandlerFunc { return s.handleListUsers })
	user("GET", "/{username}", qrdbsdk.PermissionUsersRead, func(s *Server) http.HandlerFunc { return s.handleGetUser })
	user("GET", "/{username}/credentials", qrdbsdk.PermissionUsersRead, func(s *Server) http.HandlerFunc { return s.handleListUserCredentials })
	user("POST", "/{username}/enable", qrdbsdk.PermissionUsersEnable, func(s *Server) http.HandlerFunc { return s.handleEnableUser })
	user("POST", "/{username}/disable", qrdbsdk.PermissionUsersDisable, func(s *Server) http.HandlerFunc { return s.handleDisableUser })
	user("POST", "/{username}/cert-bindings", qrdbsdk.PermissionUsersUpdate, func(s *Server) http.HandlerFunc { return s.handleBindUserCert })
	user("DELETE", "/{username}", qrdbsdk.PermissionUsersDelete, func(s *Server) http.HandlerFunc { return s.handleDeleteUser })

	// --- SSH. Each route gates on the permission its MCP method and gRPC
	// RPC carry (pkg/api/mcp/authz.go, the qrdb.v1.permission options):
	// ssh:read to read, ssh:write to create, ssh:delete to remove. Signing
	// is ssh:write, matching the gRPC proto permission option
	// (xkms.proto) and MCP (mcp/authz.go), so one grant means the same on
	// every transport.
	// The gate admits the operation; the SSH service (pkg/ssh/tenancy) binds
	// the scope and owner the request names to the caller (go-xkms#1230).
	// No interactive SSH console is served, by design. ---
	hasSSH := func(s *Server) bool { return s.sshHandlers != nil }
	ssh := func(method, pattern string, p qrdbsdk.Permission, h func(s *Server) http.HandlerFunc) {
		specs = append(specs, RouteSpec{Method: method, Pattern: "/xkms/v1/ssh" + pattern, Group: GroupSSH, Auth: RouteAuthPermission, Resource: qrdbsdk.PermissionResource(p), Action: qrdbsdk.PermissionAction(p), Enabled: hasSSH, Handler: h})
	}
	ssh("POST", "/keys", qrdbsdk.PermissionSSHWrite, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleGenerate })
	ssh("POST", "/keys/import", qrdbsdk.PermissionSSHWrite, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleImport })
	ssh("GET", "/keys", qrdbsdk.PermissionSSHRead, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleListKeys })
	ssh("GET", "/keys/{scope}/{owner}/{name}", qrdbsdk.PermissionSSHRead, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleGetKey })
	ssh("DELETE", "/keys/{scope}/{owner}/{name}", qrdbsdk.PermissionSSHDelete, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleDeleteKey })
	ssh("GET", "/keys/{scope}/{owner}/{name}/public", qrdbsdk.PermissionSSHRead, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleExportPublic })
	ssh("POST", "/keys/{scope}/{owner}/{name}/sign", qrdbsdk.PermissionSSHWrite, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleSign })
	ssh("GET", "/caller/keys/{scope}/{name}", qrdbsdk.PermissionSSHRead, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleGetKey })
	ssh("GET", "/caller/keys/{scope}/{name}/public", qrdbsdk.PermissionSSHRead, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleExportPublic })
	ssh("POST", "/caller/keys/{scope}/{name}/sign", qrdbsdk.PermissionSSHWrite, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleSign })
	ssh("POST", "/known-hosts", qrdbsdk.PermissionSSHWrite, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleAddKnownHost })
	ssh("GET", "/known-hosts", qrdbsdk.PermissionSSHRead, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleListKnownHosts })
	ssh("DELETE", "/known-hosts/{host}", qrdbsdk.PermissionSSHDelete, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleRemoveKnownHost })
	ssh("POST", "/known-hosts/{host}/verify", qrdbsdk.PermissionSSHRead, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleVerifyKnownHost })
	ssh("POST", "/authorized-keys", qrdbsdk.PermissionSSHWrite, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleAddAuthorized })
	ssh("GET", "/authorized-keys", qrdbsdk.PermissionSSHRead, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleListAuthorized })
	ssh("GET", "/authorized-keys/{scope}/{owner}/{name}", qrdbsdk.PermissionSSHRead, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleGetAuthorized })
	ssh("DELETE", "/authorized-keys/{scope}/{owner}/{name}", qrdbsdk.PermissionSSHDelete, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleRemoveAuthorized })
	ssh("POST", "/authorized-keys/emit", qrdbsdk.PermissionSSHRead, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleEmit })
	ssh("POST", "/authorized-keys/verify", qrdbsdk.PermissionSSHRead, func(s *Server) http.HandlerFunc { return s.sshHandlers.handleVerifyAuthorized })

	return specs
}
