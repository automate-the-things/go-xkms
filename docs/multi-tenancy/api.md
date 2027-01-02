# Multi-Tenancy — API

> **Status: NORMATIVE** · Feature: `multi-tenancy` · Repo: `go-xkms` · Last verified: 2026-12-27

Transport shapes: [`../key-management/api.md`](../key-management/api.md)
§"How the six transports are shaped".

Tenant routes are registered under `/api/v1/tenants` on the `hasTenants`
predicate. An authenticated session alone reaches none of them. gRPC and MCP
demand the permission in the **Permission** column, and so do the REST
entitlement and quota routes (`RouteAuthPermission`). The REST create, list,
get and delete routes are `RouteAuthTenant`: `TenantGate`
(`pkg/api/rest/rbac_middleware.go:116`) picks the permission by the tenant the
request reaches.

| REST request | Permission |
|---|---|
| get or delete the caller's own tenant | `tenants:read` / `tenants:delete` |
| get or delete any other tenant | `tenants:read:cross` / `tenants:delete:cross` |
| list, tenant-scoped caller | `tenants:list` |
| list, system-tenant caller | `tenants:list:cross` |
| create | `tenants:create:cross` |

`TenantGate` runs whether or not RBAC is enabled for the other routes. Without
a qrdb-backed authorizer it answers **503**.

qrdb's built-in Admin role holds all of these permissions. The cross
permissions, `tenants:create`, `tenants:set_entitlements` and
`tenants:set_quotas` take effect only for an identity in the system tenant.

## Capability matrix

| Capability | REST | gRPC / Unix (`KeystoreService.`) | QUIC | MCP | Embedded (`TenantService.`) | Permission |
|---|---|---|---|---|---|---|
| Create tenant | `POST /api/v1/tenants/` | `CreateTenant` | same as REST | `xkms.createTenant` | `CreateTenant` | `tenants:create` |
| List tenants | `GET /api/v1/tenants/` | `ListTenants` | same as REST | `xkms.listTenants` | `ListTenants` | `tenants:list` |
| Get tenant | `GET /api/v1/tenants/{tenantID}` | `GetTenant` | same as REST | `xkms.getTenant` | `GetTenant` | `tenants:read` |
| Delete tenant | `DELETE /api/v1/tenants/{tenantID}` | `DeleteTenant` | same as REST | `xkms.deleteTenant` | `DeleteTenant` | `tenants:delete` |
| Update entitlements | `PUT /api/v1/tenants/{tenantID}/entitlements` | `UpdateTenantEntitlements` | same as REST | `xkms.updateTenantEntitlements` | `UpdateTenantEntitlements` | `tenants:set_entitlements` |
| Update quotas | `PUT /api/v1/tenants/{tenantID}/quotas` | `UpdateTenantQuotas` | same as REST | `xkms.updateTenantQuotas` | `UpdateTenantQuotas` | `tenants:set_quotas` |

**MCP carries the full tenant administration surface** (go-xkms#773), with
the same permissions as gRPC and REST (`pkg/api/mcp/server.go:432-437`).

**The tenant a request names is bound to the caller in `XKMSService`, once,
for every transport** (go-xkms#1112; `pkg/xkms/tenant_binding.go`). The RBAC
gate binds the caller's *own* tenant as its target
(`pkg/auth/authorize.go:65`), so the self-scoped `tenants:*`
grants a Tenant Admin holds pass for any tenant ID; the
service binding is what confines them. `GetTenant` and `DeleteTenant` refuse a tenant-scoped caller naming another
tenant with the answer a nonexistent tenant gets (see "Status and error
mapping"); `ListTenants` returns only the caller's own tenant
(`pkg/xkms/servicer_tenant.go:276`). The tenant registry itself is the
system tenant's, so a system-tenant caller may read, list and delete any
tenant record — and nothing more: the record grants no reach into that
tenant's keys, certificates or other objects (go-xkms#1406). No handler
carries a check of its own. `CreateTenant` admits only a system-tenant
caller (`pkg/xkms/servicer_tenant.go:151`); any other gets the not-found answer.

**Plan changes are system-only** (go-xkms#1113). `UpdateTenantEntitlements`
and `UpdateTenantQuotas` require qrdb's dedicated `tenants:set_entitlements` /
`tenants:set_quotas` on every transport — never `tenants:update` — and the
service admits only a system-tenant identity
(`pkg/xkms/servicer_tenant.go:378,405`): a Tenant Admin is refused with the
not-found answer even for its own tenant. Both permissions are cross-scoped in
qrdb: the built-in Admin role carries them in every tenant, but only an
identity in the system tenant can use them.

## Tenancy is enforced by middleware, not by these routes

The more important half of this feature has no capability rows: **every
`/api/v1` route in `GroupAPIv1` runs behind tenant middleware**
(`pkg/api/rest/middleware_tenant.go`;
`pkg/api/grpc/interceptor_tenant.go`; `pkg/api/tenantgate`). The gate admits or
refuses the request; it does not narrow the key namespace.

These groups sit outside it:

- **`GroupUsers`** — the route table states the reason: *"the user plane is
  identity-scoped, not tenant-scoped."*
- **`GroupRoot`** — health, discovery and trust bootstrap, which precede any
  identity at all.
- **`GroupAuthSession`, `GroupWebAuthn` and `GroupInvite`** — login and invite
  routes, which a caller uses before it has a session.

The **`system` tenant** is the control-plane exception. The SO/bootstrap
certificate is always scoped to it so the control plane functions before any
tenant barrier unseals,
and when a SPIFFE trust domain is configured the SAN is
`spiffe://system/user/<CN>`.

The system tenant is a tenant, not a skeleton key. Outside the tenant
registry and plan management a system-tenant identity is confined to the
system tenant exactly as any other identity is confined to its own: naming
another tenant for a CSR, a certificate revocation, a TPM policy, an SSH
asset or an OIDC credential gets the not-found answer, and its password
operations reach only the system tenant's vault.

## Identity on the unix socket

xkmsd's unix socket (xkmsctl's default transport) is the embedded qrdb node's
TLS listener (`pkg/server/qrdb_node.go`). It authenticates a caller with the
same chain as every network transport -- client certificate or session JWT --
so the caller's tenant is the one its credential names, and an anonymous
caller is refused (`Unauthenticated`) before any handler runs.

Only the sign server's socket (`pkg/api/unix`) admits a peer by its kernel
credentials -- the socket file mode, plus the `SO_PEERCRED` uid/gid allowlist
when exclusive peers are configured -- and attaches this identity to every
call:

| Field | Value |
|---|---|
| `Subject` | `uid:<peer uid>` |
| `TenantID` | `system` |
| `Metadata["auth_method"]` | `unix-peer` (`unix.PeerAuthMethod`) |
| `Metadata["uid"]`, `["gid"]`, `["pid"]` | the peer's kernel credentials |

The identity is attached before the tenant interceptors and any embedder
interceptor. A peer the policy refuses is closed before any handler runs
(`Unavailable`) and never gets an identity.

## What actually narrows the key namespace

**A tenant-scoped backend does, and a handler that resolves a key without one is
unscoped.** `xkms.TenantScopedBackend` is what makes a key ID resolve only
inside its tenant. A handler reaches it through
`XKMSService.LookupTenantBackend` (by backend name) or
`xkms.ScopeBackendToTenant` (from a backend it already holds), with the tenant
taken from the authenticated identity and never from request params.

This matters because a key ID on these transports is a **common name, which is
unique only within a tenant**. Resolved against an unscoped backend it matches
whichever tenant's key is listed first. MCP's `export_key` did exactly that and
handed one tenant another tenant's wrapped key material (#166); the same
first-match-on-CN scan was also duplicated inline in `seal` and `unseal`.

The mirror-image defect is a **write** that carries no tenant. MCP's
`import_key` passed none to the service, so a tenant's imported key landed in
the untenanted namespace and that tenant's own reads could not find it — not a
disclosure, but a key the owner cannot reach (#222, the #162/#163 family).
The service now takes the tenant from the caller's identity
(`scopedTenantIDFromContext`, `pkg/xkms/servicer_password.go:92`), and MCP
**refuses a request that names a `tenant_id`** with `ErrTenantIDNotAccepted`
(`decodeTenantlessParams`, `pkg/api/mcp/handlers.go:1257`). REST refuses a
`tenant_id` in the body with **400** (`pkg/api/rest/handlers_keyops.go:45`).

The same scan existed on **gRPC and REST** and was fixed in #221. All three
transports now reach the shared lookup through a per-transport helper
(`lookupTenantBackend` on gRPC and REST, `tenantBackend` on MCP) that supplies
`callerTenantID(ctx)`; each
transport keeps its own one-line helper because each gets the identity from its
own context, but the scoping decision itself is made in exactly one place.

The two transports were **not** equally exposed, and the difference is worth
knowing before reading the fix:

- **gRPC acted on the unscoped result.** `DeleteKey`, `RotateKey`, `ExportKey`,
  `CopyKey`, `EncryptAsym` and `GetTLSCertificate` resolved the CN against an
  unscoped backend and then operated on the attributes they got back. A caller
  holding no key of that name could delete, rotate or export another tenant's
  key. This was reproduced end to end before the fix.
- **REST only pre-checked with it.** `DecryptHandler` and `EncryptAsymHandler`
  used the resolved attributes for this transport's 404 and for the
  symmetric/asymmetric branch, then delegated the operation to the service layer
  with `TenantID` set — and the service re-resolves scoped. So the exposure was
  an existence oracle (whether *any* tenant holds that CN) and a possible wrong
  branch, not cross-tenant key use. Scoping the pre-check closes the oracle and
  removes the reliance on a second layer catching it.

A system-tenant caller uses the unscoped backend, but a key ID it names
resolves only to the system tenant's own key (`viewTenant`,
`pkg/xkms/backend_tenant.go:51`).

The FROST operations (build tag `frost`) do not use this helper, because they
address the FROST key provider directly rather than a backend. They are scoped
in the service layer instead: each `XKMSService` FROST method that takes a key
ID resolves it inside the tenant of the caller's identity (`frostKeyAttrs`,
`pkg/xkms/servicer_frost.go`), so a key held by another tenant answers
`ErrKeyNotFound`, the same as a key that does not exist. `FrostListKeys`
returns only the caller's tenant's keys. A platform-scoped caller lists every
tenant's FROST keys, but a key ID it names resolves in the platform
namespace.

## Request and response schemas

`pkg/api/transport/types_tenant.go`:
`CreateTenantRequest`/`Response`, `GetTenantResponse`, `ListTenantsResponse`,
`UpdateTenantEntitlementsRequest`/`Response`,
`UpdateTenantQuotasRequest`/`Response`.

Create takes:

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | a valid SPIFFE trust-domain name, not the cluster's own trust domain; otherwise `xkms.ErrInvalidTenantID` (REST 400) |
| `name` | yes | display name |
| `isolation_type` | no | `prefix`, `barrier`, `volume` or `raft` |
| `barrier_auto_unseal` | no | system-managed auto-unseal, entitlement-gated |
| `admin_username` | yes | the tenant's first admin |
| `admin_key_fingerprint` or `admin_cert_pem` | exactly one | the admin's key: the hex SHA-256 of its DER SubjectPublicKeyInfo, or its PEM certificate |

A create without a first admin is refused with `*xkms.FirstAdminRequiredError`
(REST 400). So is a certificate that does not parse or is not valid now.

The create and get bodies are `{"tenant": {...}}`, the list body is
`{"tenants": [...], "pagination": {...}}`. A tenant carries `id`, `name`,
`sealed`, `isolation_type` and `status`. `sealed` is the only tenant barrier
state xkms reports.

Entitlements carry the permitted isolation modes and three boolean grants:
dedicated Raft, volume storage and system-managed barrier. Quotas are `int64`
fields where **`0` means the system default**, not zero — a client that treats
`0` as "no allowance" will misreport every default-configured tenant.

An update replaces the whole set. The API has more quota fields than
`xkmsctl` has flags: Raft groups, replicas per group, total replicas, database
size, backups, vector dimensions and time-series metrics.

The tenant TPM routes are in [`../tpm-policies/api.md`](../tpm-policies/api.md).

## Status and error mapping

| Condition | REST | gRPC / Unix | MCP |
|---|---|---|---|
| success | 200; create 201, delete 204 | `OK` | `result` |
| caller lacks the route's permission | 403 | `PermissionDenied` | JSON-RPC error `-32003` (`ErrCodeForbidden`) |
| tenant ID already in use | 409 | — | — |
| isolation mode not entitled | 403 | `PermissionDenied` | JSON-RPC error `-32003` (`ErrCodeForbidden`) |
| quota exceeded | 429 | `ResourceExhausted` | JSON-RPC internal error |
| operation needs an unsealed tenant barrier | 503 sealed, 412 not initialized | `FailedPrecondition` | JSON-RPC internal error |
| tenant not found — **including cross-tenant access** | 404 | `NotFound` | `JSONRPCCodeNotFound` |
| tenant-scoped caller changes a plan, even its own | 404 | `NotFound` | `JSONRPCCodeNotFound` |
| unknown `status` filter on the tenant list (`xkms.ErrTenantStatusInvalid`) | 400 | — | — |
| tenancy not configured | route absent (404) | `Internal` | JSON-RPC internal error |

Cross-tenant access is deliberately **not distinguishable from not-found** on
any transport. A permission-denied answer would confirm that the tenant
exists, making tenant IDs enumerable. The service's refusal,
`*xkms.TenantBindingError` (`pkg/xkms/tenant_binding.go:36`), unwraps to and
renders exactly as `qrdbsdk.ErrTenantMissing` — the error go-qrdb's
TenantService returns for an unknown tenant — so status *and* body match a
genuine miss: REST `pkg/api/rest/errors.go:209`, gRPC
`pkg/api/grpc/service_tenant.go:86`, MCP
`pkg/api/mcp/errors_tenant.go:70`. Before go-xkms#1112 the REST and
MCP handler checks answered `seal.ErrTenantNotFound` ("qrdb/seal: tenant not
found") while a genuine miss answered "tenant: not found", and gRPC answered
a genuine miss with `Internal`; both differences were enumeration oracles
and are gone.

The permission gate does not reopen that oracle. It decides before any tenant
lookup. On REST, a tenant-scoped caller refused while naming any tenant but its
own gets the same `404` whether or not that tenant exists; it gets `403` only
for its own tenant. A caller the gate admits still gets the service's identical
`404` for another tenant's ID and for one that does not exist.

## Pagination

`ListTenants` (`GET /api/v1/tenants/`) pages through the same shared
`transport.PageRequestFromQuery` implementation every REST list endpoint
uses; see [`../key-management/api.md`](../key-management/api.md)
§"Pagination" for the `page` / `page_size` / `sort_field` / `sort_order`
query parameters and the **400** an invalid one gets. With no `page`
parameter every tenant is returned whole, which is the common case given
deployments' typically small tenant counts. Tenant-scoped list operations
elsewhere page normally too. The `status` query parameter filters on
go-qrdb's tenant status (`active`, `suspended`, `disabled`, `provisioning`);
an empty one lists every tenant, and any other value answers **400**
(`*xkms.TenantInvalidStatusError`).

A tenant is `provisioning` while go-qrdb is still creating it with its first
administrator, and becomes `active` when that succeeds. It is not active until
then, so nobody logs in to it. No administrator can set `provisioning` or move
a tenant out of it: the ACME admin service refuses either with
`*admin.TenantStatusTransitionError`.

The REST create, get and list bodies carry that same go-qrdb status in
`status`. gRPC's `TenantInfo.status` is `sealed` or `unsealed` instead.
The CA record a tenant may have beside it (its CAs and issuance settings) is
inlined in the body too, but its own state is not shown: a record is written
active, and no status change moves it. Deleting a tenant removes it, so no
status says "deleted"; a tenant to be stopped and kept is `disabled`.

The get and list bodies leave the `status` key out for a tenant created before
go-qrdb stored a status, even when it has a CA record. A client must not read
the absence as `active`: go-qrdb itself treats a tenant without a status as not
active. The ACME admin service answers with an empty `status` for such a
tenant, and a platform administrator repairs it by setting one.

## Versioning and deprecation

`/api/v1/tenants/*`, gRPC package `xkmsv1`. Nothing deprecated.

Two contracts external tooling depends on: the `0`-means-default quota
convention, and cross-tenant access surfacing as not-found. Changing either
silently changes behaviour every caller already relies on.
