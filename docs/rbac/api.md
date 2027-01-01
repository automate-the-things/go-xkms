# RBAC — API

> **Status: NORMATIVE** · Feature: `rbac` · Repo: `go-xkms` · Last verified: 2026-12-27 (#1226, #1227, #1232, #1249)

RBAC is cross-cutting, not a capability with its own endpoint set: it is the
authorization gate every other feature's REST route, gRPC RPC, and MCP tool
passes through. This page documents that gate plus the one capability RBAC
does own an API for directly — user lifecycle and role **assignment**. Role
**definition** (custom roles) has no API surface at all; see below.

## How the six transports are shaped

Every transport described in
[`../key-management/api.md`](../key-management/api.md) §"How the six
transports are shaped" carries the RBAC gate. This page assumes that model.

## The same operation requires the same permission on every transport

A capability reachable from more than one transport — for example
`POST /api/v1/keys/wrap` (REST), `WrapKey` (gRPC), and `xkms.wrapKey`
(MCP) — requires the identical `resource:action` pair on all of them. This
is a verified property, not a convention callers must trust: each
transport's own permission table is pinned against its own source
(`internal/authzscan`, engineering.md's Test strategy), and
`pkg/api/authz_consistency_test` additionally cross-checks the three tables
against each other so a permission that drifts on only one transport fails
CI. REST, gRPC and MCP use the same per-verb actions for
`/api/v1/pkcs11state/*` (`PKCS11State*`) and `/api/v1/platform/secrets*`
(`SealStore*`, `sealStore.*`); user enable and disable are their own routes
with go-qrdb's `users:enable`/`users:disable`; and
`POST /api/v1/passwords/access-mode` requires `passwords:write`. The
consistency golden allowlists no exceptions.

## User lifecycle — REST

Base path `/api/v1/users` (`pkg/api/rest/routes.go`):

| Method | Path | Permission | Handler |
|---|---|---|---|
| `POST` | `/api/v1/users/` | `users:create` | `handleCreateUser` |
| `GET` | `/api/v1/users/` | `users:list` | `handleListUsers` |
| `GET` | `/api/v1/users/{username}` | `users:read` | `handleGetUser` |
| `GET` | `/api/v1/users/{username}/credentials` | `users:read` | `handleListUserCredentials` |
| `POST` | `/api/v1/users/{username}/enable` | `users:enable` | `handleEnableUser` |
| `POST` | `/api/v1/users/{username}/disable` | `users:disable` | `handleDisableUser` |
| `POST` | `/api/v1/users/{username}/cert-bindings` | `users:update` | `handleBindUserCert` |
| `DELETE` | `/api/v1/users/{username}` | `users:delete` | `handleDeleteUser` |

`POST /api/v1/users/` body:

```json
{
	"username": "alice",
	"email": "alice@example.com",
	"display_name": "Alice",
	"role": "operator",
	"tenant_id": "",
	"without_email_login_key": false,
	"invite_ttl_seconds": 0
}
```

`role` must name an existing qrdb role (a built-in role, or any custom role
created through the SDK). An unresolvable name fails
the request server-side with the wrapped `*ErrUnknownRole` from
engineering.md. No transport maps that error to a client error: REST answers
500 and gRPC answers `Internal`.

Unless `without_email_login_key` is set, the account is created
`LifecyclePending` (not active) and the response carries a one-time
activation invitation — see
[`../user-onboarding/api.md`](../user-onboarding/api.md) (go-xkms#1294 part
B). `invite_ttl_seconds` overrides its default TTL.

## User lifecycle — gRPC

`pkg/api/grpc/service_user.go`: `CreateUser`, `ListUsers`, `GetUser`,
`DeleteUser`, `EnableUser`, `DisableUser`, `BindUserCert`,
`ListUserCredentials` — the same `users:*` permission per RPC as the REST
table above (`s.authorizePermission(ctx, qrdbsdk.PermissionUsers*, ...)`).

## User lifecycle — QUIC

Same routes as REST — QUIC is HTTP/3 on the unified REST listener.

## User lifecycle — MCP

The `rpcMethods` registrations in `pkg/api/mcp/server.go`:

| Method | Permission |
|---|---|
| `user.create` | `users:create` |
| `user.list` | `users:list` |
| `user.get` | `users:read` |
| `user.delete` | `users:delete` |
| `user.enable` | `users:enable` |
| `user.disable` | `users:disable` |
| `user.bindCert` | `users:update` |
| `user.listCredentials` | `users:read` |

## What is absent

- **No `/roles` REST route, no role RPC on `XKMSService`, no `role.*` MCP
  tool.** Verified absent across all three. Role CRUD is SDK-only (see
  engineering.md).
- **No role-reassignment endpoint.** `POST /api/v1/users/{username}/enable`
  and `.../disable`, and their gRPC/MCP equivalents, only flip `enabled`;
  there is no field or verb that changes `RoleIDs` on an existing user.
- **The ACME admin API's `roles:*` routes are a different feature.**
  `pkg/acme/admin/tenant_handlers.go` exposes
  `/api/v1/tenants/{id}/roles` (GET, POST) and
  `/api/v1/tenants/{id}/roles/{roleID}` (GET, PUT, DELETE) gated by
  `roles:{list,create,read,update,delete}` — this is the ACME server's
  per-tenant role CRUD for its own admin surface, not xkms-core RBAC. It is
  documented under the `acme-issuance` feature folder, not here. It binds
  tenants the same way `XKMSService` does below — a foreign tenant, role or
  user answers `404` like a missing one (go-xkms#1225;
  [`../acme-issuance/api.md`](../acme-issuance/api.md#admin-api-tenant-binding-responses)).

## Denial responses

| Transport | No identity | Grant missing / scope rejects |
|---|---|---|
| REST / QUIC | `401 Unauthorized` | `403 Forbidden` |
| gRPC | `codes.Unauthenticated` | `codes.PermissionDenied` (via qrdb's authorizer) |
| MCP | fails closed at server construction if RBAC is enabled with no usable authorizer; per-call denial follows the same allow/deny decision as the other transports | |

## Tenant binding responses

Passing the RBAC gate is not enough to act on a tenant named in the request.
`XKMSService` binds that tenant to the caller
(`pkg/xkms/tenant_binding.go:107`), and a tenant-scoped caller naming another
tenant gets **the same answer a nonexistent tenant gets**, not a denial:

| Transport | Answer | Mapping site |
|---|---|---|
| REST / QUIC | `404 Not Found`, body `{"error":"tenant: not found",...}` | tenant routes: `pkg/api/rest/errors.go:209`; `/ca/sign-csr`: `pkg/api/rest/handlers_ca.go:86` |
| gRPC | `codes.NotFound` | tenant RPCs: `pkg/api/grpc/service_tenant.go:86` |
| MCP | `JSONRPCCodeNotFound` | tenant methods: `pkg/api/mcp/errors_tenant.go:40`; `xkms.ca.sign-csr`: `pkg/api/mcp/errors_cert.go:69` |

Affected capabilities: get and delete of a tenant; `ListTenants` returns only
the caller's own tenant; a CSR whose SPIFFE tenant names another tenant.

**Plan changes** (`PUT /api/v1/tenants/{tenantID}/entitlements` and
`/quotas`, gRPC `UpdateTenantEntitlements` / `UpdateTenantQuotas`, MCP
`xkms.updateTenantEntitlements` / `xkms.updateTenantQuotas`) require
`tenants:set_entitlements` / `tenants:set_quotas` at the gate. Both
permissions are cross-scoped in go-qrdb, so every tenant-scoped caller,
including one naming its own tenant, gets `403` / `PermissionDenied`. The
service checks the caller's tenant as well and answers not-found. Only a
platform (system-tenant) identity changes a plan.

**Platform-global operations** (go-xkms#1226, #1227) are checked in two
steps. First the gate: each route and method carries its own permission pair
(for example `credentials:submit` on `POST /api/v1/credentials/submit`), and
a caller without the grant gets `403` / `PermissionDenied` before its scope
is considered. Then the scope: a tenant-scoped caller that holds the grant is
refused with the same not-found answer (`404` / `NotFound`) as a genuine
miss; only a platform (system-tenant) identity, or an in-process caller with
no identity, reaches the operation:

| Capability | REST | gRPC / Unix | MCP |
|---|---|---|---|
| sealed platform store | `/api/v1/platform/secrets[/{name}[/reseal]]`, `/api/v1/platform/status` | `SealStore*` | `sealStore.*` |
| credentials | `POST /api/v1/credentials/submit`, `GET /api/v1/credentials/strategy`, `GET /api/v1/credentials` | `GetCredentialStrategy` (submit and list have no RPC) | `credentials.submit`, `credentials.strategy` (List has no MCP method) |
| token PINs | `/api/v1/pin/*` | `SetSOPIN` … `ResetLockout` | `xkms.setSOPIN` … `xkms.resetLockout` |
| server PIV card | `/api/v1/piv/slots*` | `*PIV*` | `xkms.*PIV*` |
| tenant TPM modes and vTPMs | `/api/v1/tenants/{tenantID}/tpm*` | `*TenantTPMMode`, `TenantVTPM*` | `xkms.*TenantTPMMode`, `xkms.tenantVTPM*` |

The refusal is raised in the service (`pkg/xkms/tenant_binding.go:77`) and
mapped by: REST `pkg/api/rest/seal_store_handlers.go:268`,
`handlers_credentials.go:94`, `handlers_pin.go:352` (PIN), and
`errors.go:209` (PIV, through `handleError`); gRPC and MCP through the shared
tables `pkg/api/apierrors/tables.go:51` (seal store), `:123` (PIV) and `:175`
(PIN), plus MCP's credential table `pkg/api/mcp/handlers_credentials.go:48`.

`credentials:strategy` (`GET /api/v1/credentials/strategy` and
`GET /api/v1/credentials`, #2451) and `credentials:submit` are self-scoped in
go-qrdb, not cross: a tenant's Admin holds them and passes the gate. Past it,
Strategy and List (like Submit) answer a tenant-scoped caller `404`: the
strategy and the stored credential names are platform-global state, and only
a platform caller gets them (see
[`../backend-credentials/api.md`](../backend-credentials/api.md#authorization)).

## Permissions of the secrets service

The tenant secrets that a program reaches through `OpenSecrets` or
`HostNode.Secrets` are checked by go-qrdb against its own `credentials:*`
permissions. They are not the backend credentials at `/api/v1/credentials`
above, though the resource has the same name.

| Permission | Verbs |
|---|---|
| `credentials:store` | put, set metadata |
| `credentials:retrieve` | get |
| `credentials:retrieve_version` | get a version |
| `credentials:submit` | submit |
| `credentials:list` | list names, list migration conflicts |
| `credentials:list_versions` | list versions, describe |
| `credentials:rotate` | rotate, set and read the rotation policy, resolve a migration conflict |
| `credentials:gc_expired` | remove versions past their grace period |
| `credentials:strategy` | read the storage strategy |
| `credentials:delete` | delete, undelete, destroy versions, purge |

The grant applies in the caller's own tenant. A caller without it is refused
before the store is read, so the refusal does not tell whether the secret
exists. The status on each transport is in
[`../platform-secrets/api.md`](../platform-secrets/api.md#how-an-answer-looks-over-the-network).

## Internal error responses

A denial is not the only response that must not explain itself. Every
transport separates **client-facing** errors, whose text is written for the
caller, from **internal** ones, whose text is withheld and logged server-side
with the request's context (go-xkms#1118; the gRPC authorization path was
fixed the same way by go-xkms#1103). Status codes are never changed by the
scrub; only the text is.

| Transport | Client-facing (text kept) | Internal (text withheld) | Where it is decided |
|---|---|---|---|
| REST | every 4xx, plus `501` (capability boundary) and `503` (unconfigured subsystem, sealed barrier) | `500` and every other 5xx: the body's `error` is `internal server error` | `clientErrorText`, `pkg/api/rest/errors.go:188`, called by `writeError`/`writeErrorWithMessage` (`errors.go:139`, `errors.go:146`); status rule `isInternalStatus`, `errors.go:172` |
| MCP (unified server tools) | every classified `*KeyOpError`: InvalidParams, NotFound, Forbidden, ServiceUnavailable, MethodNotFound, and classified conditions JSON-RPC can only put on the Internal code (sealed barrier, PIN lockout, quota) | an unclassified `*KeyOpError` on the Internal code, or any error nobody classified: the message is `xkms: internal error` | `ClientError`, `pkg/api/mcp/errors_keyops.go:78`, rendered by `pkg/apimodule/module_mcp.go:148`; classification flag `KeyOpError.Classified`, `errors_keyops.go:49` |
| ACME admin JSON-RPC | Not found, Unauthorized, Invalid params, Conflict and platform-scope Forbidden results keep their text in `error.data` | an internal fault, and a denial by the permission gate or the tenant reach check, carries no `data` | `handleMCP`, `pkg/acme/api/server/server.go:1154`, `server.go:1219` |

The withheld error is logged, never dropped:

- **REST** logs `rest: internal error withheld from client` with `method`,
  `path`, `status`, `request_id` (the correlation ID) and the full `error`
  (`logWithheldError`, `pkg/api/rest/middleware_errorlog.go:77`). The request
  reaches the error path through the ResponseWriter that
  `errorLogMiddleware` (`middleware_errorlog.go:47`) installs on both mounts:
  the legacy router (`pkg/api/rest/server.go:541`) and the unified API
  server's `BindRoute` (`pkg/api/rest/module_support.go:71`). Because the
  scrub lives in the one writer every handler calls, a handler's direct
  `writeError(w, err, http.StatusInternalServerError)` is scrubbed without a
  per-site change. The two writers that do not go through `writeError` use
  the same function: the SSH envelope (`pkg/api/rest/handlers_ssh.go:595`) and
  the PKCS#11 state handlers (`pkg/api/rest/pkcs11state_handlers.go:79`).
- **MCP** logs `mcp: internal error withheld from client` with `method`,
  `tool`, `request_id` and the full `error`, once, in `InvokeMethod`
  (`pkg/api/mcp/module_support.go:95`, `module_support.go:130`), the single
  entry every tool, tenant gate and authorization gate failure passes
  through.
- **ACME admin JSON-RPC** logs the denial reason or the internal fault with
  `method`, `path` and `request_id` (`logMCPError`,
  `pkg/acme/api/server/server.go:1233`).

`tenantgate.ErrTenantNotFound`'s text names only the caller's own tenant; the
registry lookup failure it wraps stays reachable through `Unwrap` for logs and
`errors.Is`, never in the message (`pkg/api/tenantgate/tenantgate.go:76`).

Every denial body/message above is fixed and generic — REST's `"Authentication
required"` / `"Access denied: insufficient permissions"`, gRPC's
`"grpc: authentication required"` / `"grpc: access denied"` (and
`"authentication failed"` from the authentication interceptors, one layer
before `authorize` runs). None of them include the qrdb authorizer's or
authenticator's own error text; that detail is not the caller's to see and
stays server-side (audit event or `slog`) — see engineering.md's Error
semantics and Observability (go-xkms#1103).
