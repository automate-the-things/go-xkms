# RBAC — Architecture

> **Status: NORMATIVE** · Feature: `rbac` · Repo: `go-xkms` · Last verified: 2026-10-12 (#1114, #1115, #1228, #1230, #1231, #1232, #1406)

## The problem

Every transport xkms serves (REST, gRPC, QUIC, MCP) needs to decide whether
an authenticated caller may perform a given operation. That decision has to
mean the same thing regardless of which transport carried the request, and
it has to compose with multi-tenancy: an identity's reach is scoped to its
own tenant unless it is a system-tenant identity.

## Shape chosen: xkms carries no RBAC engine of its own

Roles, permissions, role grants, and role memberships are **qrdb records**,
living in the identity plane every xkms deployment hosts as its one global
datastore, standalone or remote (see
[`../datastore/architecture.md`](../datastore/architecture.md)).
xkms contributes exactly one thing: a single authorization seam
(`auth.Authorizer`) that every transport calls before it dispatches an
operation, plus the resource/action vocabulary its own routes, RPCs, and
tools use.

The built-in roles and what they may do in go-qrdb's own families are
go-qrdb's. A go-qrdb release that changes such a grant is taken as it is:
go-xkms adds the grants of its own module's permissions
(`pkg/apimodule/module_grants.go`) and never takes a go-qrdb grant away. The
test of the role tables names what each role holds, so a change is seen in
the update that brings it, and the changelog lists it.

Packages that once held a parallel implementation — `pkg/rbac` /
`pkg/keyrbac`, `pkg/authz` / `pkg/keyauthz`, `pkg/policy` / `pkg/keypolicy`
— do not exist in this repository (verified absent). Nothing imports them;
do not reintroduce a local role or permission store.

```
request → authenticator → auth.WithIdentity(ctx, id)
                                |
                                v
                    transport authorization gate
              (REST middleware / gRPC helper / MCP dispatch)
                                |
                                v
              auth.Authorizer.Authorize(ctx, id, resource, action)
                                |
                                v
                   qrdbClient.RBAC().Authorize(...)
```

## Component boundaries

| Piece | Where | Owner |
|---|---|---|
| `auth.Authorizer` — the only authorization seam | `pkg/auth/authorize.go` | go-xkms |
| `qrdbsdk.HoldsSystemRole` — the only role-membership check, with no go-xkms call site since the shared-password override became the permission `passwords:administer_shared` (#2681); go-xkms supplies only the role-store lookup, `auth.NewRoleNameResolver` | `pkg/auth/rolemembership.go:62` | go-qrdb (go-xkms keeps the lookup adapter) |
| Resource / action identifiers | `pkg/auth/permissions.go` — "the ONLY authorization vocabulary in the xkms process" (doc comment) | go-xkms (mirrors qrdb's canonical strings; registers no parallel vocabulary) |
| Role definitions, grants, permission registry, scope declarations | go-qrdb's identity plane (`pkg/permission`, `pkg/role` in go-qrdb) | **go-qrdb** |
| The 5 self-scoped permission exceptions xkms alone owns | `pkg/apimodule/module_scopes.go` | go-xkms |
| Deriving and registering xkms's permission set + granting it to Admin/Owner | `pkg/apimodule/module_grants.go` | go-xkms |
| Wiring (`auth.enable_rbac` → `auth.NewAuthorizer`) | `Server.initializeAuthorization`, `pkg/server/server.go` | go-xkms |
| Per-transport enforcement | `pkg/api/rest/rbac_middleware.go`, `pkg/api/grpc/service.go`, `pkg/api/mcp/authz.go` | go-xkms |

## Requires the qrdb storage backend

RBAC is backed **exclusively** by the qrdb identity plane, which only exists
when `storage.backend: "qrdb"`. `Config.ComplianceGaps`
(`pkg/config/config.go`) reports `auth.enable_rbac: true` on any other
backend as a compliance gap, and `cmd/xkmsd` refuses to start or reload on
any reported gap — there is no override flag, environment variable, or
build tag. With any other backend, `initializeAuthorization` leaves the
authorizer `nil` and every transport authorizes every request: an access
control the operator explicitly asked for that would otherwise silently do
nothing.

## Data flow

```
CreateUser(role="operator")
  → roleNameToID: qrdb ListRoles, match by name → role ID
    (unknown name → ErrUnknownRole, refused)
  → qrdb CreateUser with RoleIDs=[id]

request with an identity carrying qrdb roles
  → transport gate calls auth.Authorizer.Authorize(ctx, identity, resource, action)
    → empty tenant normalized to the system tenant
    → qrdbtransport.Identity{Subject, TenantID, Roles, Metadata}
    → qrdbClient.RBAC().Authorize(...) — resolves grants, checks tenancy scope
  → allow (nil) or PermissionDeniedError / ErrUnauthenticated
```

## A self-scope gate does not bound a request's tenant

`Authorizer.Authorize` binds the caller's **own** tenant as the target tenant
(`pkg/auth/authorize.go:61`). A self-scope grant such as `audit:read` or
`keys:get` therefore answers one question: may this identity do this in its own
tenant? It cannot tell whether a tenant ID in the request body names some other
tenant. A tenant Admin holds self-scope `keys:*` and `audit:read`, so any
handler that took a tenant from the request was a cross-tenant hole the gate
could not see.

The rule is to take the tenant from the identity, in the service layer, once
for every transport:

- **Key operations** reject a request `tenant_id` at the transport
  (`tenantForRequest` in `pkg/api/rest/handlers_keyops.go:54` and
  `pkg/api/mcp/handlers.go:1393`). gRPC has no such field.
- **Key lookups and listings** resolve inside the caller's tenant in the
  service, on every transport. Another tenant's key is `ErrKeyNotFound`, the
  same answer a missing key gets, so a `keys:*` grant never reaches past the
  holder's tenant (go-xkms#1218; see
  [`../key-management/engineering.md`](../key-management/engineering.md)
  §"Key lifecycle RPCs resolve inside the caller's tenant").
- **FROST threshold keys** are stored per tenant and resolved inside the
  caller's tenant for every route that names one — get, delete, Round 1 and
  Round 2 signing, aggregate, verify — and a FROST listing holds only the
  caller's keys (`frostKeyAttrs` and `FrostListKeys`,
  `pkg/xkms/servicer_frost.go:207` and `:406`; go-xkms#1231). The FROST
  routes carry the ordinary `keys:*` permissions
  (`pkg/api/rest/routes.go:174-182`), so without this a tenant Admin's
  `keys:sign` reached every tenant's key shares. See
  [`../frost-threshold-signing/architecture.md`](../frost-threshold-signing/architecture.md)
  §"Tenancy".
- **Certificates and data-level sealing** resolve inside the caller's tenant
  in the service, on every transport (go-xkms#1228). A tenant's certificates
  live under `{tenant}/{keyID}` (`pkg/xkms/backend_tenant.go:58`) and the
  `XKMSService` certificate methods only ever open that namespace
  (`pkg/xkms/servicer_cert.go:29-284`); a key ID containing `/` is refused.
  Seal and Unseal find a named key among the caller's keys and use the
  caller's own default sealing key (`pkg/xkms/servicer_seal.go:131-237`,
  `pkg/xkms/backend_tenant.go:243`). Another owner's certificate or key reads
  exactly as a missing one, so a `certs:*` or `keys:encrypt`/`keys:decrypt`
  grant never reaches past the holder's tenant. See
  [`../certificate-authority/api.md`](../certificate-authority/api.md)
  §"Certificate storage is tenant-scoped" and
  [`../sealing-and-barrier/api.md`](../sealing-and-barrier/api.md)
  §"Data-level sealing is tenant-scoped".
- **PKCS#11 remote state** accepts a `tenant_id` only when it names the
  caller's own tenant, because the module states its configured tenant
  (`pkcs11StateScope`, `pkg/xkms/servicer_pkcs11state.go:79`). See
  [`../pkcs11-provider-module/architecture.md`](../pkcs11-provider-module/architecture.md).
- **Audit queries** clamp the filter to the caller's own tenant, for every
  caller, the system tenant included (`auditTenantFilter`,
  `pkg/xkms/servicer_audit.go`). This follows go-qrdb, which removed
  `audit:read:cross`: no permission reads another tenant's audit trail, so the
  service consults no grant to decide it.
  See [`../audit-log/api.md`](../audit-log/api.md) §"Tenant scoping".
- **SSH keys, host pins and authorized_keys entries** are addressed by
  `(scope, owner, name)`, where the owner is a tenant ID or a subject. The SSH
  service every transport calls binds the owner to the caller with the xkms
  scope rule (`scope.Principal.Authorize`, see
  [`../multi-tenancy/architecture.md`](../multi-tenancy/architecture.md#ownership-scopes)):
  a `tenant` asset only to callers of that tenant, a `user` asset only to its
  owner -- a system-tenant caller included in both -- and a
  `service` asset only to a caller that also holds `ssh:service`, checked
  below the gate through `XKMSService.AuthorizeCaller`. It serves each tenant from its own
  storage partition and backend-key namespace, so equal subjects in two
  tenants never meet. Another owner's asset answers as a missing one; a
  write under it creates nothing (go-xkms#1230; see
  [`../ssh-keys/architecture.md`](../ssh-keys/architecture.md) §"Owner
  binding and tenant partitions"). REST's SSH routes also gate per verb now
  — `ssh:read` to read, `ssh:write` to create/import/sign, `ssh:delete` to
  remove (`pkg/api/rest/routes.go:496-512`) — instead of one blanket
  permission. `ssh:use` never gated anything and was removed (go-xkms#1232).

## Permission tenancy scopes

Every permission the module contributes has a declared go-qrdb tenancy scope;
since go-qrdb#504 an undeclared one is refused and breaks token issuance, and
`TestEveryModulePermissionDeclaresItsScope` is the build gate. go-qrdb
declares the scope of every name it knows; xkms declares only the names it owns
(`pkg/apimodule/module_scopes.go`, registered by `registerRoleGrants` through
`qrdbsdk.RegisterPermissionScope`) and never re-declares an upstream one.

| Scope | Meaning | Families (actions) |
|---|---|---|
| `ScopeSelf` | exercised in the identity's own tenant; a system-tenant identity reaches any tenant | `admin` (peers, status) · `audit` (read) · `backends` (list, read) · `barrier` (unseal-share) · `bootstrap`† (read) · `ceremony` (claim_cert, claim_share_begin, claim_share_complete, enroll_custodian, revoke_custodian, sign_csr, status) · `certs` (generate, list, read, revoke) · `credentials` (strategy, submit) · `device` (pair, revoke, share, sync) · `keys` (create, decrypt, delete, derive, encrypt, export, get, import, list, rotate, sign, unwrap, update†, verify, wrap) · `passwords` (administer_shared†, delete, generate, lock, read, unlock, write) · `pin` (read, write) · `piv` (delete, read, use, write) · `seal` (bootstrap, enable_encryption, generate_recovery, initialize_shamir, recover_with_keys, rekey, rotate_root_key, seal, status, unseal) · `ssh` (delete, read, write, service†) · `tenants` (create, delete, list, read, set_entitlements, set_quotas) · `tpm_policy`† (create, delete, get, list, revoke, rotate, update, verify) · `users` (create, delete, disable, enable, list, read, update) |
| `ScopeTenantOnly` | exercised only in the identity's own tenant, never lifted across tenants | `tenant_barrier` (init, status, unseal) |
| `ScopeCross` | exercised only by a system-tenant identity | `tenants` (set_tpm_mode†) · `trust`† (auto_import_aia, publish_dane) · `trust_roots`† (delete, get, import, list, update) |

† declared by xkms; every other entry is go-qrdb's declaration.

The `credentials` pairs are go-qrdb's self-scoped declarations, so the
permission gate passes a tenant-scoped identity whose role holds them (a
tenant's Admin does); the platform-only refusal of Submit, Strategy and List is the
service's, past the gate (`TestCredentialPermissions_DeclaredSelfScoped`,
`TestCredentialRoutes_WireAnswersWithPinnedAuthorizer`,
`pkg/api/rest/credentials_scope_authz_test.go`).

`trust:publish_dane` and `trust:auto_import_aia` (`pkg/auth/permissions.go:142`,
`:209-210`) gate the trust write verbs — DANE TLSA publication and AIA issuer
import — that go-quicbaas serves; no go-xkms REST route, RPC or MCP method
exposes either verb. The module registers them anyway
(`trustWritePermissions`, `pkg/apimodule/module_grants.go:220`), cross-scoped and of
governance duty, so Admin and Owner hold them like the `trust_roots` writes; a
verb with no registered permission would be refused on every transport. The
SDK re-exports the names as `PermissionResourceTrust`,
`PermissionActionPublishDANE` and `PermissionActionAutoImportAIA`
(`sdk/go/permissions.go`).

A permission's scope decides the tenant an identity may exercise it in; it does
not decide which objects in that tenant it reaches. Object reach is the
ownership scope (`pkg/scope`): `passwords:read` reaches the tenant's shared
entries and the caller's own personal ones, never another user's; `ssh:read`
likewise. Platform-global state (the sealed platform store, the system
barrier, the stored backend credentials, the backend credential strategy) is
additionally refused to tenant-scoped callers by
`qrdbsdk.IdentityIsSystemTenant`, whatever permission they hold.

The `ScopeSelf` lift is go-qrdb's permission rule and stops at the
permission gate. It lets a system-tenant identity pass the gate for a request
naming another tenant; it never lets it reach that tenant's objects. Past the
gate xkms confines every caller, the system tenant included, to its own
tenant (`pkg/xkms/tenant_binding.go`, `pkg/scope`; go-xkms#1406). The only
system-tenant authority over other tenants is administration of the tenant
model itself: the tenant registry and plan management.

## Identities carry role identifiers, never role names

Every authenticated identity carries qrdb role **identifiers** in `Roles`:
go-qrdb's middleware sets `Identity.Roles = user.RoleIDs`, and xkms's mTLS
authenticator copies the same slice (go-xkms#1069). A role *name* such as
`"admin"` or `"so"` therefore never appears on a store-resolved identity. An
external IdP's claims carry none either: an OIDC token's `roles`, `groups`
and Keycloak realm/client role claims (`claimsToIdentity`,
`pkg/auth/oidc.go`) and an external-issuer JWT's `roles`/`role` claims
(`JWTConfig.ExternalIssuer`, `pkg/auth/jwt.go`) grant no roles (go-xkms#2605).
The ACME admin plane's bearer tokens (`AuthMiddleware`,
`pkg/acme/admin/auth.go`) take their roles from the `RoleIDs` of the go-qrdb
user the token's user ID names, never from its roles claim; a token naming no
active user of its tenant is refused, and with no go-qrdb client the token
grants no roles. The desktop loopback token (`pkg/server/loopback`) carries
no claims at all: its identity is fixed in code with go-qrdb's system Admin
role ID.

So no authorization decision compares `Roles` against a role name. Three
places once did (go-xkms#1074), each with a different effect:

| Former check | What it gated | Store-resolved identity | Name-bearing identity |
|---|---|---|---|
| `pkg/xkms/servicer_password.go` shared-password override (`admin`, `so`) | a non-owner updating or deleting a shared vault entry | never matched: tenant Admin and SO were refused (fail-closed) | matched: override granted (fail-open) wherever the transport admitted the caller — in practice, deployments with RBAC disabled |
| `pkg/xkms/servicer_ca.go` `SignCSR` (`admin`, `user`, `operator`) | CSR signing over REST and MCP, after the transport's `certs:generate` | never matched: every authenticated caller was refused (fail-closed) | only restrictive, so never granted anything |
| `pkg/api/tenantgate/tenantgate.go` Security Officer exemption (`so`) | skipping the tenant-registered and tenant-sealed gate on REST, gRPC and MCP | never matched | matched: the gate was skipped (fail-open); RBAC still applied afterwards |

Each was replaced by the model the operation already declared:

- **CSR signing** is a `certs:issue` operation, enforced by every
  transport before dispatch (`pkg/api/rest/routes.go:237`,
  `pkg/api/mcp/server.go:337`, `pkg/api/grpc/service_ca.go:135`). The
  servicer no longer makes a second decision (`pkg/xkms/servicer_ca.go:139`).
- **The shared-password override** is genuinely role membership: Admin and
  Operator hold the same `passwords:*` grants, so no permission separates
  the vault administrator from any other writer. It resolves membership with
  go-qrdb's `qrdbsdk.HoldsSystemRole` over `auth.NewRoleNameResolver`
  against the identity's own tenant (`pkg/xkms/servicer_password.go:117`,
  `:133`).
- **The tenant gate** has no role exemption. It only selects the tenant
  barrier a request runs under; a nil or system-tenant identity passes with
  none (`pkg/api/tenantgate/tenantgate.go:116`), and passing grants no reach
  into another tenant (go-xkms#1406). A tenant-local officer is confined to
  its tenant, as qrdb's authorizer confines it; the system tenant's officer
  is confined to the system tenant by the service binding.

`Identity.HasRole` belongs to go-qrdb and cannot be removed here. The
`forbidigo` rule in `.golangci.yml:115` fails the build on any call to it.

## Trust boundaries

- **A nil `Authorizer`, or one built with a nil RBAC client, allows
  everything.** That is how "RBAC disabled" is expressed — there is no
  separate permissive engine, just the absence of the real one.
- **Every permission must declare a tenancy scope** (`self` / `tenant-only`
  / `cross`) or the authorizer refuses it outright, and `rbac.ListPermissions`
  — the token-issuance path — fails for any identity holding an unscoped
  permission (go-qrdb#504: there is no implicit default any more). xkms
  declares scope only for the handful of resource:action pairs it alone
  owns; qrdb declares the rest.
- **The cluster control plane is a separate surface.**
  `xkmsctl cluster`/`rebalance` dial go-qrdb's own control-plane service,
  which authenticates every caller through the node chain (the Unix socket
  included; anonymous calls are refused) and authorizes with go-qrdb's admin
  permissions rather than this RBAC vocabulary — see
  [`../clustering/architecture.md`](../clustering/architecture.md).
- **The ACME admin surface has its own, separate `roles:*` API** for
  per-tenant ACME role CRUD (`pkg/acme/admin`, `pkg/acme/api/server`). It
  gates on the same go-qrdb `qrdbsdk.PermissionRoles*`/`PermissionUsers*`
  constants but is a
  distinct feature (documented under `acme-issuance`), not the xkms-core
  RBAC surface this folder documents, and not reachable through xkms's own
  `/api/v1/users` routes.

## What this feature deliberately does not do

- **It does not implement roles, grants, or a permission registry.** All
  qrdb's.
- **It does not expose role CRUD (create/update/delete a custom role) over
  REST, gRPC, or MCP.** Verified absent — no `/roles` REST route, no role
  RPC on `XKMSService`, no MCP `role.*` tool. The only way to create or edit
  a role is the embedded Go SDK (`xkms.Auth(qrdbClient).Roles()`), which
  returns qrdb's `RoleClient` verbatim. See engineering.md.
- **It does not expose a way to change a user's role after creation.**
  `xkmsctl user update` only enables/disables an account; role assignment
  happens once, at `xkmsctl user register --role`.

## Planned: authorization clean-up

Every place go-xkms keeps its own roles, permissions or authorization checks instead of go-qrdb's, with the go-qrdb sdk/go export that replaces it or the go-qrdb gap, is an `authz-*` row in [SPEC.md](../SPEC.md#features).
