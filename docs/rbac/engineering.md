# RBAC — Engineering Contract

> **Status: NORMATIVE** · Feature: `rbac` · Repo: `go-xkms` · Last verified: 2026-12-27 (#1114, #1115, #1226, #1227, #1230, #1232, #1249, #1406, #1433)

## Exported surface

### `pkg/auth/authorize.go`

```go
type Authorizer struct{ /* unexported */ }

func NewAuthorizer(rbac qrdbtransport.RBACClient) *Authorizer
func (a *Authorizer) Enabled() bool
func (a *Authorizer) Authorize(ctx context.Context, identity *Identity, resource, action string) error
```

`Enabled()` is `false` for a nil `*Authorizer` or one built with a nil RBAC
client. `Authorize` returns `nil` (allowed) whenever `!Enabled()`;
`ErrUnauthenticated` when `identity == nil`; otherwise delegates to
`rbac.Authorize` after normalizing an empty `identity.TenantID` to
`qrdbsdk.SystemTenantID`.

`Authorize` binds the **caller's own tenant** as the request's target tenant
(`pkg/auth/authorize.go:65`). It therefore cannot tell whether a tenant ID
*named in the request* belongs to the caller: a Tenant Admin holding a
self-scoped grant such as `tenants:read` or `tenants:delete` passes the gate for a
request naming any tenant. Confining that is the job of the service-layer
tenant binding below, not of the transports.

### `pkg/xkms/tenant_binding.go` — the tenant binding

```go
type TenantBindingError struct {
	Op             string
	CallerTenantID string
	TargetTenantID string // "" is the system scope
}
func (e *TenantBindingError) Error() string // qrdbsdk.ErrTenantMissing's message, verbatim
func (e *TenantBindingError) Unwrap() error // qrdbsdk.ErrTenantMissing
```

`ownTenant(ctx, op, requested)` (`pkg/xkms/tenant_binding.go:107`) resolves
the tenant an operation acts in through `auth.OwnTenant`
(`pkg/auth/auth.go:169`), which delegates to `qrdbsdk.OwnTenant`: the
caller's own tenant, which `requested` may name or leave empty. Naming any
other tenant is refused, and the system tenant gets no exception: a
system-tenant identity naming another tenant is refused like any other
(go-xkms#1406). A caller with no identity is the system tenant — in-process
SDK callers carry none — and is confined to it the same way.
`admitTenantRecord(ctx, op, target)` (`:135`) guards the tenant registry,
which is the system tenant's: through `auth.AdmitTenant` (`pkg/auth/auth.go:181`)
a system-tenant caller passes for any record, every other caller only for its
own. Plan management and every operation on platform-global state admit only
a system-tenant caller, checked with `qrdbsdk.IdentityIsSystemTenant` at the
call site and refused through `refuseTenant` (`:77`). Every refusal is a
`*TenantBindingError` (`:36`), which is exactly what the composed go-qrdb
TenantService returns for an unknown tenant: same sentinel, same message
(`:48`, `:54`). Every transport already answers that sentinel with its
not-found status, so a foreign tenant ID is indistinguishable from an unused
one. The fields exist for server-side diagnostics (`errors.As`) and are never
rendered.

The binding is applied once, in `XKMSService`, and no transport repeats it:

| Method | Check | Site |
|---|---|---|
| `CreateTenantWithAdmin` | `qrdbsdk.IdentityIsSystemTenant` | `pkg/xkms/servicer_tenant.go:151` |
| `GetTenant` | `admitTenantRecord` | `pkg/xkms/servicer_tenant.go:217` |
| `ListTenants` | filters with `admitTenantRecord` | `pkg/xkms/servicer_tenant.go:276` |
| `DeleteTenant` | `admitTenantRecord` | `pkg/xkms/servicer_tenant.go:326` |
| `UpdateTenantEntitlements` | `qrdbsdk.IdentityIsSystemTenant` | `pkg/xkms/servicer_tenant.go:378` |
| `UpdateTenantQuotas` | `qrdbsdk.IdentityIsSystemTenant` | `pkg/xkms/servicer_tenant.go:405` |
| `SignCSR` | `ownTenant` when `TenantID` is set (the SPIFFE tenant SAN) | `pkg/xkms/servicer_ca.go:180` |
| `IssueCertificate` | `ownTenant` when `TenantID` is set | `pkg/xkms/servicer_ca.go:626` |
| `RevokeCertificate` | `ownTenant` on the certificate's issuing tenant | `pkg/xkms/servicer_ca.go:707` |
| `RotateScopeKeys` | `ownTenant` (every caller rotates its own tenant) | `pkg/xkms/servicer_keyversion.go:294` |
| `SealStorePut` / `Get` / `Delete` / `List` / `Reseal` / `Status` | `qrdbsdk.IdentityIsSystemTenant` (#1226) | `pkg/xkms/servicer_seal_store.go:50,68,93,112,130,149` |
| `SubmitCredential`, `GetCredentialStrategy`, `ListCredentials` | `qrdbsdk.IdentityIsSystemTenant` (#1226) | `pkg/xkms/servicer_credentials.go:35,67,97` |
| `SetSOPIN`, `SetUserPIN`, `ChangeSOPIN`, `ChangeUserPIN`, `VerifySOPIN`, `VerifyUserPIN`, `GetLockoutStatus`, `ResetLockout` | `qrdbsdk.IdentityIsSystemTenant` (#1227) | `pkg/xkms/servicer_pin.go:46,58,70,82,94,106,118,146` |
| `ListPIVSlots`, `GetPIVCertificate`, `StorePIVCertificate`, `DeletePIVCertificate`, `GeneratePIVKey`, `ImportPIVCertificate`, `ExportPIVCertificate`, `GeneratePIVCSR` | `qrdbsdk.IdentityIsSystemTenant` (#1227) | `pkg/xkms/servicer_piv.go:34,43,52,61,70,79,88,97` |
| `TrustRoot*` | `qrdbsdk.IdentityIsSystemTenant` | `pkg/xkms/servicer_trust_roots.go:42` |
| `GetTenantTPMMode`, `SetTenantTPMMode`, `TenantVTPMStatus` / `Start` / `Stop` | `qrdbsdk.IdentityIsSystemTenant` | `pkg/xkms/servicer_tpm_policy.go:53` |
| `TPMPolicy*`, `TPMObjectPolicy` | `ownTenant` (every caller, the system tenant included, acts on its own tenant) | `pkg/xkms/servicer_tpm_policy.go:40` |

The platform-scoped rows are reached on every transport only through the
service: the REST handlers (`pkg/api/rest/seal_store_handlers.go`,
`handlers_credentials.go`, `handlers_pin.go`, `handlers_piv.go`), the
gRPC/Unix handlers (`pkg/api/grpc/service_seal_store.go`,
`service_credentials.go`, `service_pin.go`, `service_piv.go`) and the MCP
handlers (`pkg/api/mcp/handlers_seal_store.go`, `handlers_credentials.go`,
`handlers_pin.go`, `handlers_piv.go`) hold the `XKMSService` and never the
store, PIN backend, credential service or package-level PIV functions.
`rest.Config` and `mcp.Config` do not carry those subsystems.

SSH assets take the same rule one level down, in the SSH service rather than
`XKMSService` (go-xkms#1230). Their address is `(scope, owner, name)`, and
the owner may be a user as well as a tenant, so `pkg/ssh/tenancy` binds it:
an identity owns `scope=tenant` only for `owner == identity.TenantID` and
`scope=user` only for `owner == identity.Subject`, and a `scope=service`
asset needs a caller that holds `ssh:service`. This binds a system-tenant
identity too — there is no
platform caller that owns every address (go-xkms#1406), and a request with no
identity is refused (`pkg/ssh/tenancy/client.go:278`, `:305`). The refusal, `*OwnerBindingError`
(`pkg/ssh/tenancy/errors.go:54`), is the SSH store's own not-found for the
address, verbatim — the SSH counterpart of `TenantBindingError`. Every
transport's SSH surface calls that one service (built by `tenancy.New`,
`pkg/compose/builders.go:405`);
none repeats the check. See
[`../ssh-keys/architecture.md`](../ssh-keys/architecture.md) §"Owner binding
and tenant partitions".
The ACME admin plane (`pkg/acme/admin`) is served by its own service, not
`XKMSService`, and carries its own binding with the same convention
(go-xkms#1225): `admitTenant` (`pkg/acme/admin/tenant_binding.go:106`), over
`auth.AdmitTenant`, and a `qrdbsdk.IdentityIsSystemTenant` check that refuses
with `*PlatformScopeError` (`:63`) for platform-only operations. Its
`*TenantBindingError` unwraps to that package's `ErrTenantNotFound` and reads
as a missing tenant. It also checks that a role or user belongs to the tenant
the path names before touching it, scopes ACME certificates, accounts and
orders by the caller's tenant, and binds the caller's tenant as the qrdb
context tenant at its authentication boundary (`pkg/acme/admin/auth.go:100`).
The full contract is in
[`../acme-issuance/engineering.md`](../acme-issuance/engineering.md#invariants).

### `pkg/auth/rolemembership.go` — role membership

```go
var ErrRoleNotResolved error

type RoleResolutionError struct {
	TenantID string
	Role     string
	Err      error
}

func NewRoleNameResolver(roles qrdbtransport.RoleClient) qrdbsdk.RoleNameResolver
```

Role membership is go-qrdb's decision: `qrdbsdk.HoldsSystemRole(ctx, svc,
tenantID, roleIDs, roleName)` reports whether the role identifiers hold the
named qrdb system role of the tenant. It resolves the name to the identifier
the role is persisted under through `svc` and matches identifiers, never
names, so a role name on the identity matches nothing. An empty tenant is the
system tenant, empty role identifiers and an unknown role are not a member,
and a nil `svc` is `*qrdbsdk.RoleResolverRequiredError`.

go-xkms keeps only the name lookup. `NewRoleNameResolver`
(`pkg/auth/rolemembership.go:62`) adapts the node's role client to
`qrdbsdk.RoleNameResolver`. Its `GetRoleByName` (`:81`) runs the lookup
under the tenant being asked about, returns `*qrdbsdk.RoleNotFoundError`
unchanged (not a member), and answers any other store failure, and a store
that returns no role or a role with no identifier (`ErrRoleNotResolved`,
`:27`), with `*RoleResolutionError` (`:34`). A nil role client yields a nil
resolver, so go-qrdb answers `*qrdbsdk.RoleResolverRequiredError`. Both
errors mean membership is unknown, and the caller must fail closed.

Use it only where the decision is role membership. go-xkms has no such call
site today: the shared-password administrator override, the one decision
that was membership, is the permission `passwords:administer_shared`,
decided through `Authorizer` (`XKMSService.checkSharedPasswordOwnership`,
`pkg/xkms/servicer_password.go:124`; #2681). Every decision is a
resource:action through `Authorizer`.

### `pkg/auth/permissions.go` — the xkms-owned vocabulary

go-qrdb owns the keys, certs, users, roles, passwords, ssh, pin, piv,
audit, admin status, ACME (`acme_accounts`, `acme_orders`, `acme_eab`) and
CA administration permissions: every gate on those families names the
go-qrdb SDK constant (`qrdbsdk.PermissionKeys*`, `PermissionCerts*`,
`PermissionUsers*`, `PermissionRoles*`, `PermissionPasswords*`,
`PermissionSSH*`, `PermissionPIN*`, `PermissionPIV*`, `PermissionAuditRead`,
`PermissionAdminStatus`, `PermissionACMEAccounts*`, `PermissionACMEOrders*`,
`PermissionACMEEAB*`, `PermissionCA*`), so those names are go-qrdb's own and
`authzscan.Permissions` lists the constants a gate may name.

The pairs go-qrdb's registry lacks are xkms module registrations
(pkg/apimodule), each declared once as a whole permission by the package
that checks it: `xkms.PermissionKeysUpdate` (`keys:update`,
`pkg/xkms/permissions_keys.go`: the seal store reseal, PKCS#11 state
compare-and-swap and platform secret reseal gates),
`xkms.PermissionCertsIssueService` (`certs:issue_service`,
`pkg/xkms/servicer_ca_spiffe.go`), `xkms.PermissionPasswordsAdministerShared`
(`passwords:administer_shared`, `pkg/xkms/servicer_password.go`) and
`sshtenancy.PermissionService` (`ssh:service`, `pkg/ssh/tenancy`).

`pkg/auth/permissions.go` keeps local `Resource*`/`Action*` constants for
the resources below, verbatim from the constants.

**Retained resource constants go-qrdb's registry also names:**
`acme_accounts`, `acme_eab`, `acme_orders`, `admin`, `audit`, `backends`,
`backup`, `ca`, `ceremony`, `credentials`, `device`, `seal`,
`tenant_barrier`, `tenants`, `trust`.

**Resource constants go-qrdb's registry does not name:**
`acme_device_configurations`, `acme_endorsements`,
`attestation_endorsements`, `attestation_reference_values`,
`attestation_signing_keys`, `attestation_verifier`, `barrier`, `bootstrap`,
`crypto_policy`, `oidc_credentials`, `peer_attestation`, `tpm_policy`,
`transparency_log`, `trust_roots`.

A local constant is not a claim to the permission's scope. go-qrdb declares
the scopes of the permissions it registers, and a module registration that
declares one again overwrites go-qrdb's decision. xkms declares only the
scopes it owns: `selfScopedPermissions` and `crossScopedPermissions` in
`pkg/apimodule/module_scopes.go`, which `TestModuleDeclaresOnlyItsOwnScopes`
keeps to names go-qrdb does not declare.

The ACME and CA administration permissions are go-qrdb's:
`qrdbsdk.PermissionACMEAccounts*` (`acme_accounts:list`, `:read`,
`:disable`), `qrdbsdk.PermissionACMEOrders*` (`acme_orders:list`, `:read`),
`qrdbsdk.PermissionACMEEAB*` (`acme_eab:list`, `:read`, `:create`,
`:delete`) and `qrdbsdk.PermissionCA*` (`ca:create`, `:list`, `:read`,
`:update`), and the routes and RPCs gate on those. `pkg/auth` still exports
`ResourceACMEAccounts`, `ResourceACMEOrders`, `ResourceACMEEAB`, `ResourceCA`,
`ResourceAudit`, `ActionDisable` and `ActionStatus` for callers outside the
gates; no gate names them (`TestVocabulary_KeepsTheExportsOutsideTheRow`).

**Actions:** `sign`, `verify`, `create`, `rotate`, `delete`, `list`, `get`,
`import`, `revoke`, `read`, `update`, `set_entitlements`, `set_quotas`,
`set_tpm_mode`, `publish_dane`, `auto_import_aia`, `pair`, `share`, `sync`,
`token`, `bind`, `capabilities`, `bootstrap`, `seal`, `unseal`,
`rekey`, `rotate_root_key`, `generate_recovery`, `recover_with_keys`,
`initialize_shamir`, `unseal-share`, `enable_encryption`, `init`,
`claim_cert`, `claim_share_begin`, `claim_share_complete`, `sign_csr`,
`enroll_custodian`, `revoke_custodian`, `submit`, `strategy`, `challenge`,
`restore`, `approve`, `waive_evidence`, `configure`, `append_external`,
`append_manifest_head`, `revoke_manifest_head`,
`append_manifest_declaration`, `revoke_manifest_declaration`,
`append_registry_revision`.

There is no cross-tenant audit action: go-qrdb v0.28 removed
`audit:read:cross`, and `TestAudit_NoCrossTenantRead`
(`pkg/auth/permissions_test.go`) fails if qrdb's registry knows it again.

### `pkg/xkms` — the service's Authorizer

```go
func (s *XKMSService) SetAuthorizer(a *auth.Authorizer)
```

The server passes it the transports' own Authorizer. The service uses it for
decisions the route gate cannot make, through `AuthorizeCaller` (a feature's
explicit permission below the gate, such as `ssh:service`). A nil Authorizer
is RBAC-disabled, as everywhere else.

A permission is a `resource:action` pair. A transport must never declare its
own resource or action string literal — `internal/authzscan` enforces this by
parsing a transport's own source (there is no separate QUIC transport) and rejecting a raw string literal or an unknown constant name
(see Test strategy). `internal/authzscan.Scan` covers the per-call-site
transports — gRPC's `s.authorize(...)` calls, REST's `routes.go` route-table
helper calls, and `pkg/acme/admin`'s `adminRoute`/`adminPermissionRoute`/`tenantRoute`/`tenantPermissionRoute`/`tenantReachRoute`
route-table entries (`pkg/acme/admin/routes.go:152-248`) —
`internal/authzscan.ScanMap` covers the `handle(...)` registrations in MCP's
`rpcMethods` table directly, and `pkg/api/authz_consistency_test` cross-checks all three
against a hand-built capability table so the same capability cannot require
different permissions on different transports (go-xkms#1232).

### `cmd/xkmsctl/user.go` — CLI role names

xkmsctl defines no role type of its own. `user register --role` sends the
role name as given (`cmd/xkmsctl/user.go:207-210`): a built-in name
(`qrdbsdk.RoleNameSO`…`RoleNameAuditor`) or a custom role the tenant holds.
The CLI does not validate it; the server resolves the name and refuses one
the tenant does not hold (`*ErrUnknownRole`). The default is
`qrdbsdk.RoleNameUser`, and the first user registered is always
`qrdbsdk.RoleNameAdmin` (`cmd/xkmsctl/user.go:217-219`).

### `pkg/apimodule/module_scopes.go` — the permissions xkms alone scopes

Since go-qrdb#504 removed the implicit default, every permission must
declare a tenancy scope (`self` / `self-strict` / `tenant-only` / `cross`) or the authorizer
refuses it. qrdb declares the scope of its own canonical vocabulary; xkms
declares scope **only** for the resource:action pairs it alone owns, each
named one by one.

`selfScopedPermissions` declares these `ScopeSelf`:

| Resource | Actions |
|---|---|
| `keys` | `update` (PKCS#11 state compare-and-swap, seal store reseal), `health`, `algorithms`, `derive_ecdh_secure`, `generate_ephemeral_ecdh`, `use_resident`, `destroy_resident`, `webauthn_begin_registration`, `webauthn_finish_registration`, `webauthn_begin_authentication`, `webauthn_finish_authentication`, `invite_get`, `invite_begin_registration`, `invite_finish_registration`, `invite_activate_piv` |
| `bootstrap` | `read` |
| `tpm_policy` | `create`, `get`, `list`, `update`, `revoke`, `verify`, `delete`, `rotate` |
| `oidc_credentials` | `create`, `get`, `list`, `update`, `delete`, `token` |
| `peer_attestation` | `challenge`, `submit` |
| `ssh` | `service` |
| `certs` | `issue_service` |
| `attestation_signing_keys` | `bind`, `get`, `list`, `sign` |
| `attestation_endorsements` | `create`, `delete`, `list` |
| `attestation_reference_values` | `create`, `delete`, `get`, `list` |
| `attestation_verifier` | `verify` |
| `transparency_log` | `get`, `append_external`, `append_manifest_head`, `revoke_manifest_head`, `append_manifest_declaration`, `revoke_manifest_declaration`, `append_registry_revision` |
| `passwords` | `administer_shared` |
| `acme_endorsements` | `approve`, `waive_evidence` |
| `acme_device_configurations` | `configure` |
| `crypto_policy` | `get`, `update` |

`crossScopedPermissions` declares these `ScopeCross`, so only a system-tenant
identity can use them: `tenants:set_tpm_mode`; `trust_roots` `list`, `get`,
`import`, `update` and `delete`; `trust:publish_dane` and
`trust:auto_import_aia`.

go-xkms#1249 retired `keys:read` and `keys:write`: the PKCS#11 state store
and the platform-sealed store now carry the ordinary per-verb
`keys:create`/`get`/`list`/`delete` actions qrdb itself declares scope for
on every transport. `keys:update` (the compare-and-swap and
reseal-in-place operations) stays an xkms name, because qrdb does not declare
it.

### `pkg/apimodule/module_grants.go` — what xkms grants, and to whom

```go
func RegisterRoleGrants()      // runs once, before the embedded node seeds roles
func modulePermissions() []qrdbsdk.Permission
```

`modulePermissions` derives the full set of resource:action pairs xkms
declares, from **three** surfaces: the REST route table (`xkmsrest.Routes()`),
the MCP method specs (`xkmsmcp.ModuleMethods()`), and the
`qrdb.v1.permission` proto option on the `xkmsv1` gRPC service descriptors —
so a new RPC/route/tool is granted the moment it is declared. It adds the
permissions no route declares: those checked below the gate, the `trust` write
verbs, the device permissions, the shared-password override, the ACME
endorsement approval and the ACME device configuration.

`RegisterRoleGrants` then, in this fixed order (permission → scope →
governance duty → grant, because the authorizer resolves scope before consulting a grant):

1. Registers every derived permission into qrdb's global registry.
2. Declares the tenancy scopes of the xkms-owned permissions: self-scoped and
   cross-tenant.
3. Declares the xkms permissions that count as governance duty.
4. Grants each built-in role its own set. `Admin` gets every module
   permission. `Owner` gets no grant from xkms, because go-qrdb already gives
   it every registered permission.

| Role | Granted by xkms |
|---|---|
| Admin | Every module permission |
| Owner | Nothing here; go-qrdb gives it every registered permission |
| Security Officer | `passwords:administer_shared` only |
| Operator | `oidc_credentials` get, list and token; `ssh:service`; the `transparency_log` append and revoke actions; the Auditor set; peer-attestation challenge and submit |
| User | `passwords` write and delete; `oidc_credentials` get, list and token; `keys:health` and `keys:algorithms`; every `transparency_log` action; peer-attestation challenge and submit |
| Auditor | `keys:health` and `keys:algorithms`; `bootstrap:read`; `tpm_policy` get, list and verify; `trust_roots` list and get; `crypto_policy:get`; `transparency_log:get` |

The function is exported so that `xkmsd init` seeds the same grants as the
running daemon. A role also holds whatever go-qrdb's own built-in role
definitions assign for the permission names xkms shares with it (for example
`keys:sign`); those live in go-qrdb's `pkg/permission/builtin_role_grants.go`.

## Invariants

- **xkms registers no parallel resource/action vocabulary.** A gate on a
  family go-qrdb owns names the go-qrdb SDK constant
  (`qrdbsdk.Permission*`); the pairs go-qrdb's registry lacks
  (`keys:update` and the other xkms-owned `keys:*` names,
  `certs:issue_service`, `passwords:administer_shared`, `ssh:service`) and the xkms-only resources in `pkg/auth/permissions.go`
  are registered into that same registry as module registrations — never
  checked against a separate local table.
- **Scope declaration order matters and is enforced in code.** Permissions,
  then scopes, then grants — reversing it breaks token issuance for any
  identity holding a not-yet-scoped permission.
- **`RegisterPermissionScope` overwrites and runs after qrdb's own
  `init()`.** Re-declaring a name qrdb already scopes would silently
  override an upstream decision; `pkg/apimodule/module_scopes_test.go`
  (`TestModuleDeclaresOnlyItsOwnScopes`) is the build gate against that.
- **A route/RPC/tool's permission must be a go-qrdb SDK constant, an
  xkms-owned whole permission (`xkms.Permission*`) or a pair of `pkg/auth`
  constants, never string literals**, on every transport — enforced by
  `internal/authzscan`, which scans gRPC's, REST's, and `pkg/acme/admin`'s
  call sites (`authzscan.Scan`) and the `handle(...)` registrations in MCP's
  `rpcMethods` table directly (`authzscan.ScanMap`). `pkg/api/rest/authz_golden_test.go` pins
  REST's table.
- **The same capability requires the same permission on every transport
  that exposes it.** `pkg/api/authz_consistency_test` cross-checks a
  hand-built capability table against all three transports' own golden
  tables and allowlists no violations.
- **A tenant named in a request is never the target tenant.** The gate
  resolves a self-scope permission against the caller's own tenant, so a
  handler that forwards a request tenant to a store or query escapes it. The
  service derives the tenant from the identity, as `pkcs11StateScope`
  does. A transport must not do this itself, and must not
  forward a request tenant unexamined.
- **The mTLS authenticator enforces qrdb's permitted-method policy.** A
  certificate that resolves to an active account is refused when the
  account's `AuthMethods` (qrdb `User.AuthMethods`) is non-empty and does not
  name `mtls` (`qrdbsdk.MethodMTLS`). `QRDBUserStore` projects the policy onto
  `MTLSUser.AuthMethods` (`pkg/auth/qrdb_userstore.go:68`);
  `MTLSAuthenticator.userIdentity` checks it after the enabled check
  (`pkg/auth/mtls.go`) with go-qrdb's own `qrdbsdk.CheckAuthMethod` -- the
  function qrdb's authentication middleware runs, so xkms carries no copy of
  the rule: an **empty policy states no restriction**, the method and every
  stored entry are compared in `qrdbsdk.CanonicalAuthMethod` form (trimmed,
  lowercased; a stored entry is not checked against the vocabulary, so a
  legacy entry still matches), and a blank method matches nothing and is
  refused. A refused
  account is never admitted through the certificate-field fallback that
  serves certificates when no `UserStore` is configured — a `UserStore`
  configuration never falls back to certificate fields at all, whether the
  refusal is disablement, policy exclusion, or an unbound certificate.
  The WebAuthn relying party applies the same `qrdbsdk.CheckAuthMethod` with
  `qrdbsdk.MethodWebAuthn`, and the PIV login (`POST /api/v1/auth/login/piv`) with
  `qrdbsdk.MethodPIV` -- distinct from `mtls`, so an account can be permitted
  one without the other (go-xkms#1095) -- alongside the lifecycle check, through
  `webauthn.CheckAccountStanding` (go-xkms#1298; see
  [webauthn/engineering.md](../webauthn/engineering.md)).
- **A tenant ID taken from a request is bound in `XKMSService`, never in a
  transport.** The RBAC gate cannot do it (see `Authorize` above); a
  transport-level copy is a second owner that drifts. A new service method
  that targets a caller-supplied tenant calls `ownTenant` (or checks
  `qrdbsdk.IdentityIsSystemTenant`) and gets a row in the table above.
- **Plan management is platform-only.** Entitlements and quotas are gated on
  qrdb's dedicated `tenants:set_entitlements` / `tenants:set_quotas`
  (`pkg/auth/permissions.go:245-246`), never `tenants:update`, on every
  transport: `pkg/api/rest/routes.go:401-402`, `pkg/api/mcp/server.go:436-437`,
  `pkg/api/grpc/service_tenant.go:313,339`, and the
  `qrdb.v1.permission` options at `pkg/api/grpc/proto/xkmsv1/xkms.proto:777,784`.
  Both permissions are `ScopeCross` in qrdb, so the RBAC gate admits only a
  system-tenant identity. The service checks
  `qrdbsdk.IdentityIsSystemTenant` as well.
- **Platform-global state is platform-only.** The sealed platform store and
  the backend credentials in it, the token PINs and the server's PIV card
  belong to no tenant, and their permissions (`keys:*`, `credentials:*`,
  `pin:*`, `piv:*`) are self-scoped, so a tenant-local Admin
  passes the gate for all of them (go-xkms#1226, #1227). Each service method
  checks `qrdbsdk.IdentityIsSystemTenant` before it touches the subsystem, and each
  transport reaches the subsystem only through that method. A new operation
  on one of these subsystems adds a row to the table above and an entry to
  `platformScopedOps` (`pkg/xkms/platform_scope_test.go`).
- **No authorization decision compares `Identity.Roles` against a role
  name.** Identities carry role identifiers, so a name comparison never
  matches a real grant and does match an unverified token claim
  (go-xkms#1074). `Identity.HasRole` is go-qrdb's and does exactly that, so
  the `forbidigo` rule at `.golangci.yml:128` forbids calling it anywhere in
  the module. Role membership goes through go-qrdb's
  `qrdbsdk.HoldsSystemRole`.
- **Servicers do not repeat the gate's decision.** The declared permission is
  enforced once, at the transport, before dispatch. `XKMSService.SignCSR`
  (`pkg/xkms/servicer_ca.go:155`) does not check `certs:issue` again. A
  servicer asks the same `Authorizer` only for what the gate cannot see in the
  request: `certs:issue_service` for a service SPIFFE identity, `ssh:service`
  for a service-scoped SSH asset, and `passwords:administer_shared` for a
  shared entry the caller does not own.
- **No role is exempt from tenant scoping, and no tenant either.**
  `tenantgate.Access` consults no role: a nil or system-tenant identity
  passes it with no tenant barrier (`pkg/api/tenantgate/tenantgate.go:116`),
  and that grants no reach — the service binding and `pkg/scope` still
  confine it to the system tenant (go-xkms#1406). `auth.IsCrossTenant` is
  left only for tenant IAM administration in `pkg/acme/admin`.
- **Role reassignment after user creation does not exist.** `roleNameToID`
  runs once, at `CreateUser`; there is no update path.
- **With a `UserStore` configured, an mTLS identity is always a bound,
  enabled, permitted user's.** `MTLSAuthenticator.userIdentity`
  (`pkg/auth/mtls.go:238`) builds the identity only from a user record that
  is bound, enabled, and whose permitted-method policy allows `mtls`. An
  unbound certificate (qrdb's typed `UserNotFoundError`) is refused with
  `ErrCertNotBound` (`pkg/auth/mtls.go:246-248`). Any other store error
  (sealed tenant barrier, failed index read, unreachable remote) fails
  closed as `*UserLookupError` (`pkg/auth/mtls.go:250`). None of these falls
  back to the certificate's fields. That identity would carry the
  certificate's CN as `Subject` and the tenant it names as `TenantID`. The
  service scopes per-user state on that pair (the password vault,
  `pkg/xkms/servicer_password.go:61`), and with RBAC disabled nothing
  else stands between it and the handler. During an outage it would also
  admit an account the store would have refused. Only an authenticator built
  without a store (`pkg/auth/mtls.go:221-224`, used when no qrdb identity plane
  is hosted) derives an identity from certificate fields: the subject is
  the CN, else the first DNS SAN, else the serial (`defaultExtractSubject`,
  `mtls.go:345`); the tenant comes from `qrdbsdk.TenantFromClientCert`
  (`certIdentity`, `mtls.go:288`), which needs the first OU and the trust
  domain of the workload SPIFFE ID to name the same tenant and refuses the
  certificate otherwise; and it carries no roles, so with RBAC enabled it holds
  no grants.

- **The OIDC authenticator bounds what it reads from the identity
  provider.** The discovery document, the JWKS and the userinfo response are
  each read through `readOIDCResponse` (`pkg/auth/oidc.go:50`), which
  refuses a body over 1 MiB (`maxOIDCResponseBytes`, `oidc.go:46`) with
  `ErrOIDCResponseTooLarge` (`oidc.go:94`) instead of buffering it.

## Error semantics

| Error | Where | Meaning |
|---|---|---|
| `ErrUnauthenticated` | `pkg/auth/errors.go` | `Authorize` called with a nil identity while enabled |
| `*qrdbsdk.AuthMethodNotPermittedError{Username, TenantID, Method, Permitted}` | go-qrdb `sdk/go` | the certificate resolved to an active account whose permitted-method policy excludes `mtls`; it is qrdb's own error type, the one its middleware returns, so a refusal reads the same on every plane |
| `ErrCertNotBound` | `pkg/auth/errors.go:45` | mTLS authenticator with a `UserStore`: the client certificate's SPKI thumbprint is bound to no user. The request is unauthenticated (REST 401), and the gate never runs |
| `*UserLookupError{Err}` | `pkg/auth/errors.go:62` | mTLS authenticator with a `UserStore`: the store failed for any reason other than a definite not-found. It fails closed, and `Err` carries the store's error |
| `*xkms.TenantBindingError` | `pkg/xkms/tenant_binding.go:36` | a tenant-scoped caller named another tenant (or the system scope), or asked for a plan change; unwraps to `qrdbsdk.ErrTenantMissing` and renders as not-found on every transport |
| qrdb's `PermissionDeniedError` | returned by `rbac.Authorize` | grant missing, or tenant scope gate rejects the request |
| `ErrAuthorizerRequired` | `pkg/api/rest/errors.go` | `rest.NewServer` refuses to construct when `EnableRBAC` is true but no usable authorizer was supplied — fails closed at construction, never falls back to allow-all |
| `*ErrUnknownRole{Role}` | `pkg/xkms/errors.go` | `CreateUser`'s role name does not match any existing qrdb role, wrapped in `*ErrUserOperation{Operation: "resolve role"}` |
| `*qrdbsdk.RoleResolverRequiredError` | go-qrdb sdk/go | `qrdbsdk.HoldsSystemRole` given no resolver (`NewRoleNameResolver(nil)`): membership unknown, fail closed |
| `*RoleResolutionError{TenantID, Role, Err}` | `pkg/auth/rolemembership.go:34` | the role store could not resolve the system role's identifier |

**The client never sees the error text above verbatim** (go-xkms#1103). Every
transport's gate translates a denial into a fixed, generic message —
`ErrAccessDenied`/`ErrAuthenticationRequired` on gRPC
(`pkg/api/grpc/service.go`), `"Access denied: insufficient permissions"`/
`"Authentication required"` on REST (`pkg/api/rest/rbac_middleware.go`) — and
records the real cause server-side instead: gRPC's `Service.authorize` in the
audit event's `Details["reason"]` (see Observability), REST's
`RBACMiddleware` via `slog.Warn`. `pkg/api/grpc/server.go`'s authentication
interceptors follow the same split one level up the stack, before an
identity even reaches `authorize`: a rejected credential (a user-store or
barrier failure, or why a certificate was refused) becomes the fixed
`errAuthenticationFailed` ("authentication failed") on the wire, logged via
`s.logger.Warn` server-side.

MCP fails closed the same way REST does: `mcp.NewServer` refuses to start
serving when RBAC is enabled without a usable authorizer, rather than
silently running with RBAC believed-enabled-but-not-enforced (comment,
`pkg/server/server.go`).

## Configuration

```go
type AuthConfig struct {
	Enabled    bool `yaml:"enabled"`
	Type       string `yaml:"type"` // mtls, jwt, composite
	EnableRBAC bool `yaml:"enable_rbac"`
	// ...
}
```

`auth.enable_rbac` defaults to `false` (no default set in `Defaults()`).
Environment variable: `XKMS_AUTH_ENABLE_RBAC` (the general `XKMS_<PATH>`
rule). RBAC works with every datastore configuration (standalone or
remote) now that every deployment is qrdb-backed — see architecture.md and
[`../datastore/engineering.md`](../datastore/engineering.md).

```yaml
datastore:
  engine: "pebble"
auth:
  enabled: true
  type: mtls
  enable_rbac: true
```

`Server.initializeAuthorization` (`pkg/server/server.go`):

```go
if s.config.Auth.EnableRBAC && s.qrdbClient != nil {
	// node is s.qrdbNode.Authorizer(), nil without an embedded node
	s.rbacAuthorizer = newNodeAuthorizer(s.qrdbClient.RBAC(), node)
} else {
	s.rbacAuthorizer = nil // "RBAC enabled but no qrdb identity plane" warns; otherwise "disabled (allow all)"
}
```

`newNodeAuthorizer` (`pkg/server/rbac_node.go:39`) lets the node's own go-qrdb
authorizer decide on the caller's full identity, token scope permissions and
role bindings included. The SDK RBAC client lists permissions, and decides only
when there is no node authorizer.

This warning path is reachable only by an embedded or test caller that
constructs `pkg/server` directly without a qrdb client and with
`enable_rbac: true`. Every `datastore.mode` gives `cmd/xkmsd` one.

## Transport enforcement

| Transport | Gate | Notes |
|---|---|---|
| REST | `RBACMiddleware.RequirePermission(resource, action)` (`pkg/api/rest/rbac_middleware.go`), applied per `RouteSpec` in `pkg/api/rest/routes.go` where `Auth == RouteAuthPermission`, ahead of the route's body bound (`pkg/api/rest/server.go:600-602`), so a denied caller gets 403 before its body is read | table-driven; a route's `Enabled` guard can also remove it entirely when its subsystem is unconfigured |
| gRPC | `Service.authorize(ctx, resource, action, resourceID)` (`pkg/api/grpc/service.go`) | emits an `audit.Event` (`Outcome: OutcomeAllow`/`OutcomeDeny`) on every call — see Observability |
| QUIC | Same as REST — HTTP/3 on the unified REST listener, no separate package | |
| MCP | `Server.authorizeMethod` (`pkg/api/mcp/authz.go`), reading the permission each `rpcMethods` entry registers with `handle` (`pkg/api/mcp/server.go`) | fails closed at `NewServer` if RBAC is enabled without a usable authorizer |

Authentication is mandatory on every transport whether or not RBAC is
enabled; RBAC only governs authorization once an identity is established.

MCP reports a missing identity as JSON-RPC `-32002` and a missing grant as
`-32003` (`ErrCodeUnauthorized`, `ErrCodeForbidden`,
`pkg/api/mcp/types.go:65`, `:72`). The only public methods are `health`,
`xkms.algorithms`, `invite.get` and `invite.pivActivate`, the same ones REST
serves unauthenticated; they are the only entries registered with
`handlePublic` (`pkg/api/mcp/server.go:253`, `:259`, `:470-471`). A method
missing from `rpcMethods` has no handler, so it is refused as
`ErrCodeMethodNotFound`; there is no dispatchable method without a
permission.

On xkmsd's unified MCP server (go-qrdb v0.59) only `xkms_health` and
`xkms_algorithms` are anonymous tools (`apimodule.Module.PublicMCPTools`).
The invitation methods are not served as MCP tools there
(`mcpUnservedPublicMethods`, `pkg/apimodule/module_mcp.go`): go-qrdb's MCP host
rate-limits only its own public verbs, so an anonymous `xkms_invite_get`
would skip the auth rate limiter the REST `/api/v1/invites` routes sit
behind.

## Role assignment mechanism

There is exactly one entry point: `xkmsctl user register <username> --role
<name>` (`cmd/xkmsctl/user.go`), or the admin-enrollment commands
(`cmd/xkmsctl/admin.go`), which always assign
`qrdbsdk.RoleNameAdmin`. Server-side,
`XKMSService.CreateUser` (`pkg/xkms/servicer_user.go`) resolves the role
name to a qrdb role ID: a built-in name through `qrdbsdk.SystemRoleID`, any
other name through `RoleClient.GetRoleByName` in the user's tenant. The role
must already exist; an unknown name is refused with `ErrUnknownRole`. The
**first** user ever registered always receives `admin`, regardless of
`--role`. There is no `xkmsctl user assign-role` or equivalent, and
`xkmsctl user update` only toggles `--enable`/`--disable`
(`pkg/api/rest/user_handlers.go:handleEnableUser`/`handleDisableUser`,
`POST /api/v1/users/{username}/enable`/`.../disable`, no body).

For mTLS, `xkmsctl admin create <username> --method mtls --cert-file
<pem>` creates the user and binds the certificate in one step: the binding
holds the certificate's SPKI thumbprint (`qrdbsdk.ComputeSPKIThumbprint`,
`cmd/xkmsctl/admin.go:204`) and its `NotAfter` (`:249-250`), so a reissued
certificate for the same key still resolves. Enrolling from a PKCS#11
token (`--pkcs11-module`) is not supported: the command refuses the flag.

Role CRUD (defining a **custom** role beyond the built-ins) is reachable
only through the embedded Go SDK:

```go
import xkms "github.com/jeremyhahn/go-xkms/sdk/go"

ac := xkms.Auth(qrdbClient) // qrdbClient backed by the embedded node
ac.Roles()       // qrdb RoleClient: CreateRole, GetRole, UpdateRole, DeleteRole, ListRoles, AssignRole, ...
ac.Permissions() // qrdb PermissionClient: the permission registry
ac.RBAC()        // qrdb RBACClient: Authorize, ListPermissions
```

(`sdk/go/auth.go:Auth`.) xkms contributes no CLI verb, REST route, gRPC RPC,
or MCP tool for role CRUD; every accessor above is qrdb's own client,
re-exported verbatim so a downstream consumer needs a single import.

## Test strategy

- **Unit** — `pkg/auth` (authorizer, permissions; `mtls_authmethod_test.go`
  pins the permitted-method policy, including the empty-policy case, through
  the production `QRDBUserStore` and `MTLSAuthenticator`); `pkg/apimodule/module_scopes_test.go`
  (`TestEveryModulePermissionDeclaresItsScope`, `TestModuleDeclaresOnlyItsOwnScopes`,
  `TestModuleScopeDeclarationsAreAllContributed`, `TestUndeclaredPermissionHasNoScope`).
- **Vocabulary consistency** — `internal/authzscan` builds a checked-in
  resource:action table from each transport's own source, rejecting a raw
  string literal or an unrecognized `pkg/auth` constant name:
  `pkg/api/grpc/authz_golden_test.go` (gRPC's `authorize` call sites),
  `pkg/api/rest/authz_golden_test.go` (REST's `routes.go` route-table helper
  calls), `pkg/acme/admin/authz_golden_test.go` (the route-table entries), and
  `pkg/api/mcp/authz_golden_test.go` (the `handle(...)` registrations in
  `rpcMethods`, via `authzscan.ScanMap`). `internal/authzscan/authzscan_test.go` covers the scanner
  itself, including the raw-literal and unknown-constant rejection paths.
- **Cross-transport consistency** — `pkg/api/authz_consistency_test`
  (`TestCapabilities_RequireSamePermissionOnEveryTransport`) re-derives the
  gRPC, REST, and MCP tables with `internal/authzscan` and asserts every
  capability named in its `canonicalCapabilities` table resolves to the
  identical `resource:action` pair on every transport that exposes it, so a
  capability that drifts on only one transport fails even though that
  transport's own golden test still passes.
- **Request-tenant confinement** — `pkg/xkms/servicer_pkcs11state_tenant_test.go`.
- **Tenant binding** — `pkg/xkms/tenant_binding_test.go` drives the service
  layer against go-qrdb's real TenantService over an in-memory barrier:
  tenant A → B refused as not-found for get, delete and both plan changes; the refusal equals a genuine miss; A → A
  allowed except plan changes; the system (or an absent) identity reaches
  every tenant record but is refused every other tenant's target
  (`TestAdmitTenantRecord_SystemOwnsTheRegistry`,
  `TestOwnTenant_ConfinesEveryCaller`); `ListTenants` is filtered; `SignCSR` binds
  its target (`TestSignCSR_TenantBinding`). Transport mapping to not-found is pinned per transport:
  `pkg/api/rest/handlers_tenant_test.go`
  (`TestTenantHandlers_CrossTenantRefusalMatchesGenuineMiss`,
  `TestTenantHandlers_PlanChangeRefusedForTenantScope`),
  `pkg/api/grpc/service_tenant_isolation_test.go`
  (`TestTenantRPCs_CrossTenantBinding`), and
  `pkg/api/mcp/handlers_tenant_admin_test.go`
  (`TestHandleGetTenant_CrossTenantRefusalMatchesGenuineMiss`,
  `TestHandleUpdateTenantPlan_TenantScopedRefused`).
- **Role identifiers, against a real node** — `testutil.NewFirstBootNode`
  (`pkg/testutil/firstbootnode.go:53`) boots an in-memory qrdb node and runs
  qrdb's own first-boot. `ProvisionTenant` (`:103`) adds a tenant with its
  own built-in roles, and `RoleID` (`:144`) reads back the identifier a
  seeded user record would carry. The tests built on it check each
  operation that depends on role membership. A seeded Admin (or SO) identifier is allowed, a
  lesser role is refused, and a name-bearing identity gets nothing:
  `pkg/auth/rolemembership_test.go`,
  `pkg/xkms/servicer_password_test.go` (`TestCheckSharedPasswordOwnership_*`,
  `TestPassword{Update,Delete}_SharedOwnership*`),
  `pkg/xkms/servicer_ca_test.go` (`TestSignCSR_SeededAdminRoleIDSigns`),
  `pkg/api/mcp/authz_roleid_test.go` (`certs:issue` at the gate, `TestSignCSR_SeededAdminRoleIDAdmitted`), and
  `pkg/api/tenantgate/tenantgate_test.go`. A fake that grants by role name
  cannot catch this class of defect: in the fake, the name and the
  identifier are the same string.
- **Makefile targets** — `test-auth`, `coverage-auth`.

## authz-claim-roles

The detail behind the `authz-claim-roles` row of [SPEC.md](../SPEC.md).

Every path takes the token's roles from the bound go-qrdb user:

- WebAuthn login mints the bound user's role IDs (`identityFor` in
  `pkg/api/rest/host.go`, `materialize` in `pkg/webauthn/qrdb_userstore.go`).
  Tests: `TestWebAuthnTokenAdapter_IdentityCarriesQRDBRoleIDs`,
  `TestWebAuthnTokenAdapter_IgnoresDuckTypedRole` and
  `TestQRDBAdapter_GetByIDCarriesRoleIDs`.
- OIDC reads no role, group or realm/resource-access claim (`claimsToIdentity`
  in `pkg/auth/oidc.go`). Test: `TestOIDCAuthenticator_IgnoresIdPRoleClaims`.
- An external-issuer JWT authenticates its subject with no roles
  (`pkg/auth/jwt.go`). Test:
  `TestJWTAuthenticator_ExternalIssuerGrantsNoClaimRoles`.
- The loopback token binds to go-qrdb's bootstrap admin and takes that user's
  tenant and role IDs on each request (`pkg/auth/statictoken.go`);
  `desktopOwnerIdentity` in `pkg/server/loopback/loopback.go` carries no
  roles. Tests: `TestStaticToken_RolesComeFromBoundQRDBUser`,
  `TestStaticToken_RefusesUnboundSubject` and
  `TestDesktopOwnerIdentity_HoldsSystemAdminRoleID`.
- The ACME admin JWT binds to the go-qrdb user its claims name and carries
  that user's tenant and role IDs, never its `roles` claim
  (`pkg/acme/admin/auth.go`); an unbound subject is refused with 401. Tests:
  `TestAuthMiddleware_ValidToken` and
  `TestAuthMiddleware_RefusesUnboundSubject`.

The `roles` claim that `pkg/auth/token/issuer.go` mints is therefore the bound
user's role IDs.

Parent: `authz-tenant-iam`.

## Observability

gRPC's `Service.authorize` (`pkg/api/grpc/service.go`) emits a structured
`audit.Event{Subject, Action, Resource, ResourceID, Outcome, Details:
{"transport": "grpc"}}` on **every** authorization decision, allow or deny.
On deny, `Details["reason"]` additionally carries the denying error's text
(the qrdb `PermissionDeniedError` or `ErrUnauthenticated`'s message) —
that is the only place the reason is recorded; the client response carries
only the fixed generic message (go-xkms#1103, see Error semantics).
REST's `RBACMiddleware` and MCP's authorization gate log via structured
`slog` (`Warn` on denial, `Debug` on grant) but do not construct an
`audit.Event` record — verified: neither `pkg/api/rest/rbac_middleware.go`
nor `pkg/api/mcp/authz.go` references the `audit` package. This is an
asymmetry across transports worth knowing about if you are building
detection on the `audit.Event` stream specifically rather than on logs.
