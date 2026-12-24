# Acceptance: authz-tenant-iam (SPEC row, issue #2612)

Row (docs/SPEC.md:79): tenant users and roles are administered only through
go-qrdb. `bindTenantIAM` and the gRPC `CreateUser` forwarding
`req.TenantId` must not let a system-tenant admin administer another
tenant's users and roles; go-xkms keeps no roles, permissions or
authorization checks beside go-qrdb's one IAM/RBAC model.

Audit of main at e108af114 (2026-12-23, go-qrdb v0.59.1-alpha): items 1-6
shipped to main with #2680, #2739 and #2919; every line reference in the
table is to that commit, plus
`TestNewServer_ServiceDecidesForeignTenantOnHostTarget`, which #3730 added.

| # | Item | State | Evidence |
|---|---|---|---|
| 1 | ACME admin tenant IAM methods carry no go-xkms admission rule: `bindTenantIAM` only binds the target tenant and go-qrdb decides the call | MET | pkg/acme/admin/tenant_binding.go:122; `TestBindTenantIAM_ForeignTenantLeftToQRDB` pkg/acme/admin/tenant_binding_test.go:828 |
| 2 | A system-tenant admin cannot create, read, update, delete or list another tenant's roles and users through the ACME admin service, and that tenant is left intact | MET | `TestTenantBinding_SystemTenantAdminRefusedTenantIAM` pkg/acme/admin/tenant_binding_test.go:436; `TestTenantBinding_ForeignRoleAndUserUnderOwnTenant` :274 |
| 3 | A tenant-bound caller naming another tenant's users and roles is refused by go-qrdb, answered as Tenant not found on REST | MET | `TestTenantBinding_ForeignTenantRefusedAsNotFound` pkg/acme/admin/tenant_binding_test.go:131; `TestTenantHandlers_ForeignTenantAnswersNotFound` :724 |
| 4 | `CreateUser` in a named foreign tenant is go-qrdb's decision on that tenant, on every path, whatever the own-tenant RBAC setting. `authorizeTenant` (pkg/xkms/service.go:561) refuses it when no target authorizer is wired, and otherwise asks the target authorizer for `users:create` on the named tenant before the users client runs; the users client then enforces go-qrdb's tenant boundary on what the target admits. xkmsd wires the host's target authorizer onto the service it composes (`wireServiceAuthorization` pkg/server/rbac_node.go:54), and the module's self-built service gets it in `hostStores` whatever authorizer the host set | MET | pkg/xkms/servicer_user.go:158 (`authorizeAudited`); `TestCreateUser_ForeignTenantRefusedWithoutTarget`, `TestCreateUser_ForeignTenantDecidedByTarget`, `TestCreateUser_ForeignTenantRBACDisabled` pkg/xkms/servicer_user_tenant_authz_test.go:20, :35, :62; `TestWireServiceAuthorization_DaemonForeignCreateAskedOfHostTarget`, `TestWireServiceAuthorization_NoHostTargetRefusesForeignCreate` pkg/server/service_tenant_target_test.go:78, :141; `TestNewServer_ServiceDecidesForeignTenantOnHostTarget` :111 (xkmsd's production constructor: the host's own authorizer decides, by go-qrdb's self-scope rule) |
| 5 | gRPC `CreateUser` forwarding `req.TenantId` (pkg/api/grpc/service_user.go:61) does not let a system-tenant admin create a user in another tenant, and answers go-qrdb's refusal as the caller's | MET | `createUserErrorCode` pkg/api/grpc/service_user.go:258 maps `CrossTenantDeniedError` to `PermissionDenied` (was `Internal` before #2919); `TestCreateUser_CrossTenantDeniedIsPermissionDenied` pkg/api/grpc/service_user_cross_tenant_test.go:60 (mapping); `TestCreateUser_CrossTenantRealNodeRefused` :94 (admitting target, real go-qrdb users client, provisioned tenant-b: refused, and tenant-b lists no such user) |
| 6 | The same holds over REST and MCP, past an admitting target authorizer | MET | `TestHandleCreateUser_CrossTenantDeniedIsForbidden` pkg/api/rest/user_handlers_invite_authz_test.go:65 and pkg/api/mcp/handlers_user_invite_authz_test.go:59 (the users client receives the create; its refusal is answered 403 / Forbidden); `TestHSMDeviceNode_AdminCannotCreateUserInAnotherTenant` pkg/server/hsm_device_tenant_test.go:32 on a real node |
| 7 | go-xkms keeps no roles, permissions or authorization checks beside go-qrdb's model | UNMET | the permission vocabulary pkg/auth/permissions.go (authz-permission-vocabulary #2610, in progress; go-qrdb's own families left it with #2923), the peer-credential role mapping pkg/acme/api/server/role_mapper.go (authz-peercred-roles #2609, in progress) and `auth.AdmitTenant` pkg/auth/auth.go:145 (tenant CRUD, CA and EAB admission: a cross-tenant caller passes, any other caller is `qrdbsdk.OwnTenant`'s decision) remain. Met since the last audit: the shared-password override is the go-qrdb permission `passwords:administer_shared` (authz-shared-password #2611, shipped) and peer admission goes through `qrdbsdk.Authorizer` (authz-peercred-admission #2608, shipped) |

Item 7 is the parent clause of the `authz-*` rows; it is delivered by the
open sibling rows authz-peercred-roles (#2609), authz-permission-vocabulary
(#2610) and authz-tenant-ou (#2613), not by a go-xkms change in this row's
file map. `auth.AdmitTenant` guards tenant records, CAs and EABs, not users
or roles; no row names it yet, which is the one item-7 gap no sibling row
carries (see "auth.AdmitTenant against go-qrdb" below). Items 1-6, the
row's own IAM clauses, are met: go-qrdb, since v0.58.7-alpha and at the
v0.59.1-alpha main pins, refuses a system-tenant admin another tenant's users
and roles at its users client (`CrossTenantDeniedError`) and store, as items 2
and 5 show, and at v0.59.1-alpha the host's target authorizer refuses the
create before them, as item 4 shows, so slice 3 of docs/plans/2612.md needs no further go-qrdb release for
these clauses.

ROW OPEN: item 7 unmet.

## Review findings folded from #2986 (PR #2919)

Issue #2612 lists four findings raised on #2919. Each was fixed before that
PR merged, and each holds on main at e108af114:

| Finding | State | Evidence |
|---|---|---|
| P1 the daemon drops the host's target authorizer before a foreign-tenant create | FIXED | `wireServiceAuthorization` pkg/server/rbac_node.go:54, called from the constructor at pkg/server/server.go:1201 after the unified server handed the module its authorizer; `TestNewServer_ServiceDecidesForeignTenantOnHostTarget` fails when the wiring is removed |
| P1 the gRPC acceptance test manufactures the storage denial it claims to verify | FIXED | `TestCreateUser_CrossTenantRealNodeRefused` pkg/api/grpc/service_user_cross_tenant_test.go:94 takes the refusal from a real go-qrdb users client and lists tenant-b afterwards; the fake-client test :60 claims the error mapping only |
| P1 the REST and MCP storage-error tests pass without reaching their handlers' error mapping | FIXED | both wire an admitting target authorizer and require one users client call (pkg/api/rest/user_handlers_invite_authz_test.go:65, pkg/api/mcp/handlers_user_invite_authz_test.go:59); each fails when its handler's `CrossTenantDeniedError` mapping is removed |
| P2 acceptance item 4 describes the previous RBAC-disabled behaviour | FIXED | item 4 states the decision holds whatever the own-tenant RBAC setting; `TestCreateUser_ForeignTenantRBACDisabled` pkg/xkms/servicer_user_tenant_authz_test.go:62 |

## auth.AdmitTenant against go-qrdb (2026-12-15, main at c66d9cca0)

`auth.AdmitTenant` (pkg/auth/auth.go:145) is called by `admitTenant`
(pkg/acme/admin/tenant_binding.go:106: tenant get, update, status and
delete, tenant CAs and EABs, `RequireTenantScope`) and by
pkg/xkms/tenant_binding.go:136 (`admitTenantRecord`). It is one go-xkms rule: a caller for which
`auth.IsCrossTenant` holds (pkg/auth/auth.go:118, go-qrdb's
`IdentityIsSystemTenant`: a nil identity or the system tenant) passes with
no decision asked of go-qrdb; any other caller is held to its own tenant
by `qrdbsdk.OwnTenant`.

go-qrdb v0.58.7-alpha has no function that states this rule:
`OwnTenant` and `EffectiveTenant` (pkg/tenant) both refuse a differing
request tenant to every identity, the system tenant included (owner ruling
2026-10-01, "Strict tenant isolation"); the sdk doc of `EffectiveTenant`
still describes the removed system-tenant lift. So `AdmitTenant` cannot be
replaced by a direct go-qrdb call without refusing a system-tenant admin
every other tenant's record, CA and EAB.

The go-qrdb way to decide it is the host's target-aware authorizer
(`qrdbserver.TenantTargetAuthorizer`, handed to the module by
`SetTenantTargetAuthorizer`, pkg/apimodule/module.go:457), asked on the
named tenant, as `CreateUser` does (item 4). Which permission it is asked
for is not the bare `resource:action` verb; it keeps the grant selection
the routes make today, per scope:

- Tenant records. docs/SPEC.md:72 (authz-platform-scope) and :78

  (authz-tenant-cross) require the explicit cross grant for every tenant
  CRUD call reaching beyond the caller's own tenant, and the self-scoped
  `tenants:*` grant only for the caller's own tenant. The ACME admin routes
  select `qrdbsdk.PermissionTenantsUpdateCross` for a foreign update and
  status change (`tenantReachRoute`, pkg/acme/admin/routes.go:127, :176,
  :177), and core REST selects `qrdbsdk.PermissionTenantsReadCross` and
  `qrdbsdk.PermissionTenantsDeleteCross` for a foreign read and delete
  (`TenantReachTarget`, pkg/api/rest/routes.go:381, :382;
  pkg/api/rest/rbac_middleware.go:174). The record check asks the target
  authorizer for the same permission: the `*Cross` grant when the named
  tenant is not the caller's, `tenants:<action>` when it is. Asking the
  bare verb would refuse a platform caller holding only the cross grant
  and, as a replacement for today's check, admit a platform caller holding
  only the self grant; both are refused by this plan. Tests: a
  system-tenant caller holding only `tenants:update:cross` (ACME admin
  update and status) and only `tenants:read:cross` / `tenants:delete:cross`
  / `tenants:list:cross` (core read, delete, and the list filter, which
  the list route gates on `qrdbsdk.PermissionTenantsListCross`,
  pkg/api/rest/routes.go:380) is admitted to tenant-b; the same caller
  holding only `tenants:update` / `tenants:read` / `tenants:delete` /
  `tenants:list` is
  refused tenant-b; a tenant-a caller holding every grant is refused
  tenant-b.
- Tenant CAs and EABs. These routes take no cross grant
  (`tenantRoute`, pkg/acme/admin/routes.go:182-196: `ca:*`,
  `acme_eab:*`), and no `qrdbsdk.Permission*Cross` exists for them in
  go-qrdb v0.58.7-alpha. The check asks the target authorizer for
  `ca:<action>` / `acme_eab:<action>` on the named tenant, and its ScopeSelf
  rule (pkg/apimodule/module_scopes.go:63) lifts a system-tenant identity
  across tenants. Verified separately from tenant records: a system-tenant
  caller holding `ca:create` / `acme_eab:create` is admitted to tenant-b's
  root CA and EAB, a system-tenant caller without it is refused, and a
  tenant-a caller holding it is refused tenant-b's.

The follow-up covers both callers of `auth.AdmitTenant`, not the ACME
admin service alone:

- ACME admin: `TenantService` takes a new option carrying the target
  authorizer; `admitTenant` (pkg/acme/admin/tenant_binding.go:106) asks it
  and refuses a foreign tenant when none is wired.
- Core tenant registry: `XKMSService.GetTenantDetail`, `ListTenantDetails`
  and `DeleteTenant` (pkg/xkms/servicer_tenant.go:213, :257, :322) reach
  `auth.AdmitTenant` through `admitTenantRecord`
  (pkg/xkms/tenant_binding.go:135). Left alone they keep the local rule
  item 7 and docs/SPEC.md:79 remove, so `admitTenantRecord` asks the
  service's `tenantTarget` (the authorizer `authorizeTenant`,
  pkg/xkms/service.go:592, already uses) with the grant selection above,
  and refuses a foreign tenant when no target authorizer is wired.
- Trusted in-process calls. `TestAdmitTenantRecord_SystemOwnsTheRegistry`
  (pkg/xkms/tenant_binding_test.go:224) admits a context with no identity
  to another tenant's record, while `authorizeTenant` refuses a named
  foreign tenant to a context with no identity (`auth.ErrUnauthenticated`).
  The registry keeps its rule, not `CreateUser`'s: a context with no
  identity is the daemon's own in-process composition and is admitted
  without asking go-qrdb, because there is no identity to ask about; the
  test stays as it is. That is safe only if no transport reaches the
  registry without an identity, so the follow-up adds one test per
  transport (REST, gRPC, MCP) that an unauthenticated request for
  tenant-b's record is refused before the servicer runs. A context with an
  identity, the system tenant's included, is always go-qrdb's decision.
  If the owner prefers `CreateUser`'s rule instead, in-process callers
  carry an explicit system identity and the test's no-identity line
  becomes a refusal.

Both change the xkmsd and module composition; they are outside this row's
file map and no SPEC row names them. They wait on an owner decision: a row
for them, or a ruling that this row carries them.

The SPEC row text (docs/SPEC.md:79) still names "`bindTenantIAM`'s local
admission becomes a go-qrdb target-tenant decision" as the next slice and
cites `tenant_binding.go:118` and `pkg/xkms/service.go:409`; that slice is
on main. docs/SPEC.md is a protected path for a row lane, so a lane whose
brief allows docs/SPEC.md (LANE_POLICY_ALLOW) replaces the row's "Ships:"
and "Next slice:" sentences, in this row's PR, with:

> Ships: `bindTenantIAM` (`pkg/acme/admin/tenant_binding.go:122`) only binds
> the target tenant, and go-qrdb decides every ACME admin user and role
> method on it; a system-tenant admin is refused another tenant's users and
> roles, test `TestTenantBinding_SystemTenantAdminRefusedTenantIAM`
> (`pkg/acme/admin/tenant_binding_test.go:436`). `XKMSService.CreateUser`
> decides a named foreign tenant through go-qrdb under `users:create` on
> that tenant (`pkg/xkms/servicer_user.go:158`, `authorizeAudited`,
> `pkg/xkms/service.go:603`), and gRPC answers go-qrdb's refusal
> `PermissionDenied` (`createUserErrorCode`,
> `pkg/api/grpc/service_user.go:258`), test
> `TestCreateUser_CrossTenantRealNodeRefused`
> (`pkg/api/grpc/service_user_cross_tenant_test.go:94`). Open: the parent
> clause, through authz-peercred-roles (#2609),
> authz-permission-vocabulary (#2610) and authz-tenant-ou (#2613), and
> `auth.AdmitTenant` (`pkg/auth/auth.go:145`) on tenant records, CAs and
> EABs. Acceptance audit: `docs/plans/2612-acceptance.md`.

The status stays `in progress` until item 7 is met.
