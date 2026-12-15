# Acceptance: authz-tenant-iam (SPEC row, issue #2612)

Row (docs/SPEC.md:75): tenant users and roles are administered only through
go-qrdb. `bindTenantIAM` and the gRPC `CreateUser` forwarding
`req.TenantId` must not let a system-tenant admin administer another
tenant's users and roles; go-xkms keeps no roles, permissions or
authorization checks beside go-qrdb's one IAM/RBAC model.

Audit of main at 2231dd15c (2026-12-15): items 1-6 shipped to main with
#2680, #2739 and #2919; every line reference below is to that commit.

| # | Item | State | Evidence |
|---|---|---|---|
| 1 | ACME admin tenant IAM methods carry no go-xkms admission rule: `bindTenantIAM` only binds the target tenant and go-qrdb decides the call | MET | pkg/acme/admin/tenant_binding.go:122; `TestBindTenantIAM_ForeignTenantLeftToQRDB` pkg/acme/admin/tenant_binding_test.go:828 |
| 2 | A system-tenant admin cannot create, read, update, delete or list another tenant's roles and users through the ACME admin service, and that tenant is left intact | MET | `TestTenantBinding_SystemTenantAdminRefusedTenantIAM` pkg/acme/admin/tenant_binding_test.go:436; `TestTenantBinding_ForeignRoleAndUserUnderOwnTenant` :274 |
| 3 | A tenant-bound caller naming another tenant's users and roles is refused by go-qrdb, answered as Tenant not found on REST | MET | `TestTenantBinding_ForeignTenantRefusedAsNotFound` pkg/acme/admin/tenant_binding_test.go:131; `TestTenantHandlers_ForeignTenantAnswersNotFound` :724 |
| 4 | `CreateUser` in a named foreign tenant is go-qrdb's decision on that tenant, on every path, whatever the own-tenant RBAC setting. `authorizeTenant` (pkg/xkms/service.go:511) refuses it when no target authorizer is wired, and otherwise asks the target authorizer for `users:create` on the named tenant before the users client runs; the users client then enforces go-qrdb's tenant boundary on what the target admits. xkmsd wires the host's target authorizer onto the service it composes (`wireServiceAuthorization` pkg/server/rbac_node.go:54), and the module's self-built service gets it in `hostStores` whatever authorizer the host set | MET | pkg/xkms/servicer_user.go:158 (`authorizeAudited`); `TestCreateUser_ForeignTenantRefusedWithoutTarget`, `TestCreateUser_ForeignTenantDecidedByTarget`, `TestCreateUser_ForeignTenantRBACDisabled` pkg/xkms/servicer_user_tenant_authz_test.go:20, :35, :62; `TestWireServiceAuthorization_DaemonForeignCreateAskedOfHostTarget`, `TestWireServiceAuthorization_NoHostTargetRefusesForeignCreate` pkg/server/service_tenant_target_test.go:76, :107 |
| 5 | gRPC `CreateUser` forwarding `req.TenantId` (pkg/api/grpc/service_user.go:61) does not let a system-tenant admin create a user in another tenant, and answers go-qrdb's refusal as the caller's | MET | `createUserErrorCode` pkg/api/grpc/service_user.go:258 maps `CrossTenantDeniedError` to `PermissionDenied` (was `Internal` before #2919); `TestCreateUser_CrossTenantDeniedIsPermissionDenied` pkg/api/grpc/service_user_cross_tenant_test.go:60 (mapping); `TestCreateUser_CrossTenantRealNodeRefused` :94 (admitting target, real go-qrdb users client, provisioned tenant-b: refused, and tenant-b lists no such user) |
| 6 | The same holds over REST and MCP, past an admitting target authorizer | MET | `TestHandleCreateUser_CrossTenantDeniedIsForbidden` pkg/api/rest/user_handlers_invite_authz_test.go:65 and pkg/api/mcp/handlers_user_invite_authz_test.go:59 (the users client receives the create; its refusal is answered 403 / Forbidden); `TestHSMDeviceNode_AdminCannotCreateUserInAnotherTenant` pkg/server/hsm_device_tenant_test.go:32 on a real node |
| 7 | go-xkms keeps no roles, permissions or authorization checks beside go-qrdb's model | UNMET | the permission vocabulary pkg/auth/permissions.go (authz-permission-vocabulary #2610, in progress), the peer-credential role mapping pkg/acme/api/server/role_mapper.go (authz-peercred-roles #2609, in progress) and `auth.AdmitTenant` pkg/auth/auth.go:145 (tenant CRUD, CA and EAB admission: a cross-tenant caller passes, any other caller is `qrdbsdk.OwnTenant`'s decision) remain. Met since the last audit: the shared-password override is the go-qrdb permission `passwords:administer_shared` (authz-shared-password #2611, shipped) and peer admission goes through `qrdbsdk.Authorizer` (authz-peercred-admission #2608, shipped) |

Item 7 is the parent clause of the `authz-*` rows; it is delivered by the
open sibling rows authz-peercred-roles (#2609), authz-permission-vocabulary
(#2610) and authz-tenant-ou (#2613), not by a go-xkms change in this row's
file map. `auth.AdmitTenant` guards tenant records, CAs and EABs, not users
or roles; no row names it yet, which is the one item-7 gap no sibling row
carries. Items 1-6, the row's own IAM clauses, are met: go-qrdb
v0.58.7-alpha refuses a system-tenant admin another tenant's users and roles
at its users client (`CrossTenantDeniedError`) and store, as items 2 and 5
show, so slice 3 of docs/plans/2612.md needs no further go-qrdb release for
these clauses.

ROW OPEN: item 7 unmet.

The SPEC row text (docs/SPEC.md:75) still names "`bindTenantIAM`'s local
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
> `pkg/xkms/service.go:553`), whatever the own-tenant RBAC setting; xkmsd
> wires the host's target authorizer onto the service it composes
> (`wireServiceAuthorization`, `pkg/server/rbac_node.go:54`), test
> `TestWireServiceAuthorization_DaemonForeignCreateAskedOfHostTarget`
> (`pkg/server/service_tenant_target_test.go:76`). Past an admitting target
> authorizer, go-qrdb refuses the create, and gRPC answers that refusal
> `PermissionDenied` (`createUserErrorCode`,
> `pkg/api/grpc/service_user.go:258`), test
> `TestCreateUser_CrossTenantRealNodeRefused`
> (`pkg/api/grpc/service_user_cross_tenant_test.go:94`). Open: the parent
> clause, through authz-peercred-roles (#2609),
> authz-permission-vocabulary (#2610) and authz-tenant-ou (#2613), and
> `auth.AdmitTenant` (`pkg/auth/auth.go:145`) on tenant records, CAs and
> EABs. Acceptance audit: `docs/plans/2612-acceptance.md`.

The status stays `in progress` until item 7 is met.
