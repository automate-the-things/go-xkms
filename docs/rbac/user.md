# RBAC — User Guide

> **Status: NORMATIVE** · Feature: `rbac` · Repo: `go-xkms` · Last verified: 2026-12-27 (#1115, #1228, #1230, #1231, #1406)

## What RBAC controls

A request against `xkmsd` — over REST, gRPC, QUIC, or MCP — is checked
against the permission its route, RPC or tool declares, and against the roles
your account holds, before it runs. `enable_rbac` adds the checks the xkms
service makes below the route.

## Turning it on

Role grants live in the qrdb identity plane, which every deployment has. In
`xkmsd.yaml`:

```yaml
auth:
  enabled: true
  type: mtls
  enable_rbac: true
```

`enable_rbac` is `false` when you leave it out, and `configs/xkmsd.yaml` leaves
it out. The API server checks the permission each route and RPC declares in either
case. The setting adds the checks the xkms service makes below the route. RBAC
works with every datastore configuration.

## The roles

| Role | What it can do |
|---|---|
| `so` | Security Officer: module initialization, PIN and ceremony management — deliberately excludes cryptographic key operations (separation of duties) |
| `admin` | Full access, including everything xkms's own surface (SSH, PIV, passwords, seal...) exposes |
| `operator` | Manage keys and certificates, not users |
| `user` | Use keys for cryptographic operations, not manage them |
| `auditor` | View audit logs and key metadata only |
| `custodian` | Hold and submit Shamir shares during barrier ceremonies |

The built-in roles take their grants from go-qrdb's definitions, and xkms adds
grants for permissions of its own, such as `ssh:service` for `operator`.
Beside key and certificate work, the built-in roles reach these xkms
surfaces:

| Role | SSH keys | PIV | Password vault | Seal and unseal |
|---|---|---|---|---|
| `admin` | read, write, delete | read, write, delete | read, write, delete, generate, lock, unlock | yes |
| `so` | no | read, write, delete | change a shared entry of another user | yes |
| `operator` | read, write, delete | read, use | read, write, delete, generate, lock, unlock | yes |
| `user` | no | use | read, write, delete, lock, unlock | no |
| `auditor` | no | read | read | no |

If you need another combination, build a custom role through the SDK (below).

## Assigning a role

Role assignment happens once, at registration:

```bash
xkmsctl user register alice --email alice@example.com --role operator
```

The very first user your deployment registers becomes `admin` regardless
of `--role` — that is intentional, so a fresh server always has an
administrator.

There is no command to change a role afterward. If someone's role needs to
change, register a new account with the right role rather than looking for
an "update role" verb — it does not exist today.

## Custom roles

The six built-in roles cover the common separation-of-duties cases. If you
need something narrower or broader, a custom role can be created — but only
through code, not the CLI or REST API:

```go
import xkms "github.com/jeremyhahn/go-xkms/sdk/go"

ac := xkms.Auth(qrdbClient)
ac.Roles().CreateRole(ctx, &transport.CreateRoleRequest{ /* ... */ })
```

There is no `xkmsctl role create` and no `POST /api/v1/roles` — if your
workflow needs custom roles managed operationally rather than
programmatically, that gap is worth knowing about before you design around
it.

## What RBAC does not cover

- **The cluster control plane** (`xkmsctl cluster`/`rebalance`) is go-qrdb's
  own admin service. It needs an authenticated caller on every transport,
  the Unix socket included (client certificate or session JWT; anonymous
  calls are refused), and go-qrdb's admin permissions decide what that
  caller may do. See [`../clustering/user.md`](../clustering/user.md).
- **The ACME server's tenant admin API** has its own, separate role model
  for ACME tenant administration — not the same roles or grants as here.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| `403 Forbidden` on a request you expect to work | the identity's role doesn't hold that permission, or the tenant scope excludes it | check which role the account has (`xkmsctl user get <username>`) against the table above |
| `xkmsctl user register ... --role readonly` fails | the tenant holds no role named `readonly` | use a built-in role (`so`, `admin`, `operator`, `user`, `auditor`) or create the custom role first |
| new user isn't `admin` even though you passed `--role admin` on the very first registration | irrelevant — the first user is always `admin` regardless of the flag | nothing to fix |
| an account can't reach an SSH, PIV, password-vault or seal operation | its built-in role does not hold that permission | compare the role with the second table above, then use another role or build a custom role via the SDK |
| an identity provider puts `admin` or `so` in the token's `roles`/`groups` claim, but the caller still gets `403` | xkms and qrdb match a role by its qrdb identifier, never by name: a claimed role name confers nothing | create the account in qrdb with the role (`xkmsctl user register --role ...`); authentication then carries the role's identifier |
| a tenant's own Security Officer gets `403 tenant not found` or `503 tenant barrier is sealed` | a tenant officer is scoped to its tenant like any other identity | register the tenant, or unseal its barrier, first |
| a system-tenant `admin` or `so` gets "not found" for another tenant's certificate, SSH key or TPM policy | no identity is cross-tenant for objects; the system tenant administers the tenant registry and plans only | act as an identity of that tenant |
| an `admin` or `so` changes another user's shared vault entry, but an `operator` gets `not the owner` | only the owner, or a holder of `passwords:administer_shared` (a tenant Admin or SO by default; Owner is refused), may change a shared entry | as designed |

## Tenant admins stay in their tenant

A tenant's Admin manages keys and users for that tenant only. Naming
another tenant in a request does not widen that. Naming another tenant's key
reads as "key not found", and listing keys shows only your own tenant's. The
same holds for FROST threshold keys and their signing rounds, and for stored
certificates and sealing: another tenant's certificate reads as not found,
and data sealed by another tenant does not unseal for you. PKCS#11 token-state calls that
name another tenant are refused.

SSH keys, known-hosts pins and authorized_keys entries follow the same rule,
per owner: in a tenant you reach `--scope tenant` assets of your own tenant
and `--scope user` assets of your own subject, and nothing else — not even
another user's in your tenant. A `--scope service` asset needs a role that
holds `ssh:service`. Anything else reads as "not found",
and creating a key or authorizing a login under someone else's owner creates
nothing. See [`../ssh-keys/user.md`](../ssh-keys/user.md) §"Scoping keys to a
tenant, user, or service".

## Where to go next

- [Datastore](../datastore/user.md) — the `qrdb` store role
  grants live in
- [Clustering](../clustering/user.md) — the control plane's different
  authorization posture
- [Init ceremony](../init-ceremony/) — how the first administrator is
  bootstrapped
