# Multi-Tenancy — CLI

> **Status: NORMATIVE** · Feature: `multi-tenancy` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`, group `tenant` (`cmd/xkmsctl/tenant.go`). Global flags:
[`../key-management/cli.md`](../key-management/cli.md).

## Who the CLI acts as

`xkmsctl` acts as the credential it presents, a client certificate or a login
session, on every transport. The unix socket, its default transport, is no
exception (see [`api.md`](api.md#identity-on-the-unix-socket)): the tenant is
the one the credential names, and a call without a credential is refused.

An identity in the `system` tenant administers the tenant registry and plans
below, but it is confined to the system tenant for everything else: it cannot
sign a CSR for, revoke a certificate of, or read the SSH assets or TPM policies
of another tenant. Act as that tenant's own identity instead.

## `tenant create`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--id` | string | — | **yes** |
| `--name` | string | — | **yes** — display name |
| `--isolation` | string | `prefix` | no — `prefix`, `barrier`, `volume`, `raft` |
| `--barrier-auto-unseal` | bool | `false` | no — system-managed auto-unseal, **entitlement-gated** |
| `--admin-username` | string | — | **yes** — the tenant's first admin, created with the Admin role |
| `--admin-cert` | string | — | **yes** — path to that admin's PEM X.509 certificate |

```
xkmsctl tenant create --id acme --name "Acme Corp" --isolation barrier \
    --admin-username alice --admin-cert alice.pem
```

**Isolation mode is fixed at creation.** Moving from `prefix` to `barrier` later
is a data migration, not a setting. Pick it with the customer's actual
requirement in front of you.

A mode the tenant is not entitled to is refused, not downgraded.

## `tenant list` / `show` / `delete`

| Verb | Flags |
|---|---|
| `tenant list` | — |
| `tenant show` | `--id` (**required**) |
| `tenant delete` | `--id` (**required**) |

```
xkmsctl tenant list -o json
xkmsctl tenant show --id acme -o json
```

`tenant delete` cannot be undone. It is refused while the tenant still has
databases. It destroys the tenant's barrier and records and releases its CA
data, so nothing sealed under that barrier can be read again.

## Per-tenant barriers

Only meaningful with `barrier` (or higher) isolation. `xkmsctl` has no tenant
barrier verbs: a tenant's barrier is initialized, unsealed and rekeyed through
go-qrdb's own barrier verbs.

**A tenant's data is unavailable while its barrier is sealed**, independently of
the system barrier. That barrier's status is the first thing to check when one
tenant is down and the rest are fine.

## `tenant update-entitlements`

What the tenant is *permitted* to be.

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--id` | string | — | **required** |
| `--isolation-modes` | string slice | — | permitted modes, comma-separated: `prefix,barrier,volume,raft` |
| `--allow-raft` | bool | `false` | permit dedicated-Raft databases |
| `--allow-volume` | bool | `false` | permit dedicated-volume storage |
| `--allow-system-managed` | bool | `false` | permit system-managed auto-unseal |

```
xkmsctl tenant update-entitlements --id acme \
    --isolation-modes prefix,barrier --allow-volume
```

Each call sends the whole set: a flag you leave out is sent as `false` or
empty and replaces the earlier value.

## `tenant update-quotas`

How much the tenant may *have*. All `int64`; **`0` means the system default**,
not zero.

| Flag | Purpose |
|---|---|
| `--id` | **required** |
| `--max-databases` | databases |
| `--max-keys` | keys |
| `--max-collections` | collections |
| `--max-storage-bytes` | storage |
| `--max-users` | users |
| `--max-roles` | roles |
| `--max-certificates` | certificates |

```
xkmsctl tenant update-quotas --id acme --max-keys 10000 --max-certificates 500
```

Each call sends every quota: one you leave out goes back to `0`, the system
default.

Entitlements and quotas are independent on purpose: a tenant entitled to `raft`
but limited to one database is a coherent plan.

## Exit codes

`0` on success. Non-zero for an unentitled isolation mode, an exceeded quota, or an unknown
tenant — note that a tenant in another scope reports as not-found rather than
forbidden, so tenant existence is not enumerable.

## Parity coverage

`TenantCommands()` (`test/integration/api/commands/commands.go:1209`) defines
all six verbs for every server transport. The embedded transport is skipped
(`ReasonEmbeddedNoTenant`).
