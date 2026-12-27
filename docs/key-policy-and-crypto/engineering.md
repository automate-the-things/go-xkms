# Key policy and crypto: engineering

> **Status: NORMATIVE** · Feature: `key-policy-and-crypto` · Repo: `go-xkms` · Last verified: 2026-12-27

Key states, scheduled deletion, the key quota, deletion protection and usage
counters. The RPC table is in the [README](README.md).

## Caller and tenant

The service takes the tenant from the caller's identity on the context
(`pkg/xkms/tenant_binding.go`), never from a request field. A context with no
identity is an in-process caller and acts as the system tenant.

## Key states

| State | Effect |
|---|---|
| enabled | In use |
| disabled | Every operation but Verify is refused |
| revoked | Every operation is refused, for good |
| pending deletion | Refused, and destroyed when its window ends |

States are kept in the `pkg/keypolicy` record. `UpdateKeyStatus` changes only
between enabled and disabled; it refuses a revoked or pending key with
`KeyStatusTransitionError`.

## Scheduled deletion

`DeleteKey` does not destroy a key at once. It schedules the deletion with the
default window, and is refused when no policy store is configured.

| Operation | REST | gRPC | MCP |
|---|---|---|---|
| Schedule | `POST /api/v1/keys/{id}/deletion` | `ScheduleKeyDeletion` | `xkms.scheduleKeyDeletion` |
| Cancel | `DELETE /api/v1/keys/{id}/deletion` | `CancelKeyDeletion` | `xkms.cancelKeyDeletion` |

Both need `keys:delete`.

- The window is 30 days by default and at least 7; a shorter one is refused
  with `ErrDeletionWindowTooShort`.
- Cancel restores the state the key had before, or disabled when none was
  recorded.
- Revoking a pending key keeps it pending; a later cancel restores it as
  revoked.
- `xkmsd` runs the purge every hour on each node. Running it twice is safe. A
  program that embeds the service calls `RunKeyPurge` itself.

## Key quota

GenerateKey, ImportKey and CopyKey reserve one key from the tenant's go-qrdb
`MaxKeys` (`pkg/xkms/servicer_key_quota.go`); zero means no limit. The count
covers all backends, and the versions of a key count once, so rotation is free.
A failed creation or a purge gives the key back. A refusal is `*ErrKeyQuota`,
which wraps go-qrdb's `*QuotaExceededError`.

Reservations in progress are counted in each `xkmsd` process, not across the
cluster.

## Deletion protection

Set and cleared with `UpdateKeyMetadata`. A key that is protected while its
deletion is pending is not purged when its date comes. While it is set, deleting the key,
scheduling its deletion and retiring a version are refused with
`KeyDeletionProtectedError`. Clearing it is audited, and a clear that cannot be
audited is refused.

## Usage counters

`KeyMetadata.UsageStats` (`KeyUsageStats`) reports uses, per-operation counts,
bytes and the safety level. It is absent when no policy store is configured.

## Tests

`pkg/keypolicy/*_test.go`, `pkg/xkms/servicer_key_state*_test.go`,
`pkg/xkms/servicer_key_purge*_test.go`, `pkg/xkms/servicer_key_quota*_test.go`,
`pkg/xkms/key_deletion_protection*_test.go` and
`pkg/xkms/servicer_keymetadata_test.go`.
