# Device registry: architecture

> **Status: NORMATIVE** · Feature: `device-registry` · Repo: `go-xkms` · Last verified: 2026-12-27

Row: `device-registry` in [SPEC.md](../SPEC.md). This document is the row's detail doc.

## Two modes

| Mode | Who is the authority | Where the record lives |
|---|---|---|
| Local (embedded) | the xkey host the phone paired with | `pairing.PairedDevice` (`go-xkey/pkg/pairing/device.go:39`), one row of `devices.yaml`, owned as described in `go-xkey/docs/phone-hsm/architecture.md:83` |
| Backend | go-xkms, the verifier for a tenant | `devicereg.Device` (`pkg/devicereg/registry.go:45`), one qrdb record per tenant and device ID |

Local mode: `PhoneService.Connect`
(`go-xkey/pkg/gui/services/phone_service.go:1160`) refuses a device name with no
pairing record and pins the Noise session to the record's key (`:1206`,
`:1242`); a session with no pinned key is refused with `ErrUntrustedDevice`
(`go-xkey/pkg/phone/phone.go:375`). Backend mode is `pkg/devicereg`: go-xkms's
record of which devices a tenant paired, checked by the verifier
(`checkPhoneDevice`, `pkg/server/backend_phone.go:203`: `Get`, `Device.Active`
and the identity-key binding, see [The verifier](#the-verifier)) and revoked
with `Revoke`. The root module does not import xkey (xkey depends on
go-xkms); the two records are separate types whose overlapping field names
(`Name`, `PairedAt`, `AttestationProtocolVersion`) match.

## The record

`Device` (`pkg/devicereg/registry.go:45`):

- `ID` - the record's key in the tenant, one path-safe name: 1 to 128 ASCII
  letters, digits, `.`, `_` or `-`, not `.` or `..` (`ValidateID`,
  `pkg/devicereg/registry.go:71`).
- `Name` - display name.
- `IdentityKey` - the device identity public key, SPKI DER. Required on pair.
- `AttestationProtocolVersion` - the attestation model the device paired
  under; the anti-downgrade term, as in the local record.
- `PairedAt`, `PairedBy` - when and by whom.
- `RevokedAt` - nil while active; set once by a revoke.
- `Shares` - the identities the tenant granted use of the device, one
  `Share` (`pkg/devicereg/share.go:31`) per `Subject`, ordered by subject,
  each with `SharedAt` and `SharedBy`. A subject is 1 to 256 bytes of valid
  UTF-8 with no control character (`validateSubject`,
  `pkg/devicereg/share.go:45`).

## The registry

`Registry` (`pkg/devicereg/registry.go:119`) is built by `NewRegistry` on a
`*qrdbsdk.DAOFactory` (`pkg/devicereg/registry.go:128`), in the pattern of the
appraisal store's collections (`pkg/attestation/appraisal/store.go:203`): one
qrdb entity type (`paired_devices` in database `devices`) whose ID is a hash
of the tenant-scoped natural key.

- `Pair` (`pkg/devicereg/registry.go:156`) refuses a nil device, a device with
  no identity key, already revoked or carrying shares (a share is granted
  only through `Share`), and an ID the tenant already holds,
  active or revoked (`ErrDeviceExists`). A revoked ID is never reused: a
  re-pair takes a new ID.
- `Get` (`pkg/devicereg/registry.go:181`), `IsActive`
  (`pkg/devicereg/registry.go:232`) - `ErrDeviceNotFound` for an ID the tenant does not hold.
- `List` (`pkg/devicereg/registry.go:194`) - the tenant's devices, active and
  revoked, ordered by ID. Each record carries its tenant prefix in an indexed
  `Tenant` field, and List queries that index, so it reads only the tenant's
  own records, never the whole collection.
- `Revoke` (`pkg/devicereg/registry.go:217`) - idempotent: the first
  revocation time is kept, the record is never deleted.
- `Share` (`pkg/devicereg/share.go:58`) - grants a subject use of an active
  device; a revoked device is `ErrDeviceRevoked`, an invalid subject or a
  share with no time `ErrInvalidShare`. A subject already shared keeps its
  first share.
- `Unshare` (`pkg/devicereg/share.go:81`) - withdraws a subject's share, also
  from a revoked device; a subject with no share is a success.

Pair is atomic in the store: it creates the record with the DAO's `SaveIfAbsent` (the KV store's `PutIfAbsent`), so of two registries on one store (two go-xkms processes) pairing one ID exactly one wins, and a store without atomic writes is refused. Revoke is atomic in the store too: it writes with the DAO's `CompareAndSwap` against the record it read, so of two registries revoking one device exactly one writes and the first revocation time is kept; a lost swap re-reads and returns nil, a swap lost 8 times is a `StoreError` matching `ErrRevokeConflict`, and a store without atomic writes is refused. Share and Unshare write through the same compare-and-swap loop (`update`, `pkg/devicereg/registry.go:282`), so concurrent shares of one device from two registries all land; a swap lost 8 times is a `StoreError` matching `ErrShareConflict`.

## Tenant scoping

Every key is `scope.SharedPrefix(tenant, "paired-devices") + ID`
(`tenantPrefix`, `pkg/devicereg/registry.go:253`). An empty or malformed tenant
is refused with `ErrInvalidTenant` on every call. Because the tenant is part of
the key, tenant A's `Get` or `Revoke` of tenant B's ID finds nothing
(`ErrDeviceNotFound`), and `List` returns only the caller's tenant.

## The verifier

In backend mode go-xkms accepts a phone as a key backend only through the
registry. `Server.RegisterPhoneBackend` (`pkg/server/backend_phone.go:82`)
takes an `AuthenticatedPhoneSender` (`:60`), a phone sender that also reports
the static key of its Noise session, and wraps it in a `registryGuardedSender`
(`:180`) named by two configuration keys of `backends.phone` (`PhoneConfig`,
`pkg/config/config.go:1340`):

- `tenant` (`PhoneConfig.Tenant`, `pkg/config/config.go:1363`) - the tenant
  whose registry holds the phone's record;
- `device_id` (`PhoneConfig.DeviceID`, `pkg/config/config.go:1364`) - the
  record's ID in that tenant.

Both are read at registration, not at configuration load.
`registryGuardedSender.check` (`:188`) calls `checkPhoneDevice` (`:203`),
which reads the record with `Get` and refuses, with `ErrPhoneDeviceRefused`:

- a record that is missing, or an empty or malformed tenant or device ID
  (the registry's own `ErrDeviceNotFound`, `ErrInvalidTenant`, `ErrInvalidID`);
- a revoked record (`Device.Active` false);
- an identity key that is not an X25519 SPKI key, or is not equal (constant
  time) to the session peer's Noise static key.

The check runs at registration, and a refused phone leaves an accepted one in
place. It runs again in `registryGuardedSender.SendRequest` (`:193`) before
every JSON-RPC request the phone backend sends to the phone, so a revocation
written by any go-xkms process on the same datastore refuses the next such
request; operations the backend answers without sending a request are not
re-checked. The registry is opened on the datastore on first use
(`phoneDeviceRegistry`, `:225`); a store failure or a missing datastore
refuses the phone (fail closed).

## Permissions and verbs (row device-share-policy)

The registry is written and read through the `XKMSService` device verbs in
`pkg/xkms/servicer_devices.go`, each gated through `qrdbsdk.Authorizer` on
one permission of the `device:*` family in the caller's own tenant (the family
is self-scoped, so a verb never names another tenant):

| Verb | Permission | Registry call |
|------|------------|---------------|
| `DevicePair` (`:74`) | `device:pair` | `Pair` |
| `DeviceRevoke` (`:93`) | `device:revoke` | `Revoke` |
| `DeviceShare` (`:105`) | `device:share` | `Share`, stamped now and with the caller's subject |
| `DeviceUnshare` (`:120`) | `device:share` | `Unshare` |
| `DeviceSync` (`:131`) | `device:sync` | `List`: the tenant's records with their shares |

The permission is decided first: an ungranted call is refused before the
registry is read, and a granted call with no registry wired is
`ErrNotConfigured`. Every device verb fails closed
(`enforcedDeviceRegistry`): with no Authorizer wired, or one with RBAC
disabled, it is refused with a `PermissionDeniedError`, recorded as a
denial, rather than allowed as a disabled-RBAC request is elsewhere.

Each verb is served on REST, MCP and gRPC, every route declaring the verb's
permission (the transport gate asks first, the verb again):

| Verb | REST | MCP | gRPC |
|------|------|-----|------|
| `DevicePair` | `POST /api/v1/devices` | `device.pair` | `PairDevice` |
| `DeviceRevoke` | `POST /api/v1/devices/{id}/revoke` | `device.revoke` | `RevokeDevice` |
| `DeviceShare` | `POST /api/v1/devices/{id}/share` | `device.share` | `ShareDevice` |
| `DeviceUnshare` | `POST /api/v1/devices/{id}/unshare` | `device.unshare` | `UnshareDevice` |
| `DeviceSync` | `GET /api/v1/devices` | `device.sync` | `SyncDevices` |

REST share and unshare carry the subject in the JSON body (`{"subject":…}`),
since a subject may contain `/`. Errors are classified by
`apierrors.DeviceClassOf`: an invalid subject is invalid-argument, sharing a
revoked device failed-precondition (REST 409), a share that lost a concurrent
write unavailable. Every verb has a client on every transport
(`transport.DeviceService`) and in the Go SDK.
