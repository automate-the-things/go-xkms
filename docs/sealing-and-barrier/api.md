# Sealing and Barrier — API

> **Status: NORMATIVE** · Feature: `sealing-and-barrier` · Repo: `go-xkms` · Last verified: 2026-12-27 (#1227, #1228, #1244, #1415)

Transport shapes: [`../key-management/api.md`](../key-management/api.md)
§"How the six transports are shaped".

## The barrier verbs are go-qrdb's

xkms does not re-expose the barrier on any transport (no initialize, unseal,
seal, status, rekey, recovery, Shamir or enable-encryption route, RPC or MCP
method). The barrier is the embedded go-qrdb node's; operate it through
go-qrdb's own surface. xkms contributes the hardware and cloud seal strategies
the node's registry resolves (see [`engineering.md`](engineering.md)).

The node seal's pre-barrier secrets — the PKCS#11 token PIN
(`platform/pkcs11-pin`) and the Vault token (`platform/vault-token`) — have no
transport surface either, nor has a cloud seal's credential
(`platform/<strategy>-credential`), which only a program stores. The first two are sealed by `xkmsd seal-pkcs11-pin` and
`xkmsd seal-vault-token` on the host, released only inside the booting
process, and never sent over the wire. The SDK surface is embedded only: `sdk/go` `OpenPreseal`, `PresealStore`, `PresealPKCS11PIN`,
`PresealNotFoundError`, `PresealRefusedError`,
`BuildPKCS11StrategyWithSealedPIN`, `PKCS11StrategyBuildError` and
`ErrPKCS11StrategyNotCompiledIn` (`sdk/go/preseal.go`).

## Data-level sealing

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded (`SealService.`) | Permission |
|---|---|---|---|---|---|---|
| Seal data | `POST /api/v1/seal` | `Seal` | same as REST | `xkms.seal` | `Seal` | `keys:encrypt` |
| Unseal data | `POST /api/v1/unseal` | `Unseal` | same as REST | `xkms.unseal` | `Unseal` | `keys:decrypt` |
| Seal capability | `GET /api/v1/seal/capability` | `CanSeal` | same as REST | `xkms.canSeal` | `CanSeal` | `keys:get` |

### Data-level sealing is tenant-scoped (go-xkms#1228)

Seal and Unseal are thin adapters over `XKMSService.Seal` and
`XKMSService.Unseal` on every transport: REST `SealHandler` / `UnsealHandler`
(`pkg/api/rest/handlers.go:1422-1521`), gRPC `Seal` / `Unseal`
(`pkg/api/grpc/service.go:1527-1583`) and MCP `handleSeal` / `handleUnseal`
(`pkg/api/mcp/handlers.go:1555-1637`). Each fills the request's `TenantID`
from the authenticated identity, and the service resolves the backend through
that tenant (`pkg/xkms/servicer_seal.go:203`, `:294`).

- **Named key.** `key_id` is parsed as a key reference and its key name is
  resolved among the caller's tenant's keys (`sealingKey`,
  `pkg/xkms/servicer_seal.go:103`). Another tenant's key, or the platform's,
  is `ErrKeyNotFound` — the same response a key nobody holds gets
  (`404` / `NotFound` / Not found). A `key_id` containing `/` is malformed.
- **Default sealing key.** Without `key_id`, a key-based backend (software,
  PKCS#11, the cloud KMSs) seals under the deterministic key
  `xkms-sealing-key-<backend-type>` (`defaultSealingKeyAttributes`,
  `pkg/xkms/servicer_seal.go:51`), generated on first use
  (`ensureSealingKey`, `:67`). The tenant view stamps the caller's tenant on
  the key's attributes (`TenantScopedBackend.Seal` / `Unseal`,
  `pkg/xkms/backend_tenant.go:303`, `:323`), so each tenant has its own
  default key, stored under its own identifier, and a blob sealed under one
  tenant's default key does not unseal for another tenant or for the
  platform. A platform-scoped caller uses the untenanted default key.
- **TPM 2.0.** TPM sealing uses no sealing key: each seal creates a
  keyed-hash object. `key_id` names that object. Without one the seal creates
  a uniquely named object (`xkms-sealing-key-tpm2-<uuid>`). The response's
  `key_id` names the object either way, and the unseal must present it
  (`ErrTPMSealedObjectKeyIDRequired`, `pkg/xkms/errors.go:375`).
- **Tenants on TPM 2.0.** `xkmsd` runs the TPM policy service over its TPM2
  backend, so a tenant's object is created under that tenant's own storage
  parent, and a tenant-scoped caller can seal. A TPM2 backend that an
  embedding program builds without the policy service has one storage parent
  for all, and refuses a tenant-scoped caller (`sealBound`,
  `pkg/xkms/backend_tenant.go:284`; `ErrBackendUnsupported` carrying
  `ErrSealingNotSupported` and `ErrSealNotTenantBound`,
  `pkg/xkms/errors.go:365`): `501` on REST, `Unimplemented` on gRPC, Method
  not found on MCP.
- **Key versions.** On a key-based backend the sealing key's current version
  seals, and the response's `key_version` records it. An unseal that sends
  `key_version` uses that version, which must be enabled. An unseal without
  one tries each enabled version, newest first.
- **TPM policy.** `tpm_policy` is valid only on a TPM2 backend; any other
  backend refuses it (`ErrTPMPolicyNotSupported`).

REST, gRPC and MCP seal and unseal without a `key_id` on a
key-based backend; an unknown backend is `404` / `NotFound`; a `key_id` of another
tenant's key is `keystore: key not found` on every transport; an unparseable `key_id` is `invalid key ID: ...`.
Verified by `pkg/api/rest/handlers_certseal_crosstenant_test.go`,
`pkg/api/grpc/service_certseal_crosstenant_test.go`,
`pkg/api/mcp/handlers_certseal_crosstenant_test.go`,
`pkg/xkms/servicer_certseal_tenant_test.go` and
`pkg/xkms/backend_tenant_seal_test.go`.

### Unseal failures that blame the sealed data

In process — the embedded transport, the Go SDK, and any caller holding a
`types.Sealer` — an unseal error matches `ErrSealedDataAuthentication`
(`types.` or the SDK's `xkms.`) when the sealed value itself was forged,
modified, truncated, produced under another key or backend, malformed, or
presented with different AAD, and never when the device, KMS, permissions,
context or TPM authorization failed. The native cause stays reachable with
`errors.As`. A match is conclusive; no match is not: a backend whose native
signal cannot tell bad data from a failing device (SoftHSM before 2.7.0)
reports that failure without the sentinel. See [`engineering.md`](engineering.md) §"Sealed-data
authentication" for each backend's mapping. On REST, gRPC and MCP the status
an unseal failure maps to is unchanged; the error text begins
`sealed data failed authentication` for this class.

## go-enclave provider (embedded only)

The go-enclave provider bridge (`pkg/enclaveprovider`, go-xkms#1415) has no
REST, gRPC, QUIC, MCP or USB surface: it hands a go-enclave `Sealer` its keys
inside the process that holds them, so there is nothing to send over a wire.
It is a Go library seam over an already-constructed `types.Sealer`:

| Capability | Go |
|---|---|
| Per-operation provider | `enclaveprovider.NewKeyProtector(sealer, attrs)` → `enclave.WithKeyProtector` |
| Provision a sealed root | `enclaveprovider.ProvisionRoot(ctx, sealer, attrs)` |
| Root-key provider | `enclaveprovider.NewRootUnsealer(sealer, attrs, sealedRoot)` → `enclave.WithRootUnsealer` |

Errors and the envelope format: [`engineering.md`](engineering.md)
§"go-enclave provider bridge".

`pkg/enclaveprovider/pkcs11` serves the same two modes straight from a PKCS#11
token, without cgo and without a `types.Sealer`:

| Capability | Go |
|---|---|
| Open a token and check its key | `pkcs11.Open(ctx, pkcs11.Config{...})` → `*pkcs11.Token` |
| Per-operation provider | `token.KeyProtector()` → `enclave.WithKeyProtector` |
| Provision a sealed root | `token.ProvisionRoot(ctx)` |
| Root-key provider | `token.RootUnsealer(sealedRoot)` → `enclave.WithRootUnsealer` |

Its blob and errors: [`engineering.md`](engineering.md) §"go-enclave provider
over a PKCS#11 token".

## TPM policies

Named TPM policies that TPM2 keys and sealed objects are bound to
(`pkg/tpm2/policy`) replaced the PCR snapshot store (`pkg/seal/policy`,
`/api/v1/policies/*`, `Policy*`, `policy.*`), which bound nothing. The
surface, its tenancy and its error mapping are in
[`../tpm-policies/api.md`](../tpm-policies/api.md). A TPM2 seal names its
policy in `SealRequest.TPMPolicy` on every transport.

## Request and response schemas

The seal and unseal types are in `pkg/api/transport/types.go`. The barrier
types have no wire form here; `pkg/seal/strategy.go` aliases go-qrdb's (`BarrierStatus`, `ShamirConfig`, `ShamirInitResult`,
`QuorumProgress`, `RecoveryKeyResult`, `RootToken`, `SealedRootKey`) — go-xkms
does not define its own barrier vocabulary.

## Status and error mapping

| Condition | REST | gRPC / Unix | MCP |
|---|---|---|---|
| success | 200 | `OK` | `result` |
| no ciphertext and no TPM object areas (`xkms.ErrInvalidSealedData`) | 400 | `InvalidArgument` | Invalid params |
| unknown backend (`xkms.ErrBackendNotFound`) | 404 | `NotFound` | Not found |
| backend cannot seal (`xkms.ErrSealingNotSupported`) | 501 | `Unimplemented` | Method not found |
| TPM unseal refused because the PCRs changed | 409 | `FailedPrecondition` | error object |
| RBAC denial | 403 | `PermissionDenied` | error object |

## Pagination

Not applicable.

## Versioning and deprecation

gRPC package `xkmsv1`. Nothing deprecated.

The real versioning surface here is not the wire but the blob:
`sealedRootKeyVersion` in `pkg/seal/strategy.go` governs the `SealedRootKey`
format. A root key that cannot be unsealed is unrecoverable, so that constant
must be bumped on any layout change and old versions must stay readable.
