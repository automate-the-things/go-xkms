# Crypto Backends — API

> **Status: NORMATIVE** · Feature: `crypto-backends` · Repo: `go-xkms` · Last verified: 2026-12-27

The six transports and how they are shaped are described once, in
[`../key-management/api.md`](../key-management/api.md) §"How the six transports
are shaped". This page covers only the backend-discovery capabilities; every
*operation* a backend performs is reached through the key-management surface.

## Capability matrix

| Capability | REST | gRPC / Unix (`KeystoreService.`) | QUIC (HTTP/3) | MCP | Embedded | Permission |
|---|---|---|---|---|---|---|
| List backends | `GET /api/v1/backends` | `ListBackends` | same as REST | `xkms.listBackends` | `BackendService.ListBackends` | `backends:list` |
| Get backend + capabilities | `GET /api/v1/backends/{id}` | `GetBackendInfo` | same as REST | `xkms.getBackend` | `BackendService.GetBackend` | `backends:read` |
| Algorithm vocabulary | `GET /api/v1/algorithms` | `Algorithms` | same as REST | `xkms.algorithms` | `BackendService.Algorithms` | public |
| Server capabilities (which subsystems are configured) | `GET /api/v1/capabilities` | not served | same as REST | not served | — | public |
| Algorithms of one backend | `GET /api/v1/backend/algorithms` | `GetSupportedAlgorithms` | same as REST | `xkms.getSupportedAlgorithms` | `KeyManagementService.GetSupportedAlgorithms` | `keys:list` |
| Type, health and capabilities of one backend | `GET /api/v1/backend/status` | `BackendStatus` | same as REST | `xkms.backendStatus` | `KeyManagementService.BackendStatus` | `backends:read` |
| Seal and unseal round trip | `POST /api/v1/backend/test` | `BackendTest` | same as REST | `xkms.backendTest` | `KeyManagementService.BackendTest` | `backends:read` |

`GET /api/v1/algorithms` and `GET /api/v1/capabilities` are `RouteAuthPublic`
and served under `GroupRoot`, so they answer before authentication. They are
what a client uses to negotiate.

`BackendTest` never creates a key. It is refused for a TPM2 backend, for a
backend that cannot seal, and for a backend with no default sealing key yet;
the first `Seal` creates that key (`pkg/xkms/servicer_keymgmt.go:962`).

## Response schema

REST, QUIC and the MCP tool `xkms.listBackends` answer with the backend's own
`types.Capabilities` (`pkg/types/types.go:1664`) as the `capabilities` block —
the same struct the server uses internally:

```
Keys, HardwareBacked, Signing, Decryption, KeyRotation, SymmetricEncryption,
Sealing, Import, Export, KeyAgreement, ECIES, Attestation, QuantumSigning,
KeyEncapsulation, SecurityLevel, KeyAlgorithms
```

The MCP tool `xkms.getBackend` answers with `transport.BackendCapabilities`
(`pkg/xkms/servicer_backend.go:85`): the same block without `SecurityLevel` and
`KeyAlgorithms`.

gRPC and the Unix socket carry less: `GetBackendInfo` returns the name, type,
description, `hardware_backed`, `supports_signing`, `supports_decryption` and
`supports_rotation` (`pkg/api/grpc/service.go:341-369`). Use REST or MCP to
read the other capabilities; for `SecurityLevel` and `KeyAlgorithms`, use REST
or `xkms.listBackends`.

The Go client decodes every answer into `transport.BackendInfo`, whose
capability block is `transport.BackendCapabilities`
(`pkg/api/transport/types.go:31`), not `types.Capabilities`.
It has no `SecurityLevel` and no `KeyAlgorithms` field.

`ListBackends` takes `ListOption` values and pages through the same shared
`transport.PageRequestFromQuery` implementation every REST list endpoint
uses; see [`../key-management/api.md`](../key-management/api.md) §"Pagination"
for the `page` / `page_size` / `sort_field` / `sort_order` query parameters
and the **400** an invalid one gets. `GET /api/v1/backends` is unpaginated
(returns every registered backend) unless `page` is supplied.

## Status and error mapping

Standard mapping — see [`../key-management/api.md`](../key-management/api.md)
§"Status and error mapping". Backend-specific cases:

| Condition | REST | gRPC / Unix | MCP |
|---|---|---|---|
| backend name not configured | 404 | `NotFound` | error object |
| backend compiled out (no build tag) | 404 | `NotFound` | error object |
| operation the backend does not support | 501 | `Unimplemented` | error object |
| device or provider error with no class of its own | 500 | `Internal` | error object |

A backend that was compiled out is not registered, so the server answers as for
any other name it does not know. The text of a 500 is withheld from the caller
and logged on the server.

## Not on the wire

Backend *construction* — `xkms.Backend`, `xkms.BackendConfig`, the
`pkg/server/backend_<backend>.go` set, and `xkms.RegisterExternalBackend` for
backend types added by other modules — is in-process only and deliberately has
no transport surface. Deciding which backends a deployment runs is configuration,
not an API call. Remote reconfiguration would make a server's crypto posture
changeable by anyone holding an admin token, which is the opposite of what the
hardware is for.

## Versioning and deprecation

`/api/v1` and gRPC package `xkmsv1`. Adding a field to `types.Capabilities` is
additive and safe; removing one is a breaking change to the wire contract and
requires a coordinated release.
