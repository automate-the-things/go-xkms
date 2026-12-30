# Trust Roots — API

> **Status: NORMATIVE** · Feature: `trust-roots` · Repo: `go-xkms` · Last verified: 2026-12-27

Design: [`architecture.md`](architecture.md). Service: `XKMSService`
(`pkg/xkms/servicer_trust_roots.go`), which every transport calls.

## Tenancy

The store is platform state. Every operation is system-scope only
(`qrdbsdk.IdentityIsSystemTenant`, `pkg/xkms/servicer_trust_roots.go:42`): a tenant-scoped caller is refused with the
unknown-tenant not-found (`xkms.TenantBindingError`) before the store is read.

## Operations

| Operation | REST | gRPC / Unix (`KeystoreService.`) | MCP tool | Permission |
|---|---|---|---|---|
| List roots | `GET /api/v1/trust-roots[?purpose=]` | `TrustRootList` | `trust.root.list` | `trust_roots:list` |
| Get a root, PEM included | `GET /api/v1/trust-roots/{fingerprint}` | `TrustRootGet` | `trust.root.get` | `trust_roots:get` |
| Import a PEM bundle | `POST /api/v1/trust-roots` | `TrustRootImport` | `trust.root.import` | `trust_roots:import` |
| Quarantine a root (purpose `synced`) | `POST /api/v1/trust-roots/{fingerprint}/quarantine` | `TrustRootQuarantine` | `trust.root.quarantine` | `trust_roots:update` |
| Remove a root | `DELETE /api/v1/trust-roots/{fingerprint}` | `TrustRootRemove` | `trust.root.remove` | `trust_roots:delete` |

- Routes: `pkg/api/rest/routes.go:499-503`. RPCs:
  `pkg/api/grpc/proto/xkmsv1/xkms.proto:978-1001`. MCP methods:
  `pkg/api/mcp/server.go:531-535`, each registered with its permission.
- QUIC serves the REST routes over HTTP/3; the embedded transport calls
  `XKMSService` directly, and the MCP client transport calls the MCP methods. The USB transport (the xkey Android companion)
  answers `usb.ErrNotSupported` for the whole family.
- The client side is `transport.TrustRootService`, part of `transport.Client`
  (`pkg/api/transport/client.go:642`). The REST and QUIC clients share
  `wire.TrustRootClient`; the gRPC and Unix clients share
  `pbconv.TrustRootClient`.
- `trust_roots:*` is owned by xkms and declared `ScopeCross`
  (`pkg/apimodule/module_scopes.go:262-266`).
- The list is sorted by subject and unpaged: the store holds anchors, not
  issued certificates.
- List and get answer with the roots in effect. When a signed trust-root list
  replaced the roots of a purpose, they show the list's roots, with source
  `root-list`. See [architecture.md](architecture.md#signed-trust-root-lists).

## Schema

`TrustRoot` (`pkg/api/transport/types_trust_roots.go`; proto `TrustRoot`):

| Field | JSON | Meaning |
|---|---|---|
| `Fingerprint` | `fingerprint` | lowercase hex SHA-256 of the DER certificate, 64 characters |
| `Purpose` | `purpose` | `general`, `user-ca`, `bootstrap-ca`, `tpm-manufacturer`, `android-hardware`, `idevid-issuer`, `image-signer`, `vm-vendor`, `authenticator-maker`, or `synced` for a quarantined root |
| `Subject`, `Issuer`, `Algorithm` | `subject`, `issuer`, `algorithm` | from the certificate |
| `NotBefore`, `NotAfter`, `AddedAt` | `not_before`, `not_after`, `added_at` | RFC 3339, UTC |
| `Source` | `source` | where the root came from, when known |
| `PEM` | `pem` | the certificate; set by get only |

Requests:

- List: `purpose` (optional) keeps one purpose.
- Get, quarantine, remove: `fingerprint`.
- Import: `pem` (one or more `CERTIFICATE` blocks), `purpose` (optional;
  empty classifies each certificate from its contents), `source` (optional).
  The answer is `{added, skipped}`; a certificate already held is skipped and
  keeps its purpose.

Status codes: list, get, import and quarantine answer `200`; remove answers
`204` (gRPC `TrustRootRemoveResponse`, MCP `{"fingerprint": …}`).

## Errors

| Condition | REST | gRPC | MCP |
|---|---|---|---|
| Tenant-scoped caller; unknown fingerprint | 404 | `NotFound` | not found |
| Malformed fingerprint, purpose, certificate or body | 400 | `InvalidArgument` | invalid params |
| Change a signed list rules out: importing another root into a purpose a list replaced, reclassifying or removing a root a list carries, or removing a quarantined root a list carries. Quarantine is never refused for this reason | 409 | `FailedPrecondition` | internal error |
| Store not composed or closed | 503 | `Unavailable` | service unavailable |
| Missing permission | 403 | `PermissionDenied` | permission denied |

The table behind it is `apierrors.TrustRootSentinelClasses`; see
[engineering.md](engineering.md#error-semantics).
