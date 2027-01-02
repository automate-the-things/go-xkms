# PIV Smartcard — API

> **Status: NORMATIVE** · Feature: `piv-smartcard` · Repo: `go-xkms` · Last verified: 2026-12-27

Transport shapes: [`../key-management/api.md`](../key-management/api.md)
§"How the six transports are shaped".

PIV routes are registered under `/api/v1/piv` with `RouteAuthPermission`: an
authenticated identity that also holds the route's `piv:*` permission when RBAC
is enabled — the pair gRPC and MCP enforce for the same operation. Reads are
`piv:read`, certificate and key provisioning `piv:write`, deletion
`piv:delete`, and CSR generation — a signature by a slot key that never leaves
the card — `piv:use`. Admin and Owner hold all four by default.

## Capability matrix

| Capability | REST | gRPC / Unix (`KeystoreService.`) | QUIC (HTTP/3) | MCP | Embedded (`PIVService.`) | Auth / permission |
|---|---|---|---|---|---|---|
| List slots | `GET /api/v1/piv/slots` | `ListPIVSlots` | same as REST | `xkms.listPIVSlots` | `ListPIVSlots` | `piv:read` |
| Get certificate | `GET /api/v1/piv/slots/{slot}/certificate` | `GetPIVCertificate` | same as REST | `xkms.getPIVCertificate` | `GetPIVCertificate` | `piv:read` |
| Store certificate | `POST /api/v1/piv/slots/{slot}/certificate` | `StorePIVCertificate` | same as REST | `xkms.storePIVCertificate` | `StorePIVCertificate` | `piv:write` |
| Delete certificate | `DELETE /api/v1/piv/slots/{slot}/certificate` | `DeletePIVCertificate` | same as REST | `xkms.deletePIVCertificate` | `DeletePIVCertificate` | `piv:delete` |
| Generate key | `POST /api/v1/piv/slots/{slot}/generate` | `GeneratePIVKey` | same as REST | `xkms.generatePIVKey` | `GeneratePIVKey` | `piv:write` |
| Import certificate | `POST /api/v1/piv/slots/{slot}/import` | `ImportPIVCertificate` | same as REST | `xkms.importPIVCertificate` | `ImportPIVCertificate` | `piv:write` |
| Export certificate | `GET /api/v1/piv/slots/{slot}/export` | `ExportPIVCertificate` | same as REST | `xkms.exportPIVCertificate` | `ExportPIVCertificate` | `piv:read` |
| Generate CSR | `POST /api/v1/piv/slots/{slot}/csr` | `GeneratePIVCSR` | same as REST | `xkms.generatePIVCSR` | `GeneratePIVCSR` | `piv:use` |
| Import **private key** | — | — | — | — | — (SDK only: `xkms.ImportPIVKey`) | session |
| **Verify** an attestation | — | — | — | — | — (SDK only: `xkms.VerifyPIVAttestation` / `ParsePIVAttestation`) | n/a |
| PIV login | `POST /api/v1/auth/login/piv` | **MISSING — docs/13** | same as REST | **MISSING — docs/13** | — | **public** |

**PIV is the best-covered hardware feature on MCP** — all eight slot operations
have methods; WebAuthn has none. The one gap is PIV login,
which is an authentication route rather than a slot operation.

**The eight slot operations are platform-scoped** (go-xkms#1227). They
operate the server's own card, so each `XKMSService` PIV method refuses a
tenant-scoped caller -- a tenant-local Admin whose self-scoped `piv:*` grants
pass the RBAC gate included -- before the card is touched
(`pkg/xkms/servicer_piv.go:33,42,51,60,69,78,87,96`). Every transport calls
those methods and never the package-level PIV functions: REST
`pkg/api/rest/handlers_piv.go`, gRPC/Unix `pkg/api/grpc/service_piv.go`, MCP
`pkg/api/mcp/handlers_piv.go`. The answer is the one a missing tenant gets:
REST `404` (through `handleError`, `pkg/api/rest/errors.go:209-213`), gRPC
`NotFound` and MCP `JSONRPCCodeNotFound` (`pkg/api/apierrors/tables.go:133`).
The SDK-only verbs (`ImportPIVKey`, `SignPIVSlot`, `AttestPIVSlot`,
`ResetPIVDevice`) are package functions with no network route and are not
scoped. `sdk/go` exports them as `ImportPIVKey`, `SignPIV`, `AttestPIV` and
`ResetPIV` (`sdk/go/piv.go:64-98`).

`POST /api/v1/auth/login/piv` sits in `GroupAuthSession`, is `RouteAuthPublic`
(it *is* the authentication), is gated on `hasIssuer`, and runs behind the login
rate limiter. It accepts a certificate as smartcard-backed only when a presented
certificate chains to the configured PIV attestation anchor and carries the
login key's SubjectPublicKeyInfo; the token it mints records `attest_level`
(`hardware`, `software`, or `unattested` — `types.AttestLevel`, `pkg/types`,
the one vocabulary shared with go-quicbaas#379). The contract is in
[`../auth-factors/api.md`](../auth-factors/api.md).

**A recorded enrollment level never replaces the attestation.**
`PIVLoginOptions.RecordedLevel`
(`func(cert *x509.Certificate) (types.AttestLevel, bool)`) looks up the level
`pkg/xkms`'s `PIVKeyGenerator` implementations recorded on
`types.KeyAttributes.AttestLevel` when the login key was enrolled. `pkg/server`
wires it to `PIVManager.AttestLevelForCertificate`, which matches the login
certificate against every enrolled PIV slot on every registered backend by
SubjectPublicKeyInfo — the canonical qrdb SPKI SHA-256 thumbprint
(`qrdbsdk.ComputeSPKIThumbprint`, the one cert-binding algorithm already used
for admin cert binding), not a second algorithm invented for this lookup.
With `attestation_roots` configured, the login must present a verifying
attestation for its key whatever the record says, and a recorded `software`
or `unattested` level refuses it. Without roots, a recorded level decides the
claim: `hardware` is accepted, and any other level needs `allow_unattested`.
When `RecordedLevel` is nil (no PIV manager was initialized at server
composition) or reports not-found, the decision rests on the attestation, or
on `allow_unattested` when there is no anchor.

**The certificate names the tenant the user is looked up in** (go-xkms#1628).
The route is public, so no middleware has bound a tenant. `handlePIVLogin`
(`pkg/api/rest/handlers_auth.go:380`) reads it from the verified login
certificate with qrdb's `qrdbsdk.TenantFromClientCert`
(`pkg/api/rest/handlers_auth.go:446`), pinned to
`PIVLoginOptions.TrustDomain` (`pkg/api/rest/handlers_auth.go:102`). It then
normalises the tenant, binds it with `qrdbsdk.ContextWithTenant`, and resolves
the SPKI thumbprint within that tenant only. These are the same steps the ACME
admin plane takes (`pkg/acme/admin/auth_mtls.go:143`, go-xkms#1240):

- The first Subject OU and the SPIFFE SAN (`spiffe://<tenant>/<kind>/<name>`)
  must name the same tenant. The system administrator's certificate names the
  system tenant in both.
- A certificate with an OU and no SPIFFE SAN, or whose OU and SAN differ, is
  refused before the user store is read (audit reason
  `certificate tenant refused`).
- A thumbprint with no binding in the named tenant is refused (`no user
  binding`). A resolved user whose tenant is not the certificate's is also
  refused (`certificate tenant mismatch`, `pkg/api/rest/handlers_auth.go:464`).
  Every refusal answers the same generic 401 `authentication failed`.
- A tenant named in a header or the request body is never read.

`pkg/server` pins `TrustDomain` to the daemon's own trust domain,
`Server.TrustDomain()` (`pkg/server/server.go:3670`, `pkg/server/firstboot.go:477`).
A host that composes the REST server itself (`apimodule.WithPIVLogin`) sets
the field on the `PIVLoginOptions` it passes. If it is left empty, a SPIFFE SAN
from any trust domain is accepted, which qrdb reserves for tests and
single-domain labs.

## `{slot}` is a closed set

The path parameter accepts only defined PIV slots: `9a`, `9c`, `9d`, `9e`, `f9`,
and the retired range `82`–`95`. `ValidateSlot` rejects anything else, and the
rejection happens before any device access — so probing the API with arbitrary
slot values cannot advance a token's error counter.

Slot purposes are NIST SP 800-73-4's and are documented in
[`architecture.md`](architecture.md). A client choosing a slot programmatically
should allocate from the **retired** range unless it genuinely needs one of the
four standard purposes.

## Request and response schemas

Go types in `pkg/api/transport/types.go` and `types_piv_ops.go`:
`ListPIVSlotsRequest`/`Response`, `GetPIVCertificateRequest`/`Response`,
`StorePIVCertificateRequest`, `DeletePIVCertificateRequest`,
`GeneratePIVKeyRequest`/`Response`, `GeneratePIVCSRRequest`/`Response`.
Protobuf counterparts in `xkms.proto`.

`GeneratePIVKeyRequest` (`pkg/api/transport/types.go:1770-1787`) carries,
besides `backend`, `slot` and `algorithm`:

| Field | Meaning | Default |
|---|---|---|
| `output_format` | `self-signed`, `public-key`, `csr` or `ca-signed`; anything else is `ErrPIVInvalidOutputFormat` (`pkg/xkms/piv_manager.go:742-751`) | `self-signed` |
| `subject` | the common name of the certificate or CSR, taken as it is: `CN=alice,O=Example` becomes one common name, not a distinguished name (`pkg/xkms/piv_manager.go:845-858`) | the slot's name, e.g. `PIV Authentication` |
| `organization`, `country` | X.509 `O` and `C` of the subject | empty |
| `validity_days` | certificate lifetime | 3 years CA-signed, 10 years self-signed |
| `tenant_id` | tenant scope | none |

`GeneratePIVKeyResponse` (`pkg/api/transport/types.go:1790-1796`) always returns `public_key`.
`certificate` is filled for `self-signed` and `ca-signed`, `csr` for `csr` and
`ca-signed`, and `chain_pem` for `ca-signed`. `public-key` and `csr` store no certificate
in the slot (`pkg/xkms/piv_manager.go:783-814`). The formats are described in
[`engineering.md`](engineering.md) §"Key generation".

**Generating replaces the slot's key.** A second `generate` on the same slot
deletes the old key and creates a new one
(`pkg/xkms/piv_keygen_backend.go:147-153`). It is not refused because the slot
is occupied. If the old key cannot be deleted, the call fails with
`PIVRekeyError`.

`GeneratePIVCSRRequest` (`pkg/api/transport/types.go:1803-1814`) has the same
`subject` rule and takes `organization`, `organizational_unit`, `country`,
`state` and `locality` as fields of their own. An empty `subject` gives the
common name `PIV Slot <slot>`.

Note the interface shape: `ImportPIVCertificate` takes a
`*StorePIVCertificateRequest` and `ExportPIVCertificate` takes a
`*GetPIVCertificateRequest` — import/store and export/get share request types
because they differ in storage semantics, not in payload.

`ImportPIVKeyRequest`/`Response` (`types_piv_ops.go`) carry the private-key
import verb. It is **SDK-only and deliberately not on any network transport**:
its request field holds private key material, and the only transport-shaped
thing that could carry it is a wrap ceremony the caller would have to run
anyway. `ImportPIVKey` runs that ceremony internally — `GetImportParameters`,
`WrapKey`, `ImportKey` against the target backend — so key material is wrapped
to a backend-issued key before it crosses into the backend, rather than being
handed over in the clear.

Do not confuse it with `ImportPIVCertificate`, which imports a **certificate**
and shares `StorePIVCertificateRequest`. Passing a private key to that verb was
the defect that motivated adding this one: the key landed in a field named
`Certificate`.

Certificates are carried as PEM or DER per the request's format field.
**No response in this feature ever carries a private key** — `ImportPIVKeyResponse`
returns only the public half, so a caller can confirm what the slot holds.

`VerifyPIVAttestation` and `ParsePIVAttestation` read that material back —
firmware, serial, PIN and touch policy, form factor. They are SDK-only and take
their trust anchors from the caller; no vendor root ships with the SDK. A nil
error from the verifier means the **chain** verified, not that any policy is
satisfied.

**`AttestPIVSlot` refuses a slot whose key arrived by import**, with
`ErrPIVKeyImportedNotAttestable`, and returns no material. Nothing on the wire
could carry the residency-not-exclusivity distinction, so the attestation is
withheld rather than issued and misread. This matches YubiKey PIV, where
attestation is likewise available only for slot-generated keys. A key whose
origin was never recorded reads as unknown and still attests — see
[`architecture.md`](architecture.md).

`ListPIVSlots` returns one `PIVSlotStatus` per slot, for every defined slot:
`slot`, `name`, `description`, `has_cert`, `has_key`, and for a stored
certificate its subject, issuer, algorithm, key size, expiry and fingerprint
(`pkg/api/transport/types.go:1714-1727`). A slot whose key was generated with
`public-key` or `csr` shows `has_key` without `has_cert`. That is the only
reliable occupancy source; the three storage types share no index.

## Status and error mapping

| Condition | REST | gRPC / Unix | MCP |
|---|---|---|---|
| success, read or delete | 200 | `OK` | `result` |
| success, store, import, generate or CSR | 201 | `OK` | `result` |
| caller lacks the route's `piv:*` permission | 403 | `PermissionDenied` | error object |
| invalid slot identifier, certificate format or algorithm | 400 | `InvalidArgument` | JSON-RPC `-32602` |
| unknown backend | 404 | `NotFound` | error object |
| no PIV manager in the server | 503 | `FailedPrecondition` | error object |
| no certificate in the slot | 500 | `Internal` | error object |
| any other error: device absent, token locked, PIN required, storage full, unknown `output_format` | 500 | `Internal` | error object |
| tenant-scoped caller (platform scope) | 404 | `NotFound` | `JSONRPCCodeNotFound` |
| no `XKMSService` composed | 503 | `Unavailable` | — (MCP always has one) |

The classes are in `handlePIVError` (`pkg/api/rest/handlers_piv.go:415-430`)
and `PIVSentinelClasses` (`pkg/api/apierrors/tables.go:123-134`).
`PIVStorageError` carries the operation and the slot. REST does not return the
text of a 500: the body has a fixed message and the detail is in the server log.

## Pagination

`ListPIVSlots` (`GET /api/v1/piv/slots`) pages through the same shared
`transport.PageRequestFromQuery` implementation every REST list endpoint
uses; see [`../key-management/api.md`](../key-management/api.md)
§"Pagination" for the `page` / `page_size` / `sort_field` / `sort_order`
query parameters and the **400** an invalid one gets. With no `page`
parameter the full slot set is returned — bounded by the PIV standard at 25
slots, so unpaginated is the common case in practice, but a caller may still
opt in.

## Versioning and deprecation

`/api/v1/piv/*`, gRPC package `xkmsv1`. Slot identifiers and certificate
encodings are NIST-defined and will not change.

The one local versioning hazard is not on the wire: TPM2 NV indices are derived
from each slot's fixed certificate ID (`piv-cert-<slot>`,
`pkg/pivcert/tpm2/slotmodel.go:55-81`). Changing an ID orphans every
certificate already stored under it, so it is a migration rather than a
refactor — see [`engineering.md`](engineering.md) §"TPM2 NV storage".
