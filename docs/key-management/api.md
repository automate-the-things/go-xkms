# Key Management — API

> **Status: NORMATIVE** · Feature: `key-management` · Repo: `go-xkms` · Last verified: 2026-10-18

## How the six transports are shaped

Read this once; every feature folder's `api.md` uses the same convention.

| Transport | Wire form | Where it is served | Client |
|---|---|---|---|
| **embedded** | direct Go call, no wire | `pkg/xkms.XKMSService` | `sdk/go`, `transport.Client` |
| **unix** | gRPC `xkmsv1.KeystoreService` over TLS on a Unix domain socket | the embedded qrdb node's unix listener, which hosts the xkms module (`pkg/server/qrdb_node.go`) | `pkg/api/transport/unix` |
| **rest** | HTTP/1.1+HTTP/2 JSON, route table in `pkg/api/rest/routes.go` | `pkg/api/rest` | `pkg/api/transport/rest` |
| **grpc** | gRPC `xkmsv1.KeystoreService` over TCP | `pkg/api/grpc` | `pkg/api/transport/grpc` |
| **quic** | **HTTP/3 over the same REST paths** | the REST handler set | `pkg/api/transport/quic` |
| **mcp** | JSON-RPC 2.0, dotted method names | `pkg/api/mcp` | `pkg/api/transport/mcp` |

A seventh, product-specific transport — **usb** (`pkg/api/transport/usb`) — carries
the phone/CTAP path. It is a Noise-XX-encrypted JSON-RPC channel over USB AOA
and deliberately implements only `Connect`/`Close`/`Healthy`/`Request`; every
unsupported service method on it returns `ErrNotSupported`. The "all six
transports" completeness rule does not apply to it.

gRPC, QUIC, Unix and MCP each assert conformance to the full client contract at
compile time (`var _ transport.Client = (*Transport)(nil)`). MCP's `FIDO2Service`
methods (`BeginRegistration`, `FinishRegistration`, `BeginAuthentication`,
`FinishAuthentication`) satisfy that contract but are a deliberate, permanent
exclusion rather than a real implementation: an MCP tool-call surface is
agent-facing and must not mint sessions or enrol credentials, so those four
methods always return the typed `pkg/api/transport/mcp.ErrIdentityCeremonyExcluded`
(issue #193). See [`../webauthn/api.md`](../webauthn/api.md) §Capability matrix
for the full rationale and the capability-discovery mechanism
(`pkg/api/mcp.ModuleMethods` never lists a tool for these methods).

REST authorization is data: every route carries a `RouteSpec` with a
`RouteAuth` classification (`RouteAuthPublic`, `RouteAuthSession`,
`RouteAuthPermission`) and, for permission routes, a `Resource:Action` pair
from the `pkg/auth` vocabulary. The same table drives the legacy in-process
server and the unified-API-server `ServiceModule` in `pkg/apimodule`, so a
route exists on both paths with the same permission by construction.

The same table bounds every request body. `BodyLimitMiddleware`
(`pkg/api/rest/middleware_bodylimit.go:67`) is installed on each route on both
mounts — `registerRoutes` (`pkg/api/rest/server.go:724,759`) and `BindRoute`
(`pkg/api/rest/module_support.go:43`) — with the route's
`RouteSpec.MaxBodyBytes` (`routes.go:81`): 1 MiB (`DefaultMaxBodyBytes`,
`middleware_bodylimit.go:29`) unless the route carries caller data. Sign,
verify, encrypt, decrypt, seal and unseal take `BulkMaxBodyBytes`, 4 MiB
(`:35`, `routes.go:118`), in line with the gRPC transports' 4 MiB receive
limit. A body over the bound is answered 413 with a `RequestTooLargeError`
naming the bound, whether the client declared its length or streamed it: a
streamed overflow replaces the handler's own error response
(`middleware_bodylimit.go:113`). The listener also sets `ReadHeaderTimeout`,
10 s by default (`server.go:336,638`).

The REST rate limiters (`ratelimit.Middleware`, `pkg/ratelimit/ratelimit.go:246`)
key on `TrustedProxies.ClientIP` (`pkg/ratelimit/clientip.go:102`): the
transport peer's IP without its port, or — only when that peer is listed in
`server.trusted_proxies` — the right-most untrusted `X-Forwarded-For` hop.
The resolved address is then folded through `ratelimit.RateLimitKey`
(`clientip.go:171`, go-xkms#1179) before it becomes the bucket key: unchanged
for IPv4, masked to its `/64` for IPv6, so a client cannot evade the limiter
by rotating through addresses an ISP delegates it within one `/64`. The
limiter tracks at most `DefaultMaxClients` (100,000, `ratelimit.go:52`)
clients; while full it refuses new clients until idle ones are cleaned up.

## Capability matrix

| Capability | REST | gRPC / Unix (`KeystoreService.`) | QUIC (HTTP/3) | MCP | Embedded | Permission |
|---|---|---|---|---|---|---|
| List backends | `GET /api/v1/backends` | `ListBackends` | same as REST | `xkms.listBackends` | `ListBackends` | `backends:list` |
| Get backend | `GET /api/v1/backends/{id}` | `GetBackendInfo` | same as REST | `xkms.getBackend` | `GetBackend` | `backends:read` |
| Algorithms | `GET /api/v1/algorithms` | `Algorithms` | same as REST | `xkms.algorithms` | `Algorithms` | public |
| Generate key | `POST /api/v1/keys` | `GenerateKey` | same as REST | `xkms.generateKey` | `GenerateKey` | `keys:create` |
| List keys | `GET /api/v1/keys` | `ListKeys` | same as REST | `xkms.listKeys` | `ListKeys` | `keys:list` |
| Get key | `GET /api/v1/keys/{id}` | `GetKey` | same as REST | `xkms.getKey` | `GetKey` | `keys:get` |
| Delete key | `DELETE /api/v1/keys/{id}` | `DeleteKey` | same as REST | `xkms.deleteKey` | `DeleteKey` | `keys:delete` |
| Sign | `POST /api/v1/keys/{id}/sign` | `Sign` | same as REST | `xkms.sign` | `Sign` | `keys:sign` |
| Verify | `POST /api/v1/keys/{id}/verify` | `Verify` | same as REST | `xkms.verify` | `Verify` | `keys:verify` |
| Rotate (new current version) | `POST /api/v1/keys/{id}/rotate` | `RotateKey` | same as REST | `xkms.rotateKey` | `RotateKey` | `keys:rotate` |
| List key versions | `GET /api/v1/keys/{id}/versions` | `ListKeyVersions` | same as REST | `xkms.listKeyVersions` | `ListKeyVersions` | `keys:list` |
| Enable / disable a version | `POST /api/v1/keys/{id}/versions/{n}/enable\|disable` | `EnableKeyVersion`, `DisableKeyVersion` | same as REST | `xkms.enableKeyVersion`, `xkms.disableKeyVersion` | same | `keys:rotate` |
| Retire a version | `POST /api/v1/keys/{id}/versions/{n}/retire` | `RetireKeyVersion` | same as REST | `xkms.retireKeyVersion` | `RetireKeyVersion` | `keys:delete` |
| Enable / disable all versions | `POST /api/v1/keys/{id}/versions/enable-all\|disable-all` | `EnableAllKeyVersions`, `DisableAllKeyVersions` | same as REST | `xkms.enableAllKeyVersions`, `xkms.disableAllKeyVersions` | same | `keys:rotate` |
| Rotate every key of a tenant | `POST /api/v1/keys/rotate-all` | `RotateScopeKeys` | same as REST | `xkms.rotateScopeKeys` | `RotateScopeKeys` | `keys:rotate` |
| Encrypt (AEAD) | `POST /api/v1/keys/{id}/encrypt` | `Encrypt` | same as REST | `xkms.encrypt` | `Encrypt` | `keys:encrypt` |
| Decrypt (AEAD) | `POST /api/v1/keys/{id}/decrypt` | `Decrypt` | same as REST | `xkms.decrypt` | `Decrypt` | `keys:decrypt` |
| Encrypt asym (OAEP) | `POST /api/v1/keys/{id}/encrypt-asym` | `EncryptAsym` | same as REST | `xkms.asymmetricEncrypt` | `EncryptAsym` | `keys:encrypt` |
| Decrypt asym (OAEP) | via `POST /api/v1/keys/{id}/decrypt` | `Decrypt` | same as REST | `xkms.asymmetricDecrypt` | `Decrypt` | `keys:decrypt` |
| Import params | `POST /api/v1/keys/import-params` | `GetImportParameters` | same as REST | `xkms.getImportParameters` | `GetImportParameters` | `keys:import` |
| Import key | `POST /api/v1/keys/import` | `ImportKey` | same as REST | `xkms.importKey` | `ImportKey` | `keys:import` |
| Export key | `POST /api/v1/keys/{id}/export` | `ExportKey` | same as REST | `xkms.exportKey` | `ExportKey` | `keys:export` |
| Export raw material | `POST /api/v1/keys/{id}/export-material` | `ExportKeyMaterial` | same as REST | `xkms.exportKeyMaterial` | `ExportKeyMaterial` | `keys:export` |
| Copy key | `POST /api/v1/keys/copy` | `CopyKey` | same as REST | `xkms.copyKey` | `CopyKey` | `keys:create` |
| Wrap (material in) | `POST /api/v1/keys/wrap` | `WrapKey` | same as REST | `xkms.wrapKey` | `WrapKey` | `keys:encrypt` |
| Unwrap (material in) | `POST /api/v1/keys/unwrap` | `UnwrapKey` | same as REST | `xkms.unwrapKey` | `UnwrapKey` | `keys:decrypt` |
| Wrap by ID | `POST /api/v1/keys/wrap-by-id` | `WrapKeyByID` | same as REST | `xkms.wrapKeyByID` | `WrapKeyByID` | route-level session |
| Unwrap by ID | `POST /api/v1/keys/unwrap-by-id` | `UnwrapKeyByID` | same as REST | `xkms.unwrapKeyByID` | `UnwrapKeyByID` | route-level session |
| Derive (ECDH) | `POST /api/v1/keys/derive-ecdh` | `DeriveKeyECDH` | same as REST | `xkms.deriveKeyECDH` | `DeriveKeyECDH` | route-level session |
| Derive (KDF) | **MISSING — docs/13** | `DeriveKey` | **MISSING — docs/13** | `xkms.deriveKey` | `DeriveKey` | `keys:derive` |
| Derive ECDH (secure) | **MISSING — docs/13** | `DeriveKeyECDHSecure` | **MISSING — docs/13** | **MISSING — docs/13** | — | — |
| Attest key | `POST /api/v1/attest` | `AttestKey` | same as REST | `xkms.attestKey` | `AttestKey` | `keys:get` |
| Health | `GET /health`, `/health/live`, `/health/ready`, `/health/startup` | `Health` | same as REST | `xkms.health` | `Health` | public |
| Capabilities | `GET /api/v1/capabilities` | **MISSING — docs/13** | same as REST | **MISSING — docs/13** | — | public |

Sign, encrypt and encrypt-asym report the key version they used as
`key_version`; verify, decrypt and unseal accept one, and every operation that
names a key resolves it through its versions. The fields, the version each
operation chooses and the errors are in
[`../tpm-policies/api.md`](../tpm-policies/api.md), "Key versions".

### Per-board OTA image keys

Each trusted-firmware board has one ES256 key, which signs its OTA images.
The contract (board-id format, ES256 only, rotation and errors) is in
[engineering.md](engineering.md#per-board-ota-image-keys).

| Capability | REST | gRPC / Unix (`KeystoreService.`) | QUIC (HTTP/3) | MCP | Embedded / SDK | Permission |
|---|---|---|---|---|---|---|
| Create a board key | `POST /api/v1/ota-image-keys/{board}` | `CreateOTAImageKey` | same as REST | `xkms.createOTAImageKey` | `CreateOTAImageKey` | `keys:create` |
| Rotate a board key | `POST /api/v1/ota-image-keys/{board}/rotate` | `RotateOTAImageKey` | same as REST | `xkms.rotateOTAImageKey` | `RotateOTAImageKey` | `keys:rotate` |
| Sign an OTA image | `POST /api/v1/ota-image-keys/{board}/sign` | `SignOTAImage` | same as REST | `xkms.signOTAImage` | `SignOTAImage` | `keys:sign` |
| Export a board public key | `GET /api/v1/ota-image-keys/{board}/public-key` | `ExportOTAImagePublicKey` | same as REST | `xkms.exportOTAImagePublicKey` | `ExportOTAImagePublicKey` | `keys:get` |

The public key export returns `key_id`, `board_id`, `version` (the current
key version), `raw` (the 64-byte X || Y, base64 in JSON) and `cose_key` (a
COSE_Key with `kid` = the key id, base64 in JSON). A board with no key
returns 404 on REST and a key-not-found error on MCP. Reading a public key
takes `keys:get`, the same as `xkms.getPublicKey`. The REST backend comes
from the `backend` query parameter. The REST route is at
`pkg/api/rest/routes.go:197` (handler `pkg/api/rest/handlers_ota_image.go:134`),
the MCP method at `pkg/api/mcp/server.go:275` (handler
`pkg/api/mcp/handlers_ota_image.go:97`), and the server-side method on
`transport.Servicer` at `pkg/api/transport/servicer.go:124`. The gRPC RPC
is at `pkg/api/grpc/proto/xkmsv1/xkms.proto:78` (service method
`pkg/api/grpc/service_ota_image.go:120`), and the client method on
`transport.Client` at `pkg/api/transport/client.go:79`, carried by every
client transport (gRPC, Unix, embedded, REST, QUIC and MCP). `xkmsctl key
ota-image export <board-id>` calls it (`cmd/xkmsctl/key_ota_image.go:73`).

Where each call is defined:

- REST: the four `/ota-image-keys/{board}` routes are at
  `pkg/api/rest/routes.go:213-216`, each gated on a go-qrdb
  `qrdbsdk.PermissionKeys*` constant. Sign uses the bulk body limit
  (`permQRDBBulk`, `:216`).
- gRPC: the RPCs and their permissions are at
  `pkg/api/grpc/proto/xkmsv1/xkms.proto:66-80`. Unix carries the same RPCs
  over its socket (`pkg/api/transport/unix/transport.go:475`, `:498`,
  `:525`).
- QUIC: the client sends the REST paths over HTTP/3
  (`pkg/api/transport/quic/transport.go:949`, `:971`, `:993`).
- MCP: the tools are registered at `pkg/api/mcp/server.go:273-275`.
- SDK: the methods are on `transport.Client`
  (`pkg/api/transport/client.go:71-79`). `sdk/go` re-exports the request
  types (`sdk/go/xkms.go:347-348`).

Every call names the key by the board id, and the permission is checked on
the board's key ID, `ota-image-<board-id>`.

**Requests.**

| Transport | Create / rotate | Sign |
|---|---|---|
| REST | board in `{board}`; body `{"backend", "algorithm"}` (`pkg/api/rest/handlers_ota_image.go:29-33`) | body `{"backend", "data", "data_is_digest"}` (`:37-42`) |
| gRPC | `OTAImageKeyRequest {board_id, backend, algorithm}` (`xkms.proto:1327-1333`) | `SignOTAImageRequest {board_id, backend, data, data_is_digest}` (`:1336-1342`) |
| MCP | `{board_id, backend, algorithm}` (`pkg/api/mcp/handlers_ota_image.go:24-29`) | `{board_id, backend, data, data_is_digest}` (`:32-38`) |

`algorithm` is optional. It must be `ES256`, and empty selects it.

**Responses.**

- Create returns the generate-key response. Over REST it is `201 Created`
  (`handlers_ota_image.go:93-98`).
- Rotate returns the rotate-key response, with the new `key_version` and
  `certificate_reissue_required` (`:121-129`).
- Sign returns `signature`, `algorithm` and the `key_version` that signed
  (`:153-157`). `signature` is the RFC 9053 §2.1 fixed-width `r || s`
  (64 bytes for ES256), the OTA_AUTH encoding of ruling 136, not ASN.1 DER.
  Every transport carries those bytes unchanged. Every other signature,
  including the generic sign on the same key, stays DER.

The errors are in
[engineering.md](engineering.md#per-board-ota-image-keys).

### Encrypt's RSA fallback is PKCS#1 v1.5, and is refused by default

`Encrypt` dispatches on the named key's type: a symmetric key uses the
backend's AEAD (`pkg/xkms/servicer_crypto.go:613`); an RSA key falls back to
raw PKCS#1 v1.5 encryption (`pkg/xkms/servicer_crypto.go:699`), the
construction `CKM_RSA_PKCS` names. PKCS#1 v1.5 authenticates nothing and its
conformance check is the Bleichenbacher/Marvin decryption oracle (RFC 8017
§7.2.2), so as of the 2026-09-28 crypto audit this fallback is refused
(`pkg/xkms/servicer_crypto.go:689`) unless `crypto.allow_legacy_key_wrap: true`
is set — the same operator setting that already gated the matching
`WrapKeyByID` mechanism (`pkg/xkms/servicer_wrapkey.go:105`). A caller that
needs to encrypt under an RSA key should call `EncryptAsym`
(`pkg/xkms/servicer_crypto.go:856`, `POST /api/v1/keys/{id}/encrypt-asym`)
instead: RSA-OAEP is unconditionally available and requires no configuration
change.

### Decrypt's RSA fallback (PKCS#1 v1.5) is refused by default, symmetric with Encrypt

`Decrypt` mirrors `Encrypt`'s split: a symmetric key uses the backend's AEAD
(`pkg/xkms/servicer_crypto.go:788`); an RSA key falls back to
`crypto.Decrypter.Decrypt` (`pkg/xkms/servicer_crypto.go:844`) under the
padding named on the request's `padding` field ("" or `"pkcs1v15"` for
PKCS#1 v1.5, `"oaep"` for RSA-OAEP). Until go-xkms#1283, this was the one
PKCS#1 v1.5 construction in the service that ran unconditionally: `Encrypt`'s
matching fallback, `WrapKeyByID`'s `CKM_RSA_PKCS` mechanism and `UnwrapKeyByID`
all refused it by default, but `Decrypt` performed it regardless of policy.

`asymDecrypterOpts` (`pkg/xkms/servicer_crypto.go:917`) now applies the same
gate: PKCS#1 v1.5 — named explicitly or left unnamed, since an unnamed padding
still means PKCS#1 v1.5 — is refused unless `crypto.allow_legacy_key_wrap:
true` is set, the same setting `Encrypt`'s fallback and the wrap/unwrap RPCs
already read. The unnamed-padding default itself is unchanged: `Encrypt`'s
asymmetric fallback has exactly one construction (PKCS#1 v1.5), so a `Decrypt`
that defaulted an unnamed padding to OAEP could never read back what `Encrypt`
produced. A caller who wants RSA-OAEP over `Decrypt` names it explicitly
(`padding: "oaep"`), exactly as `EncryptAsym` requires unconditionally on its
side of the same round trip.

A bad ciphertext under PKCS#1 v1.5 or RSA-OAEP reports one uniform,
undifferentiated failure (`pkg/xkms/servicer_crypto.go:871`,
`wrapAsymDecryptError`), discarding whatever diagnostic text the backend's own
`crypto.Decrypter` attached: PKCS#1 v1.5's conformance check is the
Bleichenbacher/Marvin decryption oracle and RSA-OAEP's decoding check is the
Manger oracle (RFC 8017 §§7.1.2, 7.2.2), and `Decrypt` is reachable over every
transport with a caller-designated key and a caller-supplied ciphertext, so a
distinguishable failure reason is the oracle's confirmation bit. This mirrors
`ErrUnwrapCiphertextRejected`, the same discipline `UnwrapKeyByID` already
applies to its own RSA constructions. A backend capability refusal (a TPM2
raw-decrypt refusal on a sign-only key, for instance) is unaffected and still
reports its own text under `ErrOperationNotSupported`, since that names a
static capability boundary rather than a property of the ciphertext.

### MCP names some import/export fields differently from the request struct

The MCP params structs and the `transport.*Request` structs are two views of
the same call, and three fields are spelled differently on purpose. The MCP
vocabulary is the one every params struct on that transport shares.

| Call | `transport.*Request` | MCP params | Note |
|---|---|---|---|
| Import | `wrapped_key_material` (bytes) | `wrapped_key` (bytes) | name only |
| Unwrap | `wrapped_key_material` (bytes) | `wrapped_key` (bytes) | name only |
| Wrap | `wrapping_public_key` (**DER** bytes) | `wrapping_public_key_pem` (**PEM** text) | name *and* encoding |
| Unwrap | `wrapping_public_key` (**DER** bytes) | `wrapping_public_key` (**PEM** text) | encoding only |

`pkg/api/transport/mcp` builds each params struct by name and PEM-encodes the
wrapping key on the way out, so the two sides are linked at compile time. Before
#159 and #255 it marshalled the request struct directly, and every import,
wrap and unwrap over that transport arrived unusable — the material or the
wrapping key simply absent.

Watch the encoding, not just the name: a DER `[]byte` assigned into the PEM
`string` field marshals as base64, which is non-empty and looks correct right up
until the handler calls `pem.Decode` and gets `nil`.

`backend` and `key_spec` reach the MCP wrap and unwrap params as of #255; before
that both ran against the process-default keystore whatever the caller named.
`tenant_id` is **not** an MCP field on any of these calls — the tenant comes
from the authenticated identity, and supplying one on the wire is an error.

Still outstanding: `CopyKeyParams` carries `hash` and `aes_key_size` that
`transport.CopyKeyRequest` cannot express, so no caller of this transport can
set them (#155).

### The REST body spells the same fields the same way as MCP

The REST bodies of the ceremony (`POST /api/v1/keys/import-params`, `/wrap`,
`/unwrap`, `/import`) carry the material as `wrapped_key` and the wrapping key
as PEM text under `wrapping_public_key_pem`, and the import-parameters response
returns the wrapping key as PEM. Those bodies are defined once, in
`pkg/api/rest/wire`, which the REST handlers alias and the REST and QUIC
client transports build **by name**: `wire.NewImportKeyRequest`,
`NewWrapKeyRequest`, `NewUnwrapKeyRequest`, `NewGetImportParametersRequest`,
and `Transport()` on the two responses, which PEM-encode the wrapping key on
the way out and decode it on the way back. A wrapping key that is not DER
PKIX is refused locally with `wire.ErrWrappingPublicKeyNotDER` before any
request is sent. The contract test in that package pins every field of every
body against `transport.*Request`, so a field one side can express and the
other drops cannot come back.

Before this the two transports marshalled the contract struct straight onto
the route: the material arrived under a name the handler did not read, the
wrapping key arrived as base64 where PEM was expected, the import-parameters
response came back with no wrapping key, and `partition`, `metadata` and
`key_spec` were dropped. No import, wrap or unwrap over REST or QUIC could
have worked; the REST body also now carries `partition`, `metadata` and
`key_spec`, and `GenerateKeyRequest` carries `partition`.

### The key lifecycle RPCs are service adapters on every transport (go-xkms#1218)

`GetKey`, `ListKeys`, `DeleteKey`, `RotateKey`, `ExportKey` and `CopyKey` on
REST (`pkg/api/rest/handlers.go:327`, `:369`, `:522`, `:557`, `:1600`,
`:1660`) and gRPC (`pkg/api/grpc/service.go:430`, `:469`, `:594`, `:625`,
`:1500`, `:1675`) validate their request, authorize it, and call the
matching `XKMSService` method; they no longer touch a backend. MCP and the
embedded transport already reached the service for `GetKey`, `RotateKey` and
`CopyKey`.

**Tenancy.** Every one of these resolves the key, or lists keys, inside the
caller's tenant, taken from the authenticated identity — never from the
request. A tenant naming another tenant's key gets exactly the response a key
no tenant holds gets: REST `404` with the same body, gRPC `NotFound` with the
same message. A listing returns the caller's keys only, and its `total`
counts only those. A platform-scoped caller (no identity, or the reserved
system tenant) sees every tenant's keys, as before. Before go-xkms#1218, REST
let any tenant read, list, delete, rotate, export and copy any other tenant's
keys, and gRPC let any tenant read and list them.

**`CopyKey` semantics.** A copy is the same key under a new name: the
destination takes the source key's algorithm, size, curve, hash and partition
(`pkg/xkms/servicer_key.go:566`), and — since go-xkms#1223 —
`types.ValidateRSAKeySize` refuses a source whose RSA modulus is below 2048
bits before the export/import runs (`pkg/xkms/servicer_key.go:614`), reported
as `400` / `InvalidArgument` on every transport through the same
`*xkms.ErrValidation` path every other key-op validation failure uses. The
copy lands in the caller's tenant in the destination backend, and the
material is wrapped for the destination's own import parameters
(`ExportKeyTo`). REST's, gRPC's and MCP's `CopyKeyRequest` / `CopyKeyParams`
never had, or (as of go-xkms#1223) no longer have, `key_type`, `key_size` or
`curve`: the service has always ignored them, so they were removed from the
wire types, the xkmsctl `key copy` flags and the TypeScript SDK mirror rather
than kept as dead input. `hash` and `aes_key_size` remain on MCP's
`CopyKeyParams` only — see the "still outstanding" note above (#155).

**Wire changes.** Response shapes are unchanged except:

| RPC | Transport | Change |
|---|---|---|
| not-found on Get, Delete, Rotate, Export | REST | body `error` is `keystore: key not found` (was `backend: key not found`) |
| not-found on Copy | REST | body `error` is `source key backend: keystore: key not found` (was `source key not found: <id>`) |
| not-found on Delete, Rotate, Export, Get | gRPC | message is `keystore: key not found` (was `key not found: key <id> not found`) |
| unknown backend | REST, gRPC | message is `keystore: backend not found: <name>` (Copy: prefixed `source backend: ` / `destination backend: `) |
| malformed backend name | REST, gRPC | `400` / `InvalidArgument` (REST was `404`, gRPC `NotFound`) |
| backend with no import/export support | REST, gRPC | `501` / `Unimplemented` with `keystore: operation not supported: backend <name>: backend: key export not supported` (or `key import not supported` for a Copy destination) |
| Get whose key handle cannot be read | REST | `200` with the metadata and no `public_key_pem` (was `500`) |
| Get | gRPC | `public_key_pem` is filled for every asymmetric key, not only signing keys |
| Rotate of a key with no encodable public key | gRPC | `OK` with an empty `public_key_pem` (was `Internal`) |
| no service wired | REST, gRPC | `503` / `Unavailable` |

`transport.KeyInfo` gained `key_size`, `curve` and `partition`, and
`transport.RotateKeyResponse` gained `key_type`, so the service carries what
gRPC's `KeyInfo` and both transports' rotate responses already reported.

### A name in use is refused, on every transport

A key's name is unique in its tenant and backend, whatever the key's
algorithm. `GenerateKey`, `ImportKey`, `CopyKey` (the destination name) and
`UnwrapKeyByID` (the target name) refuse a name in use, also when the existing
key has another algorithm, and leave the existing key unchanged. Of two such
calls at once, exactly one succeeds. The same name stays free in another
backend and for another tenant. `RotateKey` keeps the name and adds a version.

| Transport | Answer |
|---|---|
| REST, QUIC | `409 Conflict` |
| gRPC, Unix socket | `AlreadyExists` |
| MCP | the already-exists code |

### Import names the key's algorithm, on every transport

`ImportKey` takes the algorithm of the key being imported in a `key_type` field
— `"rsa"`, `"ecdsa"`, `"ed25519"`, `"symmetric"`/`"aes"` — with `key_size` and
`curve` as its parameters. It is **required**: the algorithm cannot be recovered
from wrapped material at the service layer, and guessing one stores the key
under an identifier that does not describe it.

Do not confuse it with `algorithm`, which on every import request names the
**wrapping** algorithm the material arrived under.

REST's and gRPC's `ImportKey` and `GetImportParameters` handlers now call
`XKMSService.ImportKey` / `.GetImportParameters` directly, the same
service-layer delegation `GenerateKey` received in go-xkms#1214: the
service's capability resolution now asserts only the import half
(`backend.ImportBackend`), never the full `backend.ImportExportBackend`
union, so an AWS-KMS-shaped import-only backend reaches it exactly as it
reaches the handlers' pre-go-xkms#1216 local implementation
(go-xkms#1216). The service enforces the same 2048-bit RSA floor
`GenerateKey` does (go-xkms#1204) as part of building the key's attributes,
so no transport-level `types.KeyAttributes.Validate()` call is needed
anymore. See
[engineering.md § Import/export capability resolution is split by direction](engineering.md#importexport-capability-resolution-is-split-by-direction-go-xkms1216)
for the capability-resolution detail.

| Transport | field |
|---|---|
| REST | `key_type` in `ImportKeyRequest`, with `key_size`, `curve`, `hash`, `aes_key_size`, `exportable`, `sensitive` |
| gRPC | `key_type` in `ImportKeyRequest`, with `key_size`, `curve`, `hash`, `partition`, `exportable` (optional), `sensitive` |
| MCP | `key_type` in `xkms.importKey` params, with `key_size`, `curve`, `hash`, `aes_key_size`, `partition`, `exportable`, `sensitive` |

The first half of the ceremony takes the same vocabulary: `key_type` (with
`key_size` and `curve`) on `POST /api/v1/keys/import-params`, gRPC
`GetImportParametersRequest` and the `xkms.getImportParameters` params tells
the backend what the caller intends to import, and the response's `key_spec`
names what it will accept (`RSA_2048`, `AES_256`, `ECC_NIST_P256`, ...). A
request that declares nothing gets `UNKNOWN`, and the caller learns the
intended algorithm only at import time. The MCP params carried no such field
until now, so every MCP answer was `UNKNOWN`; the MCP handler now resolves
the request through the service, as the import does, and the MCP client
transport builds the params by name and decodes the PEM wrapping key in the
result back to the DER the contract carries.

`exportable` and `sensitive` are the same controls `GenerateKeyRequest`
carries. `exportable` is optional on every transport: absent, the import keeps
the write-once default (symmetric material exportable, asymmetric not);
`false` imports non-extractable secret material that `export-material` and
`export` refuse for the key's whole lifetime. `sensitive` marks the key
CKA_SENSITIVE independently of `exportable`.

The MCP tool carried no such field until go-xkms#53: it built attributes from
the key ID alone, so the key was stored describing no algorithm and the
backend's check of material against its declared type had nothing to check
against.

`hash`, `aes_key_size` and `partition` reached the MCP params only in
go-xkms#159; before that the params struct could not represent them, so a
symmetric import over MCP failed on a zero key size and any requested digest or
partition was discarded.

**The MCP field carrying the key material is `wrapped_key`**, not the
`wrapped_key_material` the REST and embedded `ImportKeyRequest` use. The name
is the one every params struct on that transport uses for wrapped material.
`pkg/api/transport/mcp` builds the params struct by name so the two cannot
drift apart silently again — which they had, and every import over that
transport arrived with no key material at all until go-xkms#159.

`tenant_id` is deliberately **not** an MCP import field: the MCP handlers take
the tenant from the authenticated caller and reject a wire-supplied one.

### `GetTLSCertificate`'s response is one canonical type on every transport

`GetTLSCertificate`'s response is `pkg/api/transport.GetTLSCertificateResponse`
(`key_id`, `certificate_pem`, `chain_pem`) — the same struct every server
handler builds and every client transport decodes, with no per-transport
variant. `chain_pem` is a JSON array, one PEM-encoded certificate per chain
entry, leaf excluded (matching `GetTLSCertificateResponse.cert_chain_pem` in
`pkg/api/grpc/proto/xkmsv1/xkms.proto`). The private key never travels on
this response, on any transport (go-xkms#627), and does not come back.

Before go-xkms#656, REST and MCP each carried their own response type for
this one call, and both disagreed with `transport.GetTLSCertificateResponse`:
REST's `chain_pem` was a JSON array while the transport type's was a single
string under the same tag, so the REST and QUIC client transports (QUIC
reuses the REST handler set) failed to decode any certificate that had a
chain; MCP's result used different field names entirely
(`cert_pem`/`chain_pems` against `certificate_pem`/`chain_pem`), so every MCP
call decoded to a zero-value response. Both local types are deleted; REST and
MCP now build `transport.GetTLSCertificateResponse` directly, the one type
this call has ever needed.

### Key versioning

A key has numbered versions: version 1 is the key as generated, and
`RotateKey` adds the next version and makes it current. Sign and encrypt use
the current version; verify and decrypt accept an explicit version
(`VerifyRequest.KeyVersion`, `DecryptRequest.KeyVersion`). Every call acts on
the caller's own tenant.

| Operation | gRPC (`KeystoreService`) | REST | MCP | CLI |
|---|---|---|---|---|
| List versions | `ListKeyVersions` | `GET /api/v1/keys/{id}/versions` (`keys:list`) | `xkms.listKeyVersions` | `key versions <key-id>` |
| Enable one | `EnableKeyVersion` | `POST /api/v1/keys/{id}/versions/{version}/enable` (`keys:rotate`) | `xkms.enableKeyVersion` | `key version enable <key-id> <version>` |
| Disable one | `DisableKeyVersion` | `POST /api/v1/keys/{id}/versions/{version}/disable` (`keys:rotate`) | `xkms.disableKeyVersion` | `key version disable <key-id> <version>` |
| Retire one | `RetireKeyVersion` | `POST /api/v1/keys/{id}/versions/{version}/retire` (`keys:delete`) | `xkms.retireKeyVersion` | `key version retire <key-id> <version>` |
| Enable all | `EnableAllKeyVersions` | `POST /api/v1/keys/{id}/versions/enable-all` (`keys:rotate`) | `xkms.enableAllKeyVersions` | `key version enable-all <key-id>` |
| Disable all | `DisableAllKeyVersions` | `POST /api/v1/keys/{id}/versions/disable-all` (`keys:rotate`) | `xkms.disableAllKeyVersions` | `key version disable-all <key-id>` |

`pkg/api/grpc.Service` implements them in `pkg/api/grpc/service_key_version.go`;
QUIC and the Unix socket carry the same RPCs. The client contract is
`transport.KeyVersionService` (`pkg/api/transport/client.go`, aliased in
`sdk/go/transport`). The current version cannot be disabled or retired, and a
retired version cannot be enabled again: retiring deletes that version's key
material, which is why it needs `keys:delete`.

### Additional gRPC-only surface

`UseResidentKey`, `DestroyResidentKey` and `GenerateEphemeralECDH` are declared
on `KeystoreService` in `pkg/api/grpc/proto/xkmsv1/xkms.proto`, but
`pkg/api/grpc.Service` does not implement them, so a call returns
`codes.Unimplemented`. They have no REST/QUIC/MCP counterpart and no CLI verb.
Key agreement on the served surface is `DeriveECDH`
(`POST /api/v1/keys/derive-ecdh`, `key derive-ecdh`).

## Request and response schemas

Schemas are the Go request/response types in `pkg/api/transport/types.go`
(re-exported by `sdk/go/transport`) and their protobuf counterparts in
`pkg/api/grpc/proto/xkmsv1/xkms.proto`. REST and QUIC serialise those Go types
directly as JSON; MCP carries them as the JSON-RPC `params` and `result`. There
is one shape per capability across all transports — that is the point of the
shared type set.

## Status and error mapping

| Condition | REST | gRPC / Unix | MCP |
|---|---|---|---|
| success | 200 | `OK` | `result` |
| malformed request | 400 | `InvalidArgument` | JSON-RPC `-32602` |
| unauthenticated | 401 | `Unauthenticated` | error object |
| RBAC denial | 403 | `PermissionDenied` | error object |
| request body over the route's bound | 413 | — (gRPC message limit) | — |
| `ErrKeyNotFound` | 404 | `NotFound` | JSON-RPC `-32001` (`sdkssh.JSONRPCCodeNotFound`) |
| `ErrBackendNotFound` | 404 | `NotFound` | JSON-RPC `-32001` (`sdkssh.JSONRPCCodeNotFound`) |
| `ErrKeyAlreadyExists` | 409 | `AlreadyExists` | error object |
| unknown method | 404 | `Unimplemented` | JSON-RPC `-32601` |
| backend failure | 500 | `Internal` | error object |
| subsystem not configured | 501 | `Unimplemented` | error object |
| backend name not registered, or failing name validation (MCP-side check) | — | — | JSON-RPC `-32602`, `ErrInvalidBackend` |

The mapping is implemented once per transport in `errors_keyops.go`
(`pkg/api/rest`, `pkg/api/grpc`, `pkg/api/mcp`, `pkg/xkms`).

**MCP's not-found code (go-xkms#814)**: `pkg/api/mcp`'s own JSON-RPC
vocabulary (the eight `ErrCode*` constants in `types.go`) has no dedicated
NotFound member. Rather than mint a ninth, `errors_keyops.go`'s
`keyOpSentinelCodes` and `handlers_user.go`'s `mapUserError` reuse
`sdkssh.JSONRPCCodeNotFound` (`-32001`, `sdk/go/client/ssh/mcp_status.go`) —
the code this package's SSH sub-system already defined in the reserved
`-32000..-32099` range for the identical outcome (`errors_ssh.go`'s
`mapSSHError`). It covers `xkms.ErrKeyNotFound`, `xkms.ErrBackendNotFound`,
and a `*qrdbsdk.UserNotFoundError` surfaced by `user.get`,
`user.listCredentials`, or any other `user.*` method that resolves a
username — matching go-qrdb's own gRPC/QUIC/MCP-wire classification of that
type ("lower layers win"). `pkg/apimodule/module_mcp_errors.go`'s
`keyOpCodeToWire` already carried the `sdkssh.JSONRPCCodeNotFound →
wire.CodeNotFound` row (added for SSH); no new row was needed once the
key/backend/user paths started producing that code too.

### The real MCP tool surface carries go-qrdb's wire classification (#791)

The MCP column above is the JSON-RPC dispatch core, `pkg/api/mcp.Server`. The
unified API server never speaks that JSON-RPC-over-the-wire shape directly:
`pkg/apimodule.RegisterMCP` registers one real mcp-go tool per JSON-RPC
method, and `mcpToolHandler` calls `Server.InvokeMethod` and adapts its
answer. Per the Model Context Protocol specification, a failure *inside* a
tool is an ordinary tool result (`isError: true`), never a JSON-RPC protocol
error, so the code has nowhere to ride except that result.

Before #791, `mcpToolHandler` rendered every `InvokeMethod` failure as prose
only (`err.Error()`) — none of the codes `pkg/api/mcp`'s handlers and gates
compute (`*KeyOpError.Code`; see `errors_keyops.go`, `authz.go`, `tenant.go`)
reached the caller. `mcpToolHandler` now unwraps a `*KeyOpError` (`errors.As`)
and renders it as go-qrdb's own MCP wire contract instead of inventing a
parallel one: the tool result's `structuredContent` carries a
`wire.ErrorEnvelope` (`code`, `status`, `message`, `tool`) — the exact shape
go-qrdb's own MCP server produces for its own tools
(`go-qrdb/pkg/api/mcp/status.go`'s `toolErrorResult`) and the shape go-qrdb's
own SDK client (`sdk/go/transport/mcp`) already decodes. An `InvokeMethod`
failure that is not a `*KeyOpError` renders as a generic, undetailed internal
fault (`wire.CodeInternal`, message `"xkms: internal error"`) rather than
leaking its text to the caller.

| `KeyOpError.Code` (`pkg/api/mcp`, JSON-RPC numbering) | go-qrdb `wire.Code` |
|---|---|
| `ErrCodeParseError` (-32700) | `CodeInvalidArgument` (-32012) |
| `ErrCodeInvalidRequest` (-32600) | `CodeInvalidArgument` (-32012) |
| `ErrCodeMethodNotFound` (-32601) | `CodeUnimplemented` (-32014) |
| `ErrCodeInvalidParams` (-32602) | `CodeInvalidArgument` (-32012) |
| `ErrCodeInternalError` (-32603) | `CodeInternal` (-32603) |
| `ErrCodeUnauthorized` (-32002) | `CodeUnauthenticated` (-32001) |
| `ErrCodeForbidden` (-32003) | `CodePermissionDenied` (-32003) |
| `ErrCodeServiceUnavailable` (-32004) | `CodeUnavailable` (-32006) |
| `sdkssh.JSONRPCCodeNotFound` (-32001; `sdk/go/client/ssh/mcp_status.go`, reused outside the SSH sub-system since go-xkms#814 — see "Status and error mapping" above) | `CodeNotFound` (-32004) |

**Closed (#797)**: xkms's own SDK client for this surface
(`pkg/api/transport/mcp.Transport`) now reads `structuredContent` instead of
classifying a tool failure by matching keywords in the error text. `rpcCall`
runs every failing tool result through `classifyToolError` (`status.go`),
which decodes the envelope with `wire.DecodeErrorPayload` and maps its
`wire.Code` back onto the JSON-RPC error codes `*RPCError.Code` has always
carried — the same fail-open pattern go-qrdb's own SDK client replaced with
this envelope (go-qrdb#438), adopted here rather than reinvented. The
previous `newToolError`/`toolErrorCode` keyword matcher, and the legacy
"`JSON-RPC error <code>: <message>`" text-embedded-code fallback it also
carried, are both deleted; there is no text fallback left.

| go-qrdb `wire.Code` | `*RPCError.Code` (`pkg/api/mcp`, JSON-RPC numbering) |
|---|---|
| `CodeUnauthenticated` (-32001) | `ErrCodeUnauthorized` (-32002) |
| `CodePermissionDenied` (-32003) | `ErrCodeForbidden` (-32003) |
| `CodeNotFound` (-32004) | `sdkssh.JSONRPCCodeNotFound` (-32001) |
| `CodeUnavailable` (-32006) | `ErrCodeServiceUnavailable` (-32004) |
| `CodeInvalidArgument` (-32012) | `ErrCodeInvalidParams` (-32602) |
| `CodeUnimplemented` (-32014) | `ErrCodeMethodNotFound` (-32601) |
| `CodeInternal` (-32603) | `ErrCodeInternalError` (-32603) |
| any other code (`CodeDeadlineExceeded`, `CodeResourceExhausted`, `CodeFailedPrecondition`, `CodeCanceled`, `CodeAlreadyExists`, `CodeAborted`, `CodeOutOfRange`, `CodeDataLoss`, `CodeUnknown`, or a number this build predates) | `ErrCodeInternalError` (-32603), same floor `mapKeyOpError` uses server-side |

**Closed (#814)**: `wire.CodeNotFound` used to join `CodeInvalidArgument` in
`ErrCodeInvalidParams` here, and no server code path actually produced it —
every not-found sentinel in `errors_keyops.go`'s `keyOpSentinelCodes` (and
every `user.*` failure, which had no classification at all; see below)
rendered as `ErrCodeInternalError`, so a missing key, backend, or user was
indistinguishable from a genuine server fault. `wire.CodeNotFound` now
classifies onto `sdkssh.JSONRPCCodeNotFound` instead: `xkms.ErrKeyNotFound`
and `xkms.ErrBackendNotFound` (`errors_keyops.go`'s `keyOpSentinelCodes`) and
a `*qrdbsdk.UserNotFoundError` (`handlers_user.go`'s `mapUserError`) all
produce it server-side, and this table's row renders it back for the SDK
client. `user.*` param-decode failures also stopped bypassing classification
in the same change: `handlers_user.go`'s `unmarshalUserParams` (a second,
non-`*KeyOpError`-producing decode helper) was deleted in favor of the
shared `decodeParams` (`utils.go`) every other handler already used, so a
malformed `user.*` request now reports `ErrCodeInvalidParams` like every
other method instead of `ErrCodeInternalError`.

A failing tool result whose `structuredContent` carries no envelope is not
degraded into a keyword guess. Per the project's no-backward-compatibility
rule it is reported as `*EnvelopeMissingError`, a protocol error: the unified
server stamps an envelope onto every failing xkms tool result
(`codedToolResult`), so a response with none did not come from that
contract.

### Cert, PIV, CA, barrier, password and wrap/unwrap now classify like every other MCP method (#912)

Before #912, the cert, PIV, CA, barrier, password and wrap/unwrap MCP
handlers (`pkg/api/mcp/handlers.go`, `handlers_piv.go`, `handlers_ca.go`,
`handlers_ca_tcg.go`, `handlers_barrier_shamir.go`, `handlers_password.go`)
returned service-layer errors as bare, unwrapped `error` values instead of
`*KeyOpError`. `pkg/apimodule/module_mcp.go`'s `mcpToolHandler` only unwraps
`*KeyOpError` (`errors.As`); anything else renders as the generic
`wire.CodeInternal` / `"xkms: internal error"` floor described above,
regardless of the actual condition. Every handler in these six families now
returns a `*KeyOpError` for every failure path.

**A shared classification table, not six duplicated ones.** `pkg/api/apierrors`
(`apierrors.go`, `tables.go`) holds `Class`, a transport-agnostic outcome
vocabulary (`ClassNotFound`, `ClassInvalidArgument`, `ClassUnimplemented`, …),
and three ordered `[]SentinelClass` tables — `ImportExportSentinelClasses`,
`PIVSentinelClasses`, `BarrierSentinelClasses` — that pair each domain
sentinel with its `Class`. `ClassOf` runs `errors.Is` against a table, first
match wins. Both `pkg/api/grpc` (`errors_keyops.go`'s `mapImportExportError`,
`service_piv.go`'s `mapPIVError`, `service_pin.go`'s
`mapBarrierError`) and `pkg/api/mcp` (`errors_shared.go`'s three
identically-named functions) call `apierrors.ClassOf` against these same
three tables and translate the resulting `Class` into their own wire
vocabulary with a small, total, package-local map (`classToGRPCCode` /
`classToJSONRPCCode`): the judgment of "which sentinel means what" is written
down once; only the mechanical `Class` → local-code step is duplicated.

CA (`errors_cert.go`'s `mapCAError`) does **not** read a shared table:
gRPC's own classification for it (`pkg/api/grpc/service_ca.go`) is not
sentinel-driven — each RPC pre-validates its own request fields and checks a
package-level CA instance for nil, then reports any servicer failure as a
fixed `codes.Internal`. There is no gRPC-side table to share; MCP's function
reproduces the same wire *outcome* by checking the sentinels its own call
path can actually produce (`xkms.ErrNotConfigured`, `*xkms.ErrValidation`,
`xkms.ErrNilRequest`, `xkms.ErrNilData`) instead.

Certificate storage and data-level sealing are adapters over the service on
every transport (go-xkms#1228), so they classify through each transport's
`mapKeyOpError` like every other key operation. MCP's former
`certOperationError` and `getCertError` — which reported every storage
failure as Internal, and every `GetCert` failure as Not found — are deleted.

| Family | Sentinel(s) | MCP code | gRPC code |
|---|---|---|---|
| wrap/unwrap/export | `backend.ErrExportNotSupported`, `ErrImportNotSupported` | `ErrCodeMethodNotFound` | `Unimplemented` |
| wrap/unwrap/export | `backend.ErrAsymmetricKeyExportNotAllowed` | `ErrCodeInvalidParams` | `InvalidArgument` |
| wrap/unwrap/export | `backend.ErrKeyNotExportable` | `ErrCodeForbidden` | `PermissionDenied` |
| PIV | `xkms.ErrPIVBackendNotFound`, `ErrPIVKeyNotFound` | `sdkssh.JSONRPCCodeNotFound` | `NotFound` |
| PIV | `xkms.ErrPIVInvalidAlgorithm`, `ErrPIVInvalidSlot`, `ErrPIVInvalidFormat` | `ErrCodeInvalidParams` | `InvalidArgument` |
| PIV | `xkms.ErrPIVNotInitialized` | `ErrCodeInternalError` (no JSON-RPC FailedPrecondition) | `FailedPrecondition` |
| barrier | `seal.ErrAlreadyInitialized`, `ErrAlreadyUnsealed`, `ErrShamirDuplicateShare` | `sdkssh.JSONRPCCodeDuplicate` | `AlreadyExists` |
| barrier | `seal.ErrStrategyNotFound`, `ErrShamirShareNotFound`, `ErrShamirNoSharesFound`, `ErrRecoveryKeysNotFound` | `sdkssh.JSONRPCCodeNotFound` | `NotFound` |
| barrier | `seal.ErrInvalidCredentials`, `ErrDecryptionFailed`, `ErrRootTokenVerificationFailed` | `ErrCodeInvalidParams` (no JSON-RPC Unauthenticated) | `Unauthenticated` |
| barrier | `seal.ErrNoAvailableStrategy` | `ErrCodeServiceUnavailable` | `Unavailable` |
| barrier | `seal.ErrSealed`, `ErrNotInitialized`, `ErrStrategyMismatch`, `ErrEncryptorNotAvailable`, `ErrShamirNotConfigured`, `ErrShamirQuorumIncomplete` | `ErrCodeInternalError` (no JSON-RPC FailedPrecondition) | `FailedPrecondition` |
| barrier | `seal.ErrShamirThresholdInvalid` | `ErrCodeInvalidParams` | `InvalidArgument` |
| barrier | `seal.ErrCorruptRootKey`, `ErrShamirVerificationFailed` | `ErrCodeInternalError` (no JSON-RPC DataLoss) | `DataLoss` |
| barrier | `seal.ErrShamirQuorumExpired` | `ErrCodeInternalError` (no JSON-RPC DeadlineExceeded) | `DeadlineExceeded` |
| CA / cert | `xkms.ErrNotConfigured` (`mapCAError`) | `ErrCodeServiceUnavailable` | `Unavailable` (nil CA instance check) |
| CA / cert | `*xkms.ErrValidation`, `xkms.ErrNilRequest`, `xkms.ErrNilData` (`mapCAError`) | `ErrCodeInvalidParams` | `InvalidArgument` (pre-validated request field) |
| cert / seal | `*xkms.ErrKeyIDParse` (`mapKeyOpError`) | `ErrCodeInvalidParams` | `InvalidArgument` |
| cert / seal | `xkms.ErrInvalidEncodingPEM`, `ErrInvalidCertificate`, `ErrEmptyChain`, `ErrInvalidSealedData`, `ErrNilData` (`mapKeyOpError`) | `ErrCodeInvalidParams` | `InvalidArgument` |
| cert | `xkms.ErrCertNotFound`, `ErrCertChainNotFound`, `storage.ErrNotFound` (`mapKeyOpError`) | `sdkssh.JSONRPCCodeNotFound` | `NotFound` |
| seal | `xkms.ErrSealingNotSupported` (`mapKeyOpError`) | `ErrCodeMethodNotFound` | `Unimplemented` |

**`*xkms.ErrRoleLookup` now classifies as Not found, not Invalid params, on
MCP (#912)**, resolving a divergence from gRPC: `pkg/api/grpc/errors_keyops.go`'s
`mapKeyOpError` has always mapped `*xkms.ErrRoleLookup` to `codes.NotFound`
("a named role, backend, or key that does not resolve"). MCP's
`errors_keyops.go`'s `mapKeyOpError` mapped the same type to
`ErrCodeInvalidParams` — as if the caller's request were malformed rather
than the name it gave simply not resolving. go-qrdb's own MCP wire contract
(`pkg/api/mcp/status.go`'s `classifyToolError`, pinned by that package's
`status_test.go`'s "missing role" case) classifies its own
`*role.RoleNotFoundError` identically to its own gRPC transport — `wire.CodeNotFound`
— so "lower layers win" and gRPC agree: MCP now reports
`sdkssh.JSONRPCCodeNotFound` for `*xkms.ErrRoleLookup` too.

**`staticpw.ErrInvalidTenantID` now classifies as Invalid params on MCP
(#912)**, matching `pkg/api/grpc/service_password.go`'s `mapPasswordError`
(`codes.InvalidArgument`). `handlePasswordUnlock` and `handlePasswordLock`
used to return this sentinel bare for a cross-tenant caller (the reserved
`"system"` `TenantID`, or any identity whose tenant carries no per-tenant
password store); both now route it through `mapPasswordError`.
`handlers_password.go`'s `mapPasswordError` and `mapPasswordStoreError` were
also, more broadly, returning every case unwrapped — the whole `password.*`
family (add/get/list/update/delete/unlock/lock/generate/setAccessMode)
reported `ErrCodeInternalError` for every domain condition regardless of
cause; both functions now return `*KeyOpError`.

**Verification**: `pkg/api/mcp/errors_shared_test.go`,
`errors_cert_test.go`, `errors_keyops_test.go` and `handlers_password_test.go`
assert the JSON-RPC code for each family's domain sentinels directly;
`pkg/api/mcp/handlers_domain_sentinels_test.go` asserts a representative
sentinel per family through the real `Server.InvokeMethod` dispatch.
`pkg/api/grpc/apierrors_parity_test.go` and
`pkg/api/mcp/apierrors_parity_test.go` each walk
`apierrors.ImportExportSentinelClasses` / `PIVSentinelClasses` /
`BarrierSentinelClasses` and assert their own package's classification
function renders the wire outcome a shared, per-`Class` expectation table
(mirrored between the two files, since neither package can see the other's
unexported map) names for that `Class` — so a change to either package's
`Class` → local-code map that drifts from the other's intended outcome fails
one of the two tests.

### sealStore.\* and the init-ceremony/credentials MCP methods now classify too (#921)

#921 is #912's direct follow-up: it found the `sealStore.*` family
(`pkg/api/mcp/handlers_seal_store.go`) and the remaining
`ErrXKMSServiceUnavailable` returns in `handlers_init_credentials.go` still
returning bare errors, reported as `wire.CodeInternal` by the same
`mcpToolHandler` floor described above.

**`sealStore.*` shares a table, following #912's `ImportExportSentinelClasses`
/ `PIVSentinelClasses` / `BarrierSentinelClasses` pattern exactly.** Unlike CA,
gRPC's own `mapSealStoreError` (`pkg/api/grpc/service_seal_store.go`) *was*
already a plain sentinel → code table, so #921 promoted it into
`pkg/api/apierrors/tables.go` as `SealStoreSentinelClasses` and rewrote both
`pkg/api/grpc/service_seal_store.go`'s `mapSealStoreError` and
`pkg/api/mcp/handlers_seal_store.go`'s new function of the same name to read
it through `apierrors.ClassOf`, exactly like the four families above.

| Sentinel | Class | MCP code | gRPC code |
|---|---|---|---|
| `xkms.ErrNotConfigured` | `ClassUnavailable` | `ErrCodeServiceUnavailable` | `Unavailable` |
| `xkms.ErrNilRequest` | `ClassInvalidArgument` | `ErrCodeInvalidParams` | `InvalidArgument` |
| `seal.ErrSecretNotFound` | `ClassNotFound` | `sdkssh.JSONRPCCodeNotFound` | `NotFound` |
| `seal.ErrInvalidSecretName` | `ClassInvalidArgument` | `ErrCodeInvalidParams` | `InvalidArgument` |
| `seal.ErrResealFailed` | `ClassInternal` | `ErrCodeInternalError` | `Internal` |

Each `sealStore.*` handler also used to return the bare
`ErrSealStoreNotConfigured` sentinel directly when no `xkmsService` is wired
at all (the check that runs before the platform-store lookup above); it now
routes through the same `mapSealStoreError`, which classifies
`xkms.ErrNotConfigured` — `ErrSealStoreNotConfigured`'s underlying value —
identically either way.

**The init-ceremony and credential-submission methods classify locally, and
here is why sharing a table would cost more than it returns.** Unlike
`sealStore.*`, these two families have **no gRPC transport at all**:
`pkg/api/transport/grpc/transport.go`'s `GetInitStatus`, `ClaimCertBegin`,
`ClaimCertComplete`, `ClaimShareBegin`, `ClaimShareComplete` and
`SubmitCredential` each return `ErrNotSupported` unconditionally, with a doc
comment noting the endpoint is REST/MCP-only. There is no
`apierrors`-shareable gRPC classification to read, so
`pkg/api/mcp/handlers_init_credentials.go` carries two new local, ordered
sentinel tables instead:

- `ceremonySentinelCodes` classifies `pkg/init`'s `initialize.Err*` domain
  sentinels (reached through `XKMSService.GetInitStatus`, `ClaimCertBegin`,
  `ClaimCertComplete`, `ClaimShareBegin`, `ClaimShareComplete`,
  `SignCSRInit`) by carrying REST's `pkg/api/rest/handlers_init.go`'s
  `initErrorStatusMap` — the actual sibling transport for this domain — onto
  the JSON-RPC vocabulary: a 404 becomes `sdkssh.JSONRPCCodeNotFound`, a 409
  "already claimed/initialized" conflict becomes
  `sdkssh.JSONRPCCodeDuplicate`, a 401 challenge/PIN failure becomes the new
  `ErrCodeUnauthorized` use in this family, a 400 malformed-request
  rejection becomes `ErrCodeInvalidParams`, and the 503 "CA not initialized"
  becomes `ErrCodeServiceUnavailable`. REST's remaining 409 (wrong ceremony
  state) and 410 (expired challenge) have no JSON-RPC counterpart and floor
  to `ErrCodeInternalError`, the same floor `errors_keyops.go`'s
  `keyOpSentinelCodes` already uses for `FailedPrecondition`.
- `credentialSentinelCodes` classifies `pkg/server/credentials`' sentinels
  (reached through `XKMSService.SubmitCredential`,
  `GetCredentialStrategy`) the same way: `ErrEmptyCredentialName` /
  `ErrEmptyCredentialValue` → `ErrCodeInvalidParams`,
  `ErrCredentialAlreadySubmitted` → `sdkssh.JSONRPCCodeDuplicate`,
  `ErrCredentialNotFound` → `sdkssh.JSONRPCCodeNotFound`.

`callerCertThumbprint` (the share-claim methods' mTLS peer-certificate
precondition, `pkg/api/mcp/handlers_init_credentials.go:callerCertThumbprint`)
wraps `ErrClientCertRequired` in a `*KeyOpError` with `ErrCodeUnauthorized`
(`wire.CodeUnauthenticated`), matching REST's `401` for the same refusal
(`pkg/api/rest/handlers_init.go`).

**The #921 sweep also found, and fixed, three bare returns outside its own
two named families**, in handlers #912 had already touched or built a
classifier for and simply missed a call site:

- `pkg/api/mcp/handlers.go`'s `handleSeal` and `handleUnseal` returned
  `*errs.Message` / `*errs.Wrapped` directly for a missing `data` /
  `ciphertext` field, an unresolved backend, and an unresolved key — despite
  `requireKey`/`mapKeyOpError` already existing in the same file for exactly
  this purpose. Both now classify identically to
  `pkg/api/grpc/service.go`'s `Seal` / `Unseal`: required-field checks are
  `ErrCodeInvalidParams`, backend/key lookup failures are
  `sdkssh.JSONRPCCodeNotFound` (via `mapKeyOpError`), and the terminal
  `SealWithBackend` / `UnsealWithBackend` failure is `ErrCodeInternalError`,
  matching gRPC's unconditional `codes.Internal` for that call.
- `pkg/api/mcp/handlers_password.go`'s `handlePasswordUnlock` and
  `handlePasswordLock` returned their trailing `TenantStoreStatus` call's
  error bare, even though the sibling `handlePasswordStatus` handler already
  routes the identical call through `handlers_password.go`'s own
  `mapPasswordStoreError` — whose doc comment already named this exact gap.
  Both now do the same.

A fourth family, `pkg/api/mcp/handlers_frost.go` (built under the `frost`
build tag, not part of this project's standard tag set), was found to carry
the same "bare `*errs.Message`/`*errs.Wrapped` for a required-field or
lookup failure" pattern throughout — pervasively, not as an isolated miss —
along with several more files (`handlers_share.go`, `handlers_audit.go`,
`handlers_algorithms.go`, `utils.go`, and most of `handlers.go`'s own
remaining validation checks). That pattern predates both #912 and #921, is
far larger in scope than either, and is tracked separately rather than
folded into this change.

**Verification**: `pkg/api/mcp/handlers_seal_store_test.go` and
`handlers_init_credentials_test.go` each assert the JSON-RPC code for every
`sealStore.*` / ceremony / credentials domain condition through the real
`Server.InvokeMethod` dispatch, including the "no xkms service at all" and
"subsystem not wired" floors; `handlers_seal_test.go`'s
`TestInvokeMethod_Seal_WireCodes` / `TestInvokeMethod_Unseal_WireCodes` do
the same for the `handleSeal` / `handleUnseal` fix.
`pkg/api/grpc/apierrors_parity_test.go` and
`pkg/api/mcp/apierrors_parity_test.go` both grew a `"seal store"` subtest
walking `apierrors.SealStoreSentinelClasses`, mirroring the four existing
subtests.

### The remaining MCP handler families now classify too, and a guard closes the pattern (#930)

#930 is #921's direct follow-up, closing the gap that paragraph named as out
of scope: every handler family #912/#921 had not yet touched still returned
bare, unwrapped errors, reported as the same `wire.CodeInternal` /
`"xkms: internal error"` floor described above regardless of the actual
condition.

**Fixed families, each following the pattern its own domain calls for:**

- **`pkg/api/mcp/handlers_share.go`** (`xkms.submitShare`, `listShares`,
  `getShare`, `deleteShare`, `getShareCollectionStatus`) gained a local
  `shareSentinelCodes` table and `mapShareError`, classifying
  `qrdbsdk.ErrCeremonyShareNotFound` as `sdkssh.JSONRPCCodeNotFound` — the
  same outcome `pkg/api/grpc/service_tenant.go`'s
  `shareErrorToGRPC` reports as `codes.NotFound` — and `xkms.ErrNotConfigured`
  as `ErrCodeServiceUnavailable`. The latter has no gRPC counterpart to
  mirror: gRPC's five share RPCs never call through the xkms service layer at
  all (they use the package-level `shareClient` set by `SetShareClient`
  directly), so `XKMSService.shares` being nil is an MCP-only condition,
  classified the same floor this package uses everywhere else for an unwired
  subsystem.
- **`pkg/api/mcp/handlers_audit.go`**'s `xkms.queryAudit` gained
  `auditOperationError`, classifying unconditionally as `ErrCodeInternalError`
  — mirroring `pkg/api/grpc/service_audit.go`'s `QueryAudit`, which reports
  `codes.Internal` for any failure of the call unconditionally (its own
  "not configured" and "nil request" guards run separately, before the call).
- **`pkg/api/mcp/handlers_algorithms.go`**'s `xkms.algorithms` now routes its
  error through the existing `mapKeyOpError`, matching
  `pkg/api/grpc/service.go`'s `Algorithms`. `XKMSService.Algorithms` never
  actually returns a non-nil error today; this keeps the handler correct if
  that changes rather than leaving a dead bare-error branch.
- **`pkg/api/mcp/utils.go`**'s `decodeSignature` — the only exported helper
  in that file actually reachable from a handler (`handleVerify`;
  `extractPublicKey`, `verifySignature` and `parseHashAlgorithm` are called
  from nowhere in this package's dispatch surface and were left alone) — now
  wraps every refusal (nil signature, a byte-array element that is not a
  number, an encoding `json.Marshal`/`Unmarshal` cannot round-trip through
  `[]byte`) as `ErrCodeInvalidParams`. There is no gRPC counterpart: proto's
  `VerifyRequest.signature` is already `bytes`, so this JSON-RPC-only
  loosely-typed decoding step has nothing to mirror; it is classified the
  same way `decodeParams` itself is, since both reject a malformed request
  field before any business logic runs.
- **`pkg/api/mcp/handlers_frost.go`** (built only under the `frost` tag,
  which CI's unit-test job adds) gained three local helpers —
  `frostInvalidParamsError`, `frostOperationError`, `frostKeyNotFoundError`
  — covering every one of its handlers (`generateKey`, `importKey`,
  `listKeys`, `getKey`, `deleteKey`, `generateNonces`, `signRound`,
  `aggregate`, `verify`) and `getFrostBackend`. Where
  `pkg/api/grpc/service_frost.go` (also `frost`-tagged) has a counterpart
  check, the code matches it exactly: required-field validation
  (`threshold`, `total`, `participant_id`, `key_id`, `package.key_id`, …) is
  `ErrCodeInvalidParams` (gRPC `InvalidArgument`); a `GetKey` failure
  (`getKey`, `signRound`) is `sdkssh.JSONRPCCodeNotFound` (gRPC `NotFound`);
  every other backend-operation failure, including `getFrostBackend`'s own
  "no FROST backend configured", is `ErrCodeInternalError` (gRPC `Internal`).
  The hex-decode failures this JSON-RPC surface alone has to parse (secret
  share, group public key, verification shares, message, nonces,
  commitments, signature — proto's FROST messages carry raw bytes, so gRPC
  never decodes a hex string at all) have no gRPC line to mirror; they are
  `ErrCodeInvalidParams`, the same classification this package already gives
  every other malformed-request-field refusal.
- **`pkg/api/mcp/handlers_frost_stub.go`**'s stub handlers (built
  under `!frost`, answering every `frost.*` method with "not compiled in")
  changed from a bare `*errs.Message` to `ErrCodeMethodNotFound`, matching
  `pkg/api/grpc/service_frost_stub.go`'s `errFrostNotCompiled`
  (`codes.Unimplemented`) — `classToJSONRPCCode`'s mapping for
  `apierrors.ClassUnimplemented` is `ErrCodeMethodNotFound`, so the two
  transports' "not compiled in" refusal now sits in the same class.
- **`pkg/api/mcp/handlers.go`**'s remaining request validation — every
  `"X is required"` / `"invalid X"` check across `generateKey`, `sign`,
  `verify`, `rotateKey`, `saveCert`/`getCert`/`deleteCert`/`certExists`/
  `saveCertChain`/`getCertChain` (including the certificate/PEM parse
  failures immediately behind those checks), `getImportParameters`,
  `wrapKey`/`unwrapKey` (including the wrapping-key PEM parse failures),
  `importKeyMaterial`, `asymmetricEncrypt`/`asymmetricDecrypt`, `copyKey`,
  and `tenantForRequest`'s `ErrTenantIDNotAccepted` refusal (shared by every
  handler that forwards a request-supplied `tenant_id`) — is now
  `ErrCodeInvalidParams`, matching each one's gRPC counterpart in
  `pkg/api/grpc/service.go`. `handleCopyKey`'s terminal
  `XKMSService.CopyKey` failure now routes through `mapKeyOpError` like
  every other service-layer delegation in this file, rather than a
  fixed-code wrap — the same service method REST's and gRPC's `CopyKey`
  delegate to as of go-xkms#1218; its
  `ErrCopyKeyIncomplete` contract-violation sentinel (a nil error with
  `Success: false`) is `ErrCodeInternalError`.
- **`pkg/api/mcp/handlers_bootstrap.go`**'s `bootstrap.showKeys` — found by
  the guard test below, not named in the original issue text, but the same
  bug class — gained `mapBootstrapError`, mirroring
  `pkg/api/grpc/service_bootstrap.go`'s function of the same name:
  `xkms.ErrBootstrapListenerNotEnabled` is `ErrCodeServiceUnavailable`
  (gRPC `Unavailable`); anything else is `ErrCodeInternalError` (gRPC
  `Internal`).

**The guard: two tests that fail if any registered handler regresses.**
`pkg/api/mcp/guard_keyoperror_test.go` adds
`TestEveryRegisteredHandler_ReturnsKeyOpErrorOrNil`, a runtime sweep over
`rpcMethods` — the same table `InvokeMethod` dispatches through and
`ModuleMethods()` advertises as MCP tools, and the same table
`TestEveryHandler_MalformedParamsAreInvalidParams` (#774) already sweeps for
the decode-failure gate — driving each handler with a valid, empty JSON
object (`{}`) rather than that test's malformed JSON, so the call reaches
each handler's own validation and, for a handler with no required fields,
the service-layer call beneath it. The test server (`newMalformedParamsTestServer`)
wires every subsystem it is safe to leave configured (password store,
barrier, SSH) so a handler that depends on one of those does not panic on a
nil dereference; every other subsystem (shares, audit, custodian groups, CA,
WebAuthn, PIV, FROST backends, the tenant service) is deliberately left nil,
so a handler that reaches its own subsystem's "not configured" guard
exercises exactly the path this issue's bug class lived in. The `frost.*`
methods are entries of the same table, so the sweep covers them under both
the `frost` tag (the real handlers) and without it (the stubs).

This runtime-sweep mechanism was chosen over a `go/ast` static check for two
reasons. First, it proves exactly what `module_mcp.go` itself observes: it
calls the same handler function through the same
`errors.As(err, &KeyOpError{})` the dispatcher uses, so it can never diverge
from real dispatch behaviour the way a lexical pattern match over source
text could — a static check would have to re-derive, by tracing call graphs
across interface boundaries, that every "safe" mapper function
(`mapKeyOpError`, `mapShareError`, `mapCAError`, …) itself only ever
returns nil or `*KeyOpError`, which a direct runtime call proves for free.
Second, it is exactly the architecture this package already committed to
for the sibling gate (#774): a table a reviewer watches shrink or grow, not
a parallel analysis tool with its own blind spots.

**Verification**: `pkg/api/mcp/guard_keyoperror_test.go`'s two sweep tests
(above); per-family wire-code tests through `Server.InvokeMethod` and the
individual handlers in `handlers_share_test.go`, `handlers_audit_test.go`,
`handlers_crypto_params_test.go` (`decodeSignature`), `handlers_frost_test.go`
(`frost`-tagged) and `handlers_bootstrap_test.go`; `server_frost_stub_test.go`
pins the stub's `ErrCodeMethodNotFound` change; `module_mcp_errors_test.go`
in `pkg/apimodule` was updated in the same change, since its
"unclassified error degrades to a generic internal fault" subtest had used
the (now-fixed) frost stub as its example — #930 closed the last bare-error
path that subtest could reach through a real MCP call, so it now documents
that the fallback branch it names is defense-in-depth with no live
production trigger, rather than continuing to rely on the bug this issue
fixes to stay reproducible.

## Pagination

`ListKeys`, `ListBackends` and `ListCertificates` take `ListOption` values.
Every REST list handler and every other HTTP-based transport (REST, QUIC)
parses pagination through the single shared implementation,
`transport.PageRequestFromQuery` (`pkg/api/transport/pagination.go`); there
is no REST-local copy.

Query parameters, all optional:

| Parameter | Type | Default | Notes |
|---|---|---|---|
| `page` | integer | `0` (unpaginated) | 1-based page number. |
| `page_size` | integer | `25` once paginated | Items per page. |
| `sort_field` | string | — | Struct field name to sort by. |
| `sort_order` | `asc` \| `desc` \| `0` \| `1` | `asc` | Both the string and integer forms are accepted. |

- **Default is unpaginated.** With no `page` query parameter, or `page=0`,
  the full result set is returned. That keeps existing clients working
  (`transport.PageRequest.IsUnpaginated`). Pass `page >= 1` and `page_size`
  to opt in.
- **Invalid values are rejected, not silently defaulted.** A `page` or
  `page_size` that is not an integer, or a `sort_order` that is none of
  `asc`, `desc`, `0`, or `1`, is answered with **400**
  (`*transport.InvalidPaginationParamError`). None of these fall back to an
  unpaginated "return everything" request.

## Port conflicts — as-shipped reality

MCP uses one port, 9444, in the shipped configs, the `pkg/config` default
(`DefaultMCPPort`, used when `server.mcp_port` is omitted) and the SDK. One
collision remains in the tree, documented as it ships.

| Surface | Shipped config (`configs/xkmsd*.yaml`) | Library / SDK default |
|---|---|---|
| REST | `rest_port: 8443` | `sdk/go/options.go` `DefaultRESTAddress = "http://localhost:8443"` — agrees |
| gRPC | `grpc_port: 9443` | `DefaultGRPCAddress = "localhost:9443"` — agrees |
| QUIC | `quic_port: 8444` | `DefaultQUICAddress = "localhost:8444"` — agrees |
| MCP | `mcp_port: 9444` | `pkg/config` `DefaultMCPPort = 9444`; `DefaultMCPAddress = "localhost:9444"`, and `pkg/api/mcp/server.go:175` defaults to `localhost:9444` — agrees |
| Noise bootstrap | `noise_port: 8447` in `configs/xkmsd-local.yaml` only | `pkg/trust/bootstrap/bootstrap.go:98` `DefaultNoisePort = "8445"` — no collision with MCP |
| **ACME QUIC** | — | `pkg/acme/api/server/server.go:49` `DefaultQUICPort = 9444` — **collides with the SDK's MCP default** |

Do not enable ACME QUIC on its default port on a node that serves MCP on 9444.

## Versioning and deprecation

REST routes are under `/api/v1` (SSH is under `/xkms/v1/ssh`; trust bootstrap
is `/v1/ca/bootstrap`). gRPC is package `xkmsv1`. No route in this feature is
deprecated. The SDK module is tagged with a **path-prefixed** tag
(`sdk/go/vX.Y.Z-alpha`), not a bare `vX.Y.Z`.
