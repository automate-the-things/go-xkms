# Key Management — API

> **Status: NORMATIVE** · Feature: `key-management` · Repo: `go-xkms` · Last verified: 2026-12-27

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
mounts — `registerRoutes` (`pkg/api/rest/server.go:602,639`) and `BindRoute`
(`pkg/api/rest/module_support.go:43`) — with the route's
`RouteSpec.MaxBodyBytes` (`routes.go:119`): 1 MiB (`DefaultMaxBodyBytes`,
`middleware_bodylimit.go:29`) unless the route carries caller data. Sign, verify,
encrypt, decrypt, seal, unseal and `/keys/derive` take `BulkMaxBodyBytes`, 4 MiB
(`:35`, `routes.go:186`), in line with the gRPC transports' 4 MiB receive
limit. A body over the bound is answered 413 with a `RequestTooLargeError`
naming the bound, whether the client declared its length or streamed it: a
streamed overflow replaces the handler's own error response
(`middleware_bodylimit.go:113`). The listener also sets `ReadHeaderTimeout`,
10 s by default (`server.go:308,505`).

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
| Wrap (material in) | `POST /api/v1/keys/wrap` | `WrapKey` | same as REST | `xkms.wrapKey` | `WrapKey` | `keys:wrap` |
| Unwrap (material in) | `POST /api/v1/keys/unwrap` | `UnwrapKey` | same as REST | `xkms.unwrapKey` | `UnwrapKey` | `keys:unwrap` |
| Wrap by ID | `POST /api/v1/keys/wrap-by-id` | `WrapKeyByID` | same as REST | `xkms.wrapKeyByID` | `WrapKeyByID` | `keys:wrap` |
| Unwrap by ID | `POST /api/v1/keys/unwrap-by-id` | `UnwrapKeyByID` | same as REST | `xkms.unwrapKeyByID` | `UnwrapKeyByID` | `keys:unwrap` |
| Derive (ECDH) | `POST /api/v1/keys/derive-ecdh` | `DeriveKeyECDH` | same as REST | `xkms.deriveKeyECDH` | `DeriveKeyECDH` | `keys:derive` |
| Derive (KDF) | `POST /api/v1/keys/derive` | `DeriveKey` | same as REST | `xkms.deriveKey` | `DeriveKey` | `keys:derive` |
| Derive ECDH (secure) | **MISSING — docs/13** | declared only: `Unimplemented` | **MISSING — docs/13** | **MISSING — docs/13** | — | — |
| Attest key | `POST /api/v1/attest` | `AttestKey` | same as REST | `xkms.attestKey` | `AttestKey` | `keys:get` |
| Health | `GET /health`, `/health/live`, `/health/ready`, `/health/startup` | `Health` | same as REST | `health` | `Health` | public |
| Capabilities | `GET /api/v1/capabilities` | **MISSING — docs/13** | same as REST | **MISSING — docs/13** | — | public |

`DeleteKey` does not destroy the key at once: it schedules the deletion with the
default window, and is refused when no policy store is configured. Scheduling
and cancelling a deletion, revoking and re-enabling a key, key and rotation
policies, batches, data keys, HMAC, random bytes and rewrap are in
[`../key-policy-and-crypto/README.md`](../key-policy-and-crypto/README.md).

Sign, encrypt and encrypt-asym report the key version they used as
`key_version`; verify, decrypt and unseal accept one, and every operation that
names a key resolves it through its versions. The fields, the version each
operation chooses and the errors are in
[`../tpm-policies/api.md`](../tpm-policies/api.md), "Key versions".

An ECDSA `signature` that sign returns is ASN.1 DER on every backend and every
transport. A backend whose device answers in the raw `r || s` form converts it
in its own signer; a reply that is still not DER, or whose `r` or `s` is outside
`[1, n-1]`, is refused with `ErrSignatureEncoding`
(`checkECDSASignatureEncoding` in `pkg/xkms/servicer_crypto.go`) and never
returned. Only `SignOTAImage`, below, answers in the fixed-width form.

Before anything is signed, `checkSignerFamily` compares the key the backend's
signer holds with the algorithm the key is listed under. A key listed as ECDSA
whose signer reports no ECDSA public key with a curve order is refused with
`ErrSignatureEncoding`, since `n` is then unknown. A key listed as Ed25519, RSA
or ML-DSA whose signer holds a key of another family is refused with
`keyversion.ErrVersionConflict`. A key that a token holds and that only names
its algorithm, such as the PKCS#11 ML-DSA key, is of the family it names.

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
COSE_Key with `kid` = the key id, base64 in JSON) and `algorithm` (`ES256`).
A board with no key
returns 404 on REST and a key-not-found error on MCP. Reading a public key
takes `keys:get`, the same as `xkms.getPublicKey`. The REST backend comes
from the `backend` query parameter; the other fields of the key request are
query parameters of the same names. The REST route is at
`pkg/api/rest/routes.go:215` (handler `pkg/api/rest/handlers_ota_image.go:186`),
the MCP method at `pkg/api/mcp/server.go:278` (handler
`pkg/api/mcp/handlers_ota_image.go:141`), and the server-side method on
`transport.Servicer` at `pkg/api/transport/servicer.go:157`. The gRPC RPC
is at `pkg/api/grpc/proto/xkmsv1/xkms.proto:80` (service method
`pkg/api/grpc/service_ota_image.go:159`), and the client method on
`transport.Client` at `pkg/api/transport/client.go:79`, carried by every
client transport (gRPC, Unix, embedded, REST, QUIC and MCP). `xkmsctl key
ota-image export <board-id>` calls it (`cmd/xkmsctl/key_ota_image.go:73`).

Where each call is defined:

- REST: the four `/ota-image-keys/{board}` routes are at
  `pkg/api/rest/routes.go:213-216`, each gated on a go-qrdb
  `qrdbsdk.PermissionKeys*` constant. Sign uses the bulk body limit
  (`permQRDBBulk`, `:216`).
- gRPC: the RPCs and their permissions are at
  `pkg/api/grpc/proto/xkmsv1/xkms.proto:66-88`. Unix carries the same RPCs
  over its socket (`pkg/api/transport/unix/transport.go:499`, `:522`,
  `:549`, `:579`).
- QUIC: the client sends the REST paths over HTTP/3
  (`pkg/api/transport/quic/transport.go:1013`, `:1035`, `:1057`,
  `:1081`).
- MCP: the tools are registered at `pkg/api/mcp/server.go:275-278`.
- SDK: the methods are on `transport.Client`
  (`pkg/api/transport/client.go:71-83`). `sdk/go` re-exports the request
  and response types (`sdk/go/xkms.go:348-351`).

Every call names the key by the board id, and the permission is checked on
the board's key ID, `ota-image-<board-id>`.

**Requests.**

| Transport | Create / rotate | Sign |
|---|---|---|
| REST | board in `{board}`; body `{"backend", "algorithm"}` (`pkg/api/rest/handlers_ota_image.go:30-40`) | body `{"backend", "data", "data_is_digest"}` (`:44-52`) |
| gRPC | `OTAImageKeyRequest {board_id, backend, algorithm}` (`xkms.proto:1723-1738`) | `SignOTAImageRequest {board_id, backend, data, data_is_digest}` (`:1760-1770`) |
| MCP | `{board_id, backend, algorithm}` (`pkg/api/mcp/handlers_ota_image.go:25-36`) | `{board_id, backend, data, data_is_digest}` (`:52-61`) |

`algorithm` is optional. It must be `ES256`, and empty selects it.

The request forms also accept the fields of a key pair: an ES256 key and an
HSS/LMS key used together. **The service makes no pair today.** It refuses a
request that has any of these fields, whatever `algorithm` says, with
`ErrOTAImageAlgorithm`: a 400 on REST and QUIC, `InvalidArgument` on gRPC and
Unix, invalid params on MCP. It makes no key, rotates none and signs nothing.
The fields have the same names on every transport.

A field counts when it is present, also with its zero value: `"hss_levels": 0`,
an empty text and an empty `post_quantum_data` are refused like any other
value. A request for an ES256 key leaves the fields out; a JSON `null` counts
as left out. On REST and QUIC, an export whose query string cannot be decoded,
or whose `hss_levels` is not a number, is a 400.

| Field | Request | Value |
|---|---|---|
| `post_quantum_backend` | create, rotate, export | the backend that holds the HSS/LMS key |
| `hss_levels` | create, rotate, export | the number of LMS trees in the HSS key |
| `lms_type` | create, rotate, export | the LMS parameter set by name, such as `LMS_SHA256_M32_H20` |
| `lmots_type` | create, rotate, export | the LM-OTS parameter set by name, such as `LMOTS_SHA256_N32_W8` |
| `post_quantum_data` | sign | what the HSS/LMS key signs |

**Responses.**

- Create returns the generate-key response. Over REST it is `201 Created`
  (`handlers_ota_image.go:149-154`).
- Rotate returns the rotate-key response, with the new `key_version` and
  `certificate_reissue_required` (`:172-180`).
- Sign returns `signature`, `algorithm`, `hash` and the `key_version` that
  signed (`:232`). `signature` is the RFC 9053 §2.1 fixed-width `r || s`
  (64 bytes for ES256), the OTA_AUTH encoding, not ASN.1 DER.
  Every transport carries those bytes unchanged. Every other signature,
  including the generic sign on the same key, stays DER.
- The responses also have a place for a pair's answer: `post_quantum_raw` and
  `post_quantum_cose_key` in the export, `post_quantum_signature` in the sign
  response. They are left out for an ES256 key, so no board has them today.

**Pairs and older servers.** A server that does not know the fields of a pair
ignores them. The gRPC, Unix, REST, QUIC and MCP clients therefore never take
a classical answer for a pair
(`pkg/api/transport/internal/otapair/otapair.go`):

- Create, rotate and export with a field of a pair need the `algorithm`
  `ECDSA-SHA256+HSS-LMS`. Without it the client returns `ErrInvalidRequest`
  and sends nothing.
- An export under a name other than `ES256` must return that name,
  `post_quantum_raw` and `post_quantum_cose_key`.
- A sign request with `post_quantum_data` first exports the board's pair, so it
  takes `keys:get` besides `keys:sign`. Nothing is sent to sign unless that
  export succeeds, and the answer must hold `signature` and
  `post_quantum_signature`.

An answer that breaks one of these rules is `ErrInvalidResponse`, and no part
of it is returned.

The errors are in
[engineering.md](engineering.md#per-board-ota-image-keys).

### Encrypt's RSA fallback is PKCS#1 v1.5, and is refused by default

`Encrypt` dispatches on the named key's type: a symmetric key uses the
backend's AEAD (`pkg/xkms/servicer_crypto.go:1395`); an RSA key falls back to
raw PKCS#1 v1.5 encryption (`pkg/xkms/servicer_crypto.go:1449`), the
construction `CKM_RSA_PKCS` names. PKCS#1 v1.5 authenticates nothing and its
conformance check is the Bleichenbacher/Marvin decryption oracle (RFC 8017
§7.2.2), so this fallback is refused
(`pkg/xkms/servicer_crypto.go:1443`) unless `crypto.allow_legacy_key_wrap: true`
is set — the same operator setting that gates the matching
`WrapKeyByID` mechanism (`pkg/xkms/servicer_wrapkey.go:199`). A caller that
needs to encrypt under an RSA key should call `EncryptAsym`
(`pkg/xkms/servicer_crypto.go:1747`, `POST /api/v1/keys/{id}/encrypt-asym`)
instead: RSA-OAEP is unconditionally available and requires no configuration
change.

### Decrypt's RSA fallback (PKCS#1 v1.5) is refused by default, symmetric with Encrypt

`Decrypt` mirrors `Encrypt`'s split: a symmetric key uses the backend's AEAD
(`pkg/xkms/servicer_crypto.go:1609`); an RSA key falls back to
`crypto.Decrypter.Decrypt` (`pkg/xkms/servicer_crypto.go:1641`) under the
padding named on the request's `padding` field ("" or `"pkcs1v15"` for
PKCS#1 v1.5, `"oaep"` for RSA-OAEP). Until go-xkms#1283, this was the one
PKCS#1 v1.5 construction in the service that ran unconditionally: `Encrypt`'s
matching fallback, `WrapKeyByID`'s `CKM_RSA_PKCS` mechanism and `UnwrapKeyByID`
all refused it by default, but `Decrypt` performed it regardless of policy.

`asymDecrypterOpts` (`pkg/xkms/servicer_crypto.go:1714`) now applies the same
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
undifferentiated failure (`pkg/xkms/servicer_crypto.go:1668`,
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

`CopyKeyParams` also accepts `hash` and `aes_key_size`. The handler ignores
both: a copy takes its attributes from the source key.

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
REST (`pkg/api/rest/handlers.go:335`, `:294`, `:492`, `:526`, `:1306`,
`:1365`) and gRPC (`pkg/api/grpc/service.go:475`, `:436`, `:611`, `:642`,
`:1247`, `:1420`) validate their request, authorize it, and call the
matching `XKMSService` method; they never touch a backend. So do MCP and the
embedded transport.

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
(`pkg/xkms/servicer_key.go:862`), and — since go-xkms#1223 —
`types.ValidateRSAKeySize` refuses a source whose RSA modulus is below 2048
bits before the export/import runs (`pkg/xkms/servicer_key.go:997`), reported
as `400` / `InvalidArgument` on every transport through the same
`*xkms.ErrValidation` path every other key-op validation failure uses. The
copy lands in the caller's tenant in the destination backend, and the
material is wrapped for the destination's own import parameters
(`ExportKeyTo`). The copy request has no `key_type`, `key_size` or `curve` on
any transport. MCP's `CopyKeyParams` accepts `hash` and `aes_key_size` and
ignores them.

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
[engineering.md § Import/export capability resolution is split by direction](engineering.md#importexport-capability-resolution-is-split-by-direction)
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
| Rotate every key of the tenant | `RotateScopeKeys` | `POST /api/v1/keys/rotate-all` (`keys:rotate`) | `xkms.rotateScopeKeys` | `key rotate-all` |

`pkg/api/grpc.Service` implements them in `pkg/api/grpc/service_key_version.go`;
the Unix socket carries the same RPCs and QUIC the REST routes. The client contract is
`transport.KeyVersionService` (`pkg/api/transport/client.go`, aliased in
`sdk/go/transport`). The current version cannot be disabled or retired, and a
retired version cannot be enabled again: retiring deletes that version's key
material, which is why it needs `keys:delete`.

### Additional gRPC-only surface

`UseResidentKey`, `DestroyResidentKey`, `GenerateEphemeralECDH` and
`DeriveKeyECDHSecure` are declared on `KeystoreService` in `pkg/api/grpc/proto/xkmsv1/xkms.proto`, but
`pkg/api/grpc.Service` does not implement them, so a call returns
`codes.Unimplemented`. They have no REST/QUIC/MCP counterpart and no CLI verb.
Key agreement on the served surface is `DeriveKeyECDH`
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
| subsystem not configured (`ErrNotConfigured`) | 503 | `Unavailable` | JSON-RPC `-32004` (`ErrCodeServiceUnavailable`) |
| backend lacks the operation (`ErrOperationNotSupported`) | 501 | `Unimplemented` | JSON-RPC `-32601` |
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
qrdbsdk.MCPCodeNotFound` row (added for SSH); no new row was needed once the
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
error envelope from `qrdbsdk.NewMCPErrorEnvelope` (`code`, `status`, `message`, `tool`) — the exact shape
go-qrdb's own MCP server produces for its own tools
(`go-qrdb/pkg/api/mcp/status.go`'s `toolErrorResult`) and the shape go-qrdb's
own SDK client (`sdk/go/transport/mcp`) already decodes. An `InvokeMethod`
failure that is not a `*KeyOpError` renders as a generic, undetailed internal
fault (`qrdbsdk.MCPCodeInternal`, message `"xkms: internal error"`) rather than
leaking its text to the caller.

| `KeyOpError.Code` (`pkg/api/mcp`, JSON-RPC numbering) | `qrdbsdk.MCPCode` (names without the `MCP` prefix) |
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
| `sdkssh.JSONRPCCodeDuplicate` | `CodeAlreadyExists` |
| `sdkssh.JSONRPCCodeMismatch` | `CodeFailedPrecondition` |

**Closed (#797)**: xkms's own SDK client for this surface
(`pkg/api/transport/mcp.Transport`) now reads `structuredContent` instead of
classifying a tool failure by matching keywords in the error text. `rpcCall`
runs every failing tool result through `pkg/mcptool`'s client, which decodes
the envelope with `qrdbsdk.DecodeMCPErrorPayload`; `classifyWireCode`
(`status.go`) maps its `qrdbsdk.MCPCode` back onto the JSON-RPC error codes `*RPCError.Code` has always
carried — the same fail-open pattern go-qrdb's own SDK client replaced with
this envelope (go-qrdb#438), adopted here rather than reinvented. The
previous `newToolError`/`toolErrorCode` keyword matcher, and the legacy
"`JSON-RPC error <code>: <message>`" text-embedded-code fallback it also
carried, are both deleted; there is no text fallback left.

| `qrdbsdk.MCPCode` (names without the `MCP` prefix) | `*RPCError.Code` (`pkg/api/mcp`, JSON-RPC numbering) |
|---|---|
| `CodeUnauthenticated` (-32001) | `ErrCodeUnauthorized` (-32002) |
| `CodePermissionDenied` (-32003) | `ErrCodeForbidden` (-32003) |
| `CodeNotFound` (-32004) | `sdkssh.JSONRPCCodeNotFound` (-32001) |
| `CodeUnavailable` (-32006) | `ErrCodeServiceUnavailable` (-32004) |
| `CodeInvalidArgument` (-32012) | `ErrCodeInvalidParams` (-32602) |
| `CodeAlreadyExists`, `CodeFailedPrecondition` | `ErrCodeInvalidParams` (-32602) |
| `CodeUnimplemented` (-32014) | `ErrCodeMethodNotFound` (-32601) |
| `CodeInternal` (-32603) | `ErrCodeInternalError` (-32603) |
| any other code (`CodeDeadlineExceeded`, `CodeResourceExhausted`, `CodeCanceled`, `CodeAborted`, `CodeOutOfRange`, `CodeDataLoss`, `CodeUnknown`, or a number this build predates) | `ErrCodeInternalError` (-32603), same floor `mapKeyOpError` uses server-side |

A missing key, backend or user is not found on this transport:
`xkms.ErrKeyNotFound` and `xkms.ErrBackendNotFound` (`errors_keyops.go`'s
`keyOpSentinelCodes`) and a `*qrdbsdk.UserNotFoundError` (`handlers_user.go`'s
`mapUserError`) produce `sdkssh.JSONRPCCodeNotFound` server-side, and this
table's row renders it back for the SDK client. Every handler decodes its
parameters with `decodeParams` (`utils.go`), so a malformed request reports
`ErrCodeInvalidParams`.

A failing tool result whose `structuredContent` carries no envelope is not
degraded into a keyword guess. Per the project's no-backward-compatibility
rule it is reported as `*EnvelopeMissingError`, a protocol error: the unified
server stamps an envelope onto every failing xkms tool result
(`codedToolResult`), so a response with none did not come from that
contract.

### Error classification in the MCP handlers

Every MCP handler returns a `*KeyOpError` for every failure path.
`pkg/apimodule/module_mcp.go`'s `mcpToolHandler` unwraps `*KeyOpError`
(`errors.As`); anything else renders as the generic `qrdbsdk.MCPCodeInternal` /
`"xkms: internal error"` floor described above.

**Shared classification tables.** `pkg/api/apierrors` (`apierrors.go`,
`tables.go`) holds `Class`, a transport-agnostic outcome vocabulary
(`ClassNotFound`, `ClassInvalidArgument`, `ClassUnimplemented`, …), and one
ordered `[]SentinelClass` table per domain — `ImportExportSentinelClasses`,
`PIVSentinelClasses`, `PINSentinelClasses`, `SealStoreSentinelClasses` and
others — that pairs each domain sentinel with its `Class`. `ClassOf` runs
`errors.Is` against a table, first match wins. `pkg/api/grpc` and
`pkg/api/mcp` read the same tables and translate the resulting `Class` into
their own wire vocabulary with a small, total, package-local map
(`classToGRPCCode` / `classToJSONRPCCode`).

CA (`errors_cert.go`'s `mapCAError`) does **not** read a shared table:
gRPC (`pkg/api/grpc/service_ca.go`) checks the request fields and that a CA is
configured, then maps the refusals of `SignCSR` and `IssueCertificate` with
`mapSignCSRError` and `mapIssueCertificateError`; any other failure is
`codes.Internal`. A profile's refusal of the request is `InvalidArgument`
(MCP `ErrCodeInvalidParams`). An attestation-key or publisher profile asked
for through generic issuance is `PermissionDenied` (MCP `ErrCodeForbidden`).

Certificate storage and data-level sealing are adapters over the service on
every transport, so they classify through each transport's `mapKeyOpError`
like every other key operation.

| Family | Sentinel(s) | MCP code | gRPC code |
|---|---|---|---|
| wrap/unwrap/export | `backend.ErrExportNotSupported`, `ErrImportNotSupported` | `ErrCodeMethodNotFound` | `Unimplemented` |
| wrap/unwrap/export | `backend.ErrAsymmetricKeyExportNotAllowed`, `backend.ErrCallerNonceNotSupported`, `xkms.ErrWrapTargetNotSymmetric` | `ErrCodeInvalidParams` | `InvalidArgument` |
| wrap/unwrap/export | `backend.ErrKeyNotExportable` | `ErrCodeForbidden` | `PermissionDenied` |
| PIV | `xkms.ErrPIVBackendNotFound`, `ErrPIVKeyNotFound`, `qrdbsdk.ErrTenantMissing` | `sdkssh.JSONRPCCodeNotFound` | `NotFound` |
| PIV | `xkms.ErrPIVInvalidAlgorithm`, `ErrPIVInvalidSlot`, `ErrPIVInvalidFormat` | `ErrCodeInvalidParams` | `InvalidArgument` |
| PIV | `xkms.ErrPIVNotInitialized` | `ErrCodeInternalError` (no JSON-RPC FailedPrecondition) | `FailedPrecondition` |
| CA / cert | `xkms.ErrNotConfigured` (`mapCAError`) | `ErrCodeServiceUnavailable` | `Unavailable` (nil CA instance check) |
| CA / cert | `*xkms.ErrValidation`, `xkms.ErrNilRequest`, `xkms.ErrNilData` (`mapCAError`) | `ErrCodeInvalidParams` | `InvalidArgument` (pre-validated request field) |
| cert / seal | `*xkms.ErrKeyIDParse` (`mapKeyOpError`) | `ErrCodeInvalidParams` | `InvalidArgument` |
| cert / seal | `xkms.ErrInvalidEncodingPEM`, `ErrInvalidCertificate`, `ErrEmptyChain`, `ErrInvalidSealedData`, `ErrNilData` (`mapKeyOpError`) | `ErrCodeInvalidParams` | `InvalidArgument` |
| cert | `xkms.ErrCertNotFound`, `ErrCertChainNotFound`, `storage.ErrNotFound` (`mapKeyOpError`) | `sdkssh.JSONRPCCodeNotFound` | `NotFound` |
| seal | `xkms.ErrSealingNotSupported` (`mapKeyOpError`) | `ErrCodeMethodNotFound` | `Unimplemented` |

`*xkms.ErrRoleLookup` (a named role, backend or key that does not resolve) is
not found on both transports: `codes.NotFound` on gRPC and
`sdkssh.JSONRPCCodeNotFound` on MCP, through each transport's `mapKeyOpError`.
go-qrdb's own MCP contract classifies `*role.RoleNotFoundError` the same way.

`staticpw.ErrInvalidTenantID` is Invalid params on MCP and
`codes.InvalidArgument` on gRPC (`mapPasswordError` in
`pkg/api/mcp/handlers_password.go` and `pkg/api/grpc/service_password.go`).

`pkg/api/grpc/apierrors_parity_test.go` and
`pkg/api/mcp/apierrors_parity_test.go` walk the shared tables and assert that
their own package renders the outcome an expectation table names for each
`Class`, so a change to one package's `Class` → local-code map that drifts
from the other's fails one of the two tests.

### `sealStore.*` and credential submission

The `sealStore.*` family reads `SealStoreSentinelClasses`
(`pkg/api/apierrors/tables.go`) through `apierrors.ClassOf` on both
transports (`mapSealStoreError` in `pkg/api/grpc/service_seal_store.go` and
`pkg/api/mcp/handlers_seal_store.go`):

| Sentinel | Class | MCP code | gRPC code |
|---|---|---|---|
| `xkms.ErrNotConfigured` | `ClassUnavailable` | `ErrCodeServiceUnavailable` | `Unavailable` |
| `xkms.ErrNilRequest` | `ClassInvalidArgument` | `ErrCodeInvalidParams` | `InvalidArgument` |
| `seal.ErrSecretNotFound` | `ClassNotFound` | `sdkssh.JSONRPCCodeNotFound` | `NotFound` |
| `seal.ErrInvalidSecretName` | `ClassInvalidArgument` | `ErrCodeInvalidParams` | `InvalidArgument` |
| `xkms.ErrReservedSecretName` | `ClassPermissionDenied` | `ErrCodeForbidden` | `PermissionDenied` |
| `qrdbsdk.ErrTenantMissing` | `ClassNotFound` | `sdkssh.JSONRPCCodeNotFound` | `NotFound` |
| `seal.ErrResealFailed` | `ClassInternal` | `ErrCodeInternalError` | `Internal` |

With no `xkmsService` wired, each handler returns `ErrSealStoreNotConfigured`,
which is `xkms.ErrNotConfigured` and classifies the same way.

Credential submission is on REST and MCP only; gRPC serves the credential
strategy (`GetCredentialStrategy`, `pkg/api/grpc/service_credentials.go`). MCP
classifies both locally. `pkg/api/mcp/handlers_credentials.go`'s `credentialSentinelCodes`
maps `ErrEmptyCredentialName`, `ErrEmptyCredentialValue`,
`xkms.ErrNilRequest` and `xkms.ErrInvalidEncoding` to `ErrCodeInvalidParams`, `ErrCredentialAlreadySubmitted` to
`sdkssh.JSONRPCCodeDuplicate`, `ErrCredentialNotFound` and
`qrdbsdk.ErrTenantMissing` (a tenant-scoped caller) to
`sdkssh.JSONRPCCodeNotFound` and `xkms.ErrNotConfigured` to
`ErrCodeServiceUnavailable`; any other error is `ErrCodeInternalError`.

### Request validation, FROST and bootstrap

- A missing or invalid request field is `ErrCodeInvalidParams` in every
  handler. This includes `decodeSignature` (`pkg/api/mcp/utils.go`), which
  has no gRPC counterpart because proto's `VerifyRequest.signature` is
  `bytes`.
- **`frost.*`** (`pkg/api/mcp/handlers_frost.go`, built with the `frost`
  tag): a request field that does not decode is `ErrCodeInvalidParams`. In a
  build without the tag every `frost.*` method answers
  `ErrCodeMethodNotFound` (`handlers_frost_stub.go`), the counterpart of
  gRPC's `codes.Unimplemented`.
- **`bootstrap.showKeys`** (`mapBootstrapError`):
  `xkms.ErrBootstrapListenerNotEnabled` is `ErrCodeServiceUnavailable`;
  any other error is `ErrCodeInternalError`.

**The guard.** `pkg/api/mcp/guard_keyoperror_test.go`'s
`TestEveryRegisteredHandler_ReturnsKeyOpErrorOrNil` drives every entry of
`rpcMethods` with an empty JSON object and fails when a handler returns an
error that is not a `*KeyOpError`.
`TestEveryHandler_MalformedParamsAreInvalidParams` does the same for
malformed JSON.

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
| MCP | `mcp_port: 9444` | `pkg/config` `DefaultMCPPort = 9444` (`pkg/config/config.go:316`); `DefaultMCPAddress = "localhost:9444"` — agrees |
| Noise bootstrap | `noise_port: 8447` in `configs/xkmsd-local.yaml` only | `pkg/trust/bootstrap/bootstrap.go:103` `DefaultNoisePort = "8445"` — no collision with MCP |
| **ACME QUIC** | — | `pkg/acme/api/server/server.go:52` `DefaultQUICPort = 9444` — **collides with the SDK's MCP default** |

Do not enable ACME QUIC on its default port on a node that serves MCP on 9444.

## Versioning and deprecation

REST routes are under `/api/v1` (SSH is under `/xkms/v1/ssh`; trust bootstrap
is `/v1/ca/bootstrap`). gRPC is package `xkmsv1`. No route in this feature is
deprecated. The SDK module is tagged with a **path-prefixed** tag
(`sdk/go/vX.Y.Z-alpha`), not a bare `vX.Y.Z`.
