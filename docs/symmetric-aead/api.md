# Symmetric Encryption & AEAD — API

> **Status: NORMATIVE** · Feature: `symmetric-aead` · Repo: `go-xkms` · Last verified: 2026-12-27

Transport shapes are described once in
[`../key-management/api.md`](../key-management/api.md) §"How the six
transports are shaped". This document covers the fields and modes specific to
symmetric AEAD encryption.

## Capability matrix

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Generate symmetric key | `POST /api/v1/keys` (`algorithm` = an AES-GCM name, `chacha20-poly1305`, `xchacha20-poly1305`, or `"symmetric"`) | same request shape | same | same | `Backend.GenerateSymmetricKey` |
| Encrypt | `POST /api/v1/keys/{id}/encrypt` | same request shape | same | same | `SymmetricEncrypter.Encrypt` |
| Decrypt | `POST /api/v1/keys/{id}/decrypt` | same request shape | same | same | `SymmetricEncrypter.Decrypt` |
| Rotate | `POST /api/v1/keys/{id}/rotate` (generic; creates the key's next version, which starts with its own byte count) | same | same | same | `Backend.RotateKey` (replaces the key in place) |
| Key derivation (`C_DeriveKey`-equivalent) | see [`../key-management/api.md`](../key-management/api.md) | same | same | same | `Backend.DeriveFromSymmetricKey` |

## `POST /api/v1/keys/{id}/encrypt`

Request (`pkg/api/rest/types.go:190-210`, `EncryptRequest`):

```json
{
  "backend": "<name; required here or as the backend query parameter>",
  "plaintext": "<base64>",
  "additional_data": "<base64, optional>",
  "nonce": "<base64, optional — server generates one if omitted>",
  "mode": "\"\" (default AEAD) | \"cbc\" | \"cbc-pad\"",
  "iv": "<base64, CBC modes only>",
  "tag_size": 0
}
```

`tag_size` is the AEAD tag length in bytes (0 selects the cipher's
full-length tag; AES-GCM admits 12-16 bytes per NIST SP 800-38D §5.2.1.2).

`nonce` may be used once per key, for the life of the deployment. A second
encryption under the same key and nonce is refused, including a nonce the
server generated for an earlier response and a nonce used by an AES-GCM wrap
under that key. The refusal survives a server restart and is enforced on every
node that shares the datastore, not only the node that saw the first request
(go-xkms#1201). The error wraps
`aead.ErrNonceReuse` and is reported as `409 Conflict` (gRPC `AlreadyExists`,
the MCP JSON-RPC duplicate code) through the shared
`apierrors.AEADSentinelClasses` table (`pkg/api/apierrors/tables.go`) every
transport's `mapKeyOpError` consults. A bounded nonce tracker that has reached capacity
wraps `aead.ErrNonceTrackerFull` and is reported as `503 Service Unavailable`
(gRPC `ResourceExhausted`) through the same table — that bound is on the
in-memory tracker's own entry count, not on the persistent store. Leave
`nonce` empty unless a protocol requires it. See
[`architecture.md`](architecture.md) §"Persistence: a durable claim, not
process memory alone" for how the durability is implemented, and §"Caller-supplied
nonces" for the guard's identity and scope.

A caller-supplied `nonce` against AWS KMS, GCP KMS, Vault Transit or a paired
phone's symmetric backend is refused outright with
`backend.ErrCallerNonceNotSupported` (`400 Bad Request` / `InvalidArgument` /
MCP Invalid params): those backends' remote encryption service manages nonce
generation itself and exposes no parameter to accept a caller's choice, so a
supplied nonce cannot be honored.

Response (`EncryptResponse`, `types.go:213-229`):

```json
{
  "ciphertext": "<base64>",
  "nonce": "<base64>",
  "tag": "<base64>",
  "iv": "<base64, CBC only>",
  "gcm_nonce_mode": "random, or absent",
  "key_version": 1
}
```

`key_version` is the key version that encrypted. Keep it with an AES-CBC
ciphertext: once the key has more than one enabled version, decrypting that
ciphertext needs it.

## `POST /api/v1/keys/{id}/decrypt`

Request (`DecryptRequest`, `types.go:232-268`) takes `ciphertext` in place of
`plaintext`, and adds `tag`, `gcm_nonce_mode` and `key_version` to the same
field set. `tag_size` must equal the size used to encrypt, and `mode` must
match the mode used to encrypt. `padding`, `hash` and `label` apply to RSA keys
only.

`key_version` names the version to decrypt with. Without it, the server tries
each enabled version for an AEAD ciphertext; for `cbc` and `cbc-pad` it uses
the one enabled version and refuses the request when there are several
(`decryptionAuthenticated`, `pkg/xkms/servicer_crypto.go:1476`). Response is
`{"plaintext": "<base64>", "key_version": 1}`, with the version that decrypted.

`mode` also accepts `ecb`. REST (`pkg/api/rest/handlers.go:564`, `:609`) and
gRPC (`pkg/api/grpc/service.go:678`, `:722`) pass `mode` to the service
unchanged. The service counts `ecb`, `cbc` and `cbc-pad` as modes without
authentication (`nonAEADMode`, `pkg/xkms/servicer_crypto.go:1247`).

## GCM nonce mode is not an encrypt request field

`types.GCMNonceMode` (`GCMNonceModeExplicit`/`GCMNonceModeRandom`) is
resolved internally by `pkg/crypto/aead.NewGCMForFreshEncrypt` based on the
process's own FIPS posture and whether the caller supplied a nonce. A client
does not set it on `Encrypt`. The REST answer reports it as `gcm_nonce_mode`,
and the client sends that value back unchanged on `Decrypt`. A client that
always leaves `nonce`
empty on `Encrypt` gets `GCMNonceModeRandom` automatically under
`GODEBUG=fips140=only` and `GCMNonceModeExplicit` (server-generated, but
still the caller-nonce-shaped construction) otherwise; supplying a
caller-chosen `nonce` under `fips140=only` fails with
`ErrArbitraryIVGCMUnavailable`. See
[`architecture.md`](architecture.md) §"GCM nonce modes and FIPS".

## `POST /api/v1/keys` — algorithm field, symmetric branch

`GenerateKeyHandler` (`pkg/api/rest/handlers.go:220-286`) passes `algorithm` to
the service, which resolves it the same way for every transport
(`buildKeyAttributes`, `pkg/xkms/servicer_key.go:2094-2121`). `algorithm` is
required. A symmetric name is tried first
(`ParseSymmetricAlgorithm`, `servicer_key.go:2262`):

- A cipher name picks that cipher, and `key_size` is not read. Case is ignored
  and `_` counts as `-`. The names are `aes-128-gcm`, `aes-192-gcm`,
  `aes-256-gcm`, `chacha20-poly1305` and `xchacha20-poly1305`; the forms
  `aes256-gcm`, `aes256gcm` and `chacha20poly1305` also work
  (`types.ParseAEADAlgorithm`, `pkg/types/algorithms.go:711`).
- `symmetric` or `secret` picks AES-GCM by `key_size`: 128, 192 or 256. A
  `key_size` of 0, or none, gives AES-256-GCM. Any other size is refused.

Every other name is read as an asymmetric algorithm. A backend whose
`KeyProvider()` does not implement `types.SymmetricKeyProvider` answers with
`ErrOperationNotSupported` (`501`, gRPC `Unimplemented`).

## AEAD safety tracking is server-side only

No transport exposes `AEADSafetyTracker.GetBytesEncrypted` or nonce-history
directly; tracking happens inside the server process on every
`Encrypt`/`Decrypt` call and is invisible to the client beyond the errors it
can cause (`ErrNonceReused`, `ErrBytesLimitExceeded`, surfaced as encryption
failures). A client cannot query "how close is this key to its byte limit"
over any transport today.
