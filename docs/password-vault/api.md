# Password Vault — API

> **Status: NORMATIVE** · Feature: `password-vault` · Repo: `go-xkms` · Last verified: 2026-12-27

Transport shapes: [`../key-management/api.md`](../key-management/api.md)
§"How the six transports are shaped".

Entry routes are registered under `/api/v1/passwords`, and the caller's
vault and its session under `/api/v1/password-vault`, both on the
`hasPasswords` predicate. The two namespaces are separate so that
`/api/v1/passwords/{id}` holds entries only: an entry named `vault`,
`status` or `unlock` is fetched by name like any other. (Before this split
the vault and session verbs sat under `/api/v1/passwords` and shadowed
`GET /{id}` for an entry named `vault` or `status`.) Every route is `RouteAuthPermission` and demands the same
`passwords:*` pair gRPC and MCP enforce for the same operation (the
**Permission** column), so REST, QUIC, gRPC/Unix and MCP ask for one grant per
operation. Admin and Owner hold every one of them by default. The password
manager is a store for users, so the built-in User role also holds
`passwords:write` and `passwords:delete`: a user creates, changes and
deletes personal entries and shares entries with the tenant. Updating or deleting a shared entry stays with its owner or a
holder of `passwords:administer_shared` (Admin and SO by default; Owner is
refused), which the service enforces whatever the route permission
(`staticpw.ErrNotOwner`).

`POST /api/v1/passwords/access-mode` used to be the one route in this family
served to any authenticated session (`RouteAuthSession`) with no RBAC
permission of its own; go-xkms#1249 closed that gap (the owner's 2026-09-29
ruling that the password vault is not a login feature) by gating it on
`passwords:write`, the same permission its other mutating siblings already
required.

## Capability matrix

| Capability | REST | gRPC / Unix (`KeystoreService.`) | QUIC | MCP | Embedded (`PasswordService.`) | Permission |
|---|---|---|---|---|---|---|
| Add entry | `POST /api/v1/passwords/` | `PasswordAdd` | same as REST | `password.add` | `PasswordAdd` | `passwords:write` |
| List entries | `GET /api/v1/passwords/` | `PasswordList` | same as REST | `password.list` | `PasswordList` | `passwords:read` |
| Get entry | `GET /api/v1/passwords/{id}` | `PasswordGet` | same as REST | `password.get` | `PasswordGet` | `passwords:read` |
| Update entry | `PUT /api/v1/passwords/{id}` | `PasswordUpdate` | same as REST | `password.update` | `PasswordUpdate` | `passwords:write` |
| Delete entry | `DELETE /api/v1/passwords/{id}` | `PasswordDelete` | same as REST | `password.delete` | `PasswordDelete` | `passwords:delete` |
| Unlock own session | `POST /api/v1/password-vault/unlock` | `PasswordStoreUnlock` | same as REST | `password.unlock` | `PasswordStoreUnlock` | `passwords:unlock` |
| Vault status | `GET /api/v1/password-vault` | `PasswordVaultStatus` | same as REST | `password.vault.status` | `PasswordVaultStatus` | `passwords:read` |
| Enroll factor | `POST /api/v1/password-vault/factors` | `PasswordVaultEnroll` | same as REST | `password.vault.enroll` | `PasswordVaultEnroll` | `passwords:unlock` |
| Rotate factor | `PUT /api/v1/password-vault/factors/{id}` | `PasswordVaultRotate` | same as REST | `password.vault.rotate` | `PasswordVaultRotate` | `passwords:unlock` |
| Remove factor | `DELETE /api/v1/password-vault/factors/{id}` | `PasswordVaultRemoveFactor` | same as REST | `password.vault.removeFactor` | `PasswordVaultRemoveFactor` | `passwords:unlock` |
| Recover | `POST /api/v1/password-vault/recover` | `PasswordVaultRecover` | same as REST | `password.vault.recover` | `PasswordVaultRecover` | `passwords:unlock` |
| Lock store | `POST /api/v1/password-vault/lock` | `PasswordStoreLock` | same as REST | `password.lock` | `PasswordStoreLock` | `passwords:lock` |
| Store status | `GET /api/v1/password-vault/session` | `PasswordStoreStatus` | same as REST | `password.status` | `PasswordStoreStatus` | `passwords:read` |
| Set access mode | `POST /api/v1/passwords/access-mode` | `PasswordStoreSetAccessMode` | same as REST | `password.setAccessMode` | `PasswordStoreSetAccessMode` | `passwords:write` |
| Generate password | `POST /api/v1/passwords/generate` | `PasswordGenerate` | same as REST | `password.generate` | `PasswordGenerate` | `passwords:generate` |

Unlock, lock and status act on the **caller's own** personal session
(`(tenant, subject)` of the authenticated identity); none of them addresses
another user or the tenant as a whole. A system-tenant identity is served from
the system tenant's own store. Every transport delegates to the
`XKMSService` password servicer, so the answers below are identical across
REST, gRPC, QUIC, MCP and embedded:

| Condition | Answer |
|---|---|
| personal operation while the caller's session is locked | `ErrStoreLocked` (REST 423) |
| another user's personal entry, or another tenant's entry | not found (REST 404) — indistinguishable from a missing entry |
| update/delete of a shared entry by neither its owner nor a holder of `passwords:administer_shared` (Admin and SO by default; Owner is refused) | `ErrNotOwner` (REST 403) |
| unlock/lock or a vault verb with no identity on the request | not supported (REST 501, gRPC Unimplemented) |
| tenant barrier sealed | sealed (REST 503) |
| malformed credential, or the recovery code offered to unlock | invalid (REST 400, gRPC InvalidArgument) |
| unlock or factor management before any enrollment | not initialized (REST 412, gRPC FailedPrecondition) |
| credential unwraps no factor | rejected (REST 401, gRPC Unauthenticated) — never says which part was wrong |
| factor ID unknown | not found (REST 404) |
| removing the last unlock factor | refused (REST 409, gRPC FailedPrecondition) |
| enrolling a passkey credential already enrolled | refused (REST 409, gRPC AlreadyExists) |
| enrolling a key already enrolled (any key factor type) | `ErrVaultKeyExists` (REST 409, gRPC AlreadyExists, MCP duplicate) |
| a passkey enrolled for another relying party than the server's | `ErrVaultRelyingPartyMismatch` (REST 400, gRPC InvalidArgument) |
| a passkey on a server with no WebAuthn relying party configured | `ErrVaultPasskeyUnavailable` (REST 412, gRPC FailedPrecondition) |
| a key factor's key that does not parse or is not RSA ≥ 2048 / EC P-256/384/521 | invalid (REST 400, gRPC InvalidArgument) |

The unlock body and every vault credential is a `PasswordVaultCredential`:

```json
{"factor": "passphrase", "passphrase": "…"}
{"factor": "passkey", "credential_id": "<b64>", "secret": "<b64 32-byte hmac-secret output>",
 "prf_salt": "<b64 32 bytes, enrollment only>", "rp_id": "<the server's passkey_rp_id, enrollment only>",
 "label": "laptop key"}
{"factor": "piv" | "certificate" | "tpm",
 "public_key": "<b64 PKIX DER>" | "certificate": "<b64 DER; a certificate factor needs it>",
 "key_ref": {"backend": "pkcs11", "key_id": "piv-9d", "tpm_policy": "platform"}, "label": "desk card"}
{"factor": "piv" | "certificate" | "tpm", "key_fingerprint": "<hex SPKI SHA-256>",
 "secret": "<b64 32-byte secret the private key recovered>"}            (key-factor unlock)
```

Enroll and recover answer `{"factor": {...}, "recovery_code": "ABCD-…"}`; the
code is present only on the first enrollment and on every recovery, and is
never returned again. Vault status lists each factor's `id`, `factor`,
`label`, `created_at`; for a passkey its `credential_id`, `prf_salt` and
`rp_id` (what a client needs to evaluate hmac-secret before unlocking); for a
key factor its `key_fingerprint`, `key_algorithm` (`ECDH-ES+HKDF-SHA256` or
`RSA-OAEP-256`), `key_challenge`, `key_check`, `key_ref` and, for a
certificate, `certificate_subject` (what a client needs to recover the secret
with its private key, pkg/vaultkey). The status also carries `passkey_rp_id`,
the relying party a new passkey must be created for, absent when the server
offers no passkeys. The same fields are in the proto (`PasswordVaultCredential`
fields 7-11, `PasswordVaultKeyRef`, `PasswordVaultFactor` fields 7-13,
`PasswordVaultStatusResponse.passkey_rp_id`). Rotate takes
`{"factor_id": …}` in the path plus a new credential of the same type; recover
takes `{"recovery_code": …}` plus the new credential.

The USB transport forwards `password.unlock` to the paired phone with the
credential body; the phone side does not implement the vault verbs yet.

**This is one of only three features with complete MCP coverage** (the others
are the barrier and SSH). Fifteen `password.*` methods, all carrying the same
permission on every transport that exposes them
(`pkg/api/authz_consistency_test`).

The seventh, product-specific **USB** transport (`pkg/api/transport/usb/transport.go`)
proxies nine of the ten entry and session methods of `PasswordService` to the phone's embedded
xkmsd instance over the Noise-encrypted USB channel, using the same JSON-RPC
envelope (`Request`/`Response`) as its other operations, with method names
matching the servicer verbatim (`PasswordAdd`, `PasswordGet`, ...). The tenth,
`PasswordStoreSetAccessMode`, still returns `ErrNotSupported` — access-mode
changes are scoped separately (go-xkms#691).

<a id="usb-transport-vault-verbs-planned"></a>
## USB transport: vault verbs

SPEC row `password-vault-usb`. The design that answers the seven questions of
xkey-android #15 (who calls it, what the phone's vault is, whose vault it is,
the factors, PRF and the recovery code) is in
[architecture.md](architecture.md#design-decisions-15-the-vault-over-usb).

The USB transport carries the five vault verbs that `transport.Client`
declares (`pkg/api/transport/client.go:509`-`525`), as every other transport
does (`pkg/api/transport/usb/transport_password_vault.go:88`-`146`). They use
the same envelope as `PasswordStoreUnlock`
(`pkg/api/transport/usb/transport.go:852`-`854`). The method name is the
servicer verb verbatim, the params are the `transport` request type, and the
result decodes into the `transport` response type
(`pkg/api/transport/types.go`), as the table shows. This is the desktop side
only. The phone side is separate work (xkey-android #55), and a phone that
does not serve a verb refuses it with an error.

| Verb | JSON-RPC method | Params | Result |
|---|---|---|---|
| Vault status | `PasswordVaultStatus` | none (`client.go:509`) | `PasswordVaultStatusResponse` (`types.go:2059`) |
| Enroll factor | `PasswordVaultEnroll` | `PasswordVaultEnrollRequest` (`types.go:2072`) | `PasswordVaultEnrollResponse` (`types.go:2078`) |
| Rotate factor | `PasswordVaultRotate` | `PasswordVaultRotateRequest` (`types.go:2085`) | `PasswordVaultEnrollResponse` |
| Remove factor | `PasswordVaultRemoveFactor` | `PasswordVaultRemoveFactorRequest` (`types.go:2091`) | an empty object; the call returns only an error (`client.go:521`) |
| Recover | `PasswordVaultRecover` | `PasswordVaultRecoverRequest` (`types.go:2097`) | `PasswordVaultEnrollResponse` |

The phone may ask its user first, for at most 60 seconds, so these five verbs
and `PasswordStoreUnlock` have 120 seconds, for sending the request and
receiving the answer together, whatever timeout the transport is configured
with. Every other verb keeps the configured timeout, for each of the two. An
earlier deadline or cancel of the caller ends any call that holds the
transport. The transport carries one call at a time: a call that waits behind
another one does not notice its deadline or cancel until it holds the transport
itself, and its 120 seconds start only then. If its deadline or cancel came
while it waited, it still tries to send its request. That send fails, the call
returns `transport.ErrConnectionFailed`, and the transport is disconnected:
later calls return `usb.ErrNotConnected` until the caller closes it and
connects again.

A reply must carry the `id` of its request, once and spelled exactly so. One
with another `id`, without one, with an `id` that is null or cannot be read,
that names it twice, or that has it in another spelling such as `ID`, is
refused with `transport.ErrInvalidResponse` before its result or error is
read, and the transport is then disconnected: close it and connect again.

A success carries a `result` that is a JSON object. For enroll, rotate and
recover it holds the `factor` with its `id` and type, and for recover also the
`recovery_code` that replaces the spent one. A reply without an `error` that
lacks any of these is `transport.ErrInvalidResponse`. So is a recovery whose
new code is the spent one, and a recovery or enrollment whose code is not in
[the format the vault issues](architecture.md#design-decisions-15-the-vault-over-usb):
the user would be left with a code that opens nothing. An enrollment may omit
`recovery_code`, as every one after the first does, but an empty or null one is
refused like any other that is not in that format. A result of enroll, rotate
or recover that names `recovery_code` twice, in any mix of upper and lower
case, is refused whatever the values are.

The params are the JSON shapes above: a `PasswordVaultCredential` embedded
flat, with `factor_id` on rotate and remove and `recovery_code` on recover.
The errors are the phone's answers to the conditions in the vault table
above, each with its own JSON-RPC code (`ErrorCodeVaultNotInitialized`
-32044 to `ErrorCodeVaultLocked` -32054, `pkg/pairingproto/protocol.go`). The
USB transport turns a vault code into a `*usb.VaultError`, which
`errors.As` reads the phone's code and message from, and which matches, with
`errors.Is`, the vault's typed error (`staticpw.ErrVault*`,
`staticpw.ErrStoreLocked` for a locked session), the `pairingproto.ErrVault*`
sentinel and `ErrRequestFailed`. A phone-only code (-32055 to -32065) or a
`local.verifyUser` code the phone reuses (-32041 to -32043) matches its
`pairingproto` sentinel and `ErrRequestFailed`. Any other code reaches the
caller as `ErrRequestFailed`, carrying the phone's code and message, as it
does for every other USB password method. The method names and params must
stay wire-compatible with `go-xkey/pkg/pairing`.

The shared interop vectors for these verbs are
`pkg/pairingproto/testdata/usb_vault_vectors.json` (#2730). For each verb it
holds the exact JSON-RPC request and response plaintext the desktop and the
phone exchange inside the Noise session, the error response for each vault
code, and a key factor (fingerprint, challenge, check) built from the RFC 5903
section 8.1 P-256 test keys. The file holds no secret: only the RFC keys'
public halves, and fake passphrases, recovery codes and PRF output; the
recovery reply has a code of its own, not the spent one. It is generated by `pkg/pairingproto/usb_vault_vectors_test.go` from the production
encoders, error codes and `pkg/vaultkey`. The test fails when the committed
file differs from what they produce, so a wire change shows up as a
regeneration (`-update-usb-vault-vectors`). xkey-android copies the file into
its tests and asserts that its Kotlin encoders produce each `json` string byte
for byte, that each error code maps to its vault error, and that the RFC 5903
responder key opens the key factor and gives the published check.

## `PasswordGet` returns entries exactly as stored

There is no per-request decryption step and no plaintext/metadata split:
`PasswordGet` returns the password field the same way on every call
(`pkg/xkms/servicer_password.go:226`). Confidentiality at rest is provided by
the tenant's go-qrdb system database, sealed by that tenant's barrier, and
every store reachable through this servicer -- `staticpw.DAOStore` and
`staticpw.ScopedStore` -- returns the entry as stored; none implements a
field-level decryption entry point. `PasswordList` never returns plaintext
under any parameter, matching `PasswordGet`.

An earlier revision of this API accepted `decrypt` and `user_pin` fields on
the request and silently dropped them. They were removed (go-xkms#1061)
rather than kept as accepted-but-ignored fields, since a client could not
tell "the server did what I asked" from "the server ignored a
security-relevant field."

## Access mode

`PasswordStoreSetAccessMode` accepts `pin_per_operation` and `session_based`,
but only `session_based` is reachable today: the strategy is fixed at
composition time by which store is wired at startup, and
`XKMSService.PasswordStoreSetAccessMode` only succeeds when the requested
mode already matches the store's active mode
(`pkg/xkms/servicer_password.go:503`-`525`). There is no store implementation
of `pin_per_operation` (`pkg/staticpw/access.go:16`-`28`).

`PasswordStoreStatus` reports which mode is in force and whether the store is
unlocked, and **works while locked** — a client should call it before assuming
it needs to prompt.

## Request and response schemas

`pkg/api/transport/types.go`: `PasswordAddRequest`/`Response`,
`PasswordGetRequest`/`Response`, `PasswordListRequest`/`Response`,
`PasswordUpdateRequest`, `PasswordDeleteRequest`,
`PasswordStoreUnlockRequest`, `PasswordStoreStatusResponse`,
`PasswordStoreSetAccessModeRequest`, `PasswordGenerateRequest`/`Response`.

Entry fields: name, username, URL, notes, folder, `expires_at` (RFC 3339),
`shared`. The tenant is always the one of the caller's identity: the client
request types carry a `tenant_id`, and the server ignores it. Listing
filters: folder and scope (`personal | shared | all`; anything else is
refused with `ErrInvalidScope`). When a scope is given, the folder filter is
not applied.

`expires_at` is stored when it arrives over gRPC, the Unix socket or the
embedded client. The REST, QUIC and MCP bodies have no such field, so a value
sent there is dropped.

Generate takes `length` (8 to 128, `0` = 32) and `charset` (`all`,
`alphanumeric`, or the characters to draw from) on every transport. gRPC, the
Unix socket and the embedded client also take the class flags `upper`,
`lower`, `digits` and `symbols`; naming a charset and a class flag together is
refused. REST, QUIC and MCP ignore the class flags.

`expires_at` is **metadata**. Nothing in this API invalidates a credential when
it passes; an expired entry is a signal to rotate.

## Status and error mapping

| Condition | REST | gRPC / Unix | MCP |
|---|---|---|---|
| success | 200 (201 for add) | `OK` | `result` |
| caller lacks the route's `passwords:*` permission | 403 | `PermissionDenied` | error object |
| store locked (any operation) | 423 | `FailedPrecondition` | error object |
| unlock while already unlocked, lock while already locked | 409 | `FailedPrecondition` | error object |
| an entry with this name exists | 409 | `AlreadyExists` | error object |
| access mode other than the one in force | 501 | `Unimplemented` | error object |
| entry not found **or out of scope** | 404 | `NotFound` | error object |
| validation failure | 400 | `InvalidArgument` | JSON-RPC `-32602` |
| vault not configured | route absent (404) | `Unavailable` | error object |

The answers to a missing, malformed or wrong vault credential are in the
condition table under "Capability matrix". The mappings are
`passwordServiceErrorMappings` and `passwordVaultErrorMappings`
(`pkg/api/rest/password_handlers.go`) and `mapPasswordError`
(`pkg/api/grpc/service_password.go`). No password operation takes a user PIN.

Out-of-scope entries return **404, not 403**, so entry existence is not
enumerable across scopes and tenants. The `403` above is the permission gate,
which decides from the caller's grant alone before any entry is looked up, so
it reveals nothing about which entries exist.

## Pagination

`PasswordList` takes a folder or a scope filter. A vault is bounded by
what humans put in it; results are returned filtered rather than paged.

## Versioning and deprecation

`/api/v1/passwords/*`, gRPC package `xkmsv1`. This is a pre-release API: a
capability that cannot work is removed outright rather than deprecated. The
gRPC `PasswordGetRequest.decrypt` field (`2`) was removed this way in
go-xkms#1061; its number and name are `reserved` in the proto
(`pkg/api/grpc/proto/xkmsv1/xkms.proto:4251`-`4255`) and must not be reused.

One contract callers rely on: out-of-scope entries reporting as not-found.
That is a security property rather than a convenience.
