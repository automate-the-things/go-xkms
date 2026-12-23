# Password Vault — API

> **Status: NORMATIVE** · Feature: `password-vault` · Repo: `go-xkms` · Last verified: 2026-10-24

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
permission of its own; go-xkms#1249 closed that gap (the password vault
is not a login feature) by gating it on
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
proxies nine of the ten `PasswordService` methods to the phone's embedded
xkmsd instance over the Noise-encrypted USB channel, using the same JSON-RPC
envelope (`Request`/`Response`) as its other operations, with method names
matching the servicer verbatim (`PasswordAdd`, `PasswordGet`, ...). The tenth,
`PasswordStoreSetAccessMode`, still returns `ErrNotSupported` — access-mode
changes are scoped separately (go-xkms#691).

## USB transport: vault verbs (planned)

SPEC row `password-vault-usb`. The design that answers the seven questions of
xkey-android #15 (who calls it, what the phone's vault is, whose vault it is,
the factors, PRF and the recovery code) is in
[architecture.md](architecture.md#design-decisions-15-the-vault-over-usb).

The USB transport has no vault methods today: its password method names stop
at `PasswordGenerate` (`pkg/api/transport/usb/transport.go:87`-`95`). The five
verbs are declared on `transport.Client`
(`pkg/api/transport/client.go:490`-`506`) and every other transport serves
them. The USB transport adds them with the same envelope as
`PasswordStoreUnlock` (`pkg/api/transport/usb/transport.go:649`-`651`). The
method name is the servicer verb verbatim, the params are the `transport`
request type, and the result decodes into the `transport` response type
(`pkg/api/transport/types.go`):

| Verb | JSON-RPC method | Params | Result |
|---|---|---|---|
| Vault status | `PasswordVaultStatus` | none (`client.go:490`) | `PasswordVaultStatusResponse` (`types.go:2054`) |
| Enroll factor | `PasswordVaultEnroll` | `PasswordVaultEnrollRequest` (`types.go:2067`) | `PasswordVaultEnrollResponse` (`types.go:2073`) |
| Rotate factor | `PasswordVaultRotate` | `PasswordVaultRotateRequest` (`types.go:2080`) | `PasswordVaultEnrollResponse` |
| Remove factor | `PasswordVaultRemoveFactor` | `PasswordVaultRemoveFactorRequest` (`types.go:2086`) | none (`client.go:502`) |
| Recover | `PasswordVaultRecover` | `PasswordVaultRecoverRequest` (`types.go:2092`) | `PasswordVaultEnrollResponse` |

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
does for every other USB password method. The phone side is xkey-android #55. The method names and
params must stay wire-compatible with `go-xkey/pkg/pairing`.

The shared interop vectors for these verbs are
`pkg/pairingproto/testdata/usb_vault_vectors.json` (#2730). For each verb it
holds the exact JSON-RPC request and response plaintext the desktop and the
phone exchange inside the Noise session, the error response for each vault
code, and a key factor (fingerprint, challenge, check) built from the RFC 5903
section 8.1 P-256 test keys. The file holds no secret: only the RFC keys'
public halves, and fake passphrases, recovery code and PRF output. It is
generated by `pkg/pairingproto/usb_vault_vectors_test.go` from the production
encoders, error codes and `pkg/vaultkey`. The test fails when the committed
file differs from what they produce, so a wire change shows up as a
regeneration (`-update-usb-vault-vectors`). xkey-android copies the file into
its tests and asserts that its Kotlin encoders produce each `json` string byte
for byte, that each error code maps to its vault error, and that the RFC 5903
responder key opens the key factor and gives the published check.

## `PasswordGet` returns entries exactly as stored

There is no per-request decryption step and no plaintext/metadata split:
`PasswordGet` returns the password field the same way on every call
(`pkg/xkms/servicer_password.go:168`). Confidentiality at rest is provided by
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
(`pkg/xkms/servicer_password.go:452`-`474`). There is no store implementation
of `pin_per_operation` (`pkg/staticpw/access.go:17`-`26`).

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
`tenant_id`, `shared`. Listing filters: folder, tenant, scope
(`own | shared | all`).

`expires_at` is **metadata**. Nothing in this API invalidates a credential when
it passes; an expired entry is a signal to rotate.

## Status and error mapping

| Condition | REST | gRPC / Unix | MCP |
|---|---|---|---|
| success | 200 | `OK` | `result` |
| caller lacks the route's `passwords:*` permission | 403 | `PermissionDenied` | error object |
| store locked (any operation) | 423 | `FailedPrecondition` | error object |
| unlock: user PIN required, none sent | 400 | `InvalidArgument` | error object |
| unlock: user PIN not provisioned | 412 | `FailedPrecondition` | error object |
| unlock: user PIN verification failed | 401 | `PermissionDenied` | error object |
| entry not found **or out of scope** | 404 | `NotFound` | error object |
| validation failure | 400 | `InvalidArgument` | JSON-RPC `-32602` |
| vault not configured | route absent (404) | `Unimplemented` | error object |

The three PIN rows apply to `PasswordStoreUnlock` only
(`pkg/api/rest/password_handlers.go:769`-`784`,
`pkg/api/grpc/service_password.go:437`-`450`); `PasswordGet` has no PIN
parameter to validate.

Out-of-scope entries return **404, not 403**, so entry existence is not
enumerable across scopes and tenants. The `403` above is the permission gate,
which decides from the caller's grant alone before any entry is looked up, so
it reveals nothing about which entries exist.

## Go SDK packages

| Package | Purpose | Constructors and main types |
|---|---|---|
| `sdk/go/vaulttoken` | The client side of a key factor: a PIV slot 9d key, a certificate key or a TPM key | `NewKeyToken`, `NewBackendToken`, `Token`, `Key`, `EnrollCredential`, `UnlockCredential`, `Find`, `Resolve`, `Verify`, `SelfTest`, `Fingerprint`, `FactorPIV`, `FactorCertificate`, `FactorTPM` |

The TypeScript SDK has the browser side:

- Passkeys: `enrollVaultPasskey` and `unlockVaultPasskey` return the credential
  for `passwords.vaultEnroll` and the unlock call. They need the WebAuthn PRF
  extension and user verification.
- The browser extension: `detectXkeyExtension` and `unlockWithXkey`. The page
  learns only whether the vault was unlocked.

See the [TypeScript SDK README](../../sdk/ts/README.md).

## Pagination

`PasswordList` takes folder, tenant and scope filters. A vault is bounded by
what humans put in it; results are returned filtered rather than paged.

## Versioning and deprecation

`/api/v1/passwords/*`, gRPC package `xkmsv1`. This is a pre-release API: a
capability that cannot work is removed outright rather than deprecated. The
gRPC `PasswordGetRequest.decrypt` field (`2`) was removed this way in
go-xkms#1061; its number and name are `reserved` in the proto
(`pkg/api/grpc/proto/xkmsv1/xkms.proto:3163`-`3166`) and must not be reused.

One contract callers rely on: out-of-scope entries reporting as not-found.
That is a security property rather than a convenience.
