# Key policy and crypto utilities

> **Status: NORMATIVE** · Feature: `key-policy-and-crypto` · Repo: `go-xkms` · Last verified: 2026-12-27

Status: shipped ([#1733](../../../../issues/1733)): the key management RPCs
and the crypto utilities are served. SPEC row:
[key-policy-and-crypto](../SPEC.md#features). Key states, scheduled deletion,
the key quota and deletion protection: [engineering.md](engineering.md).

go-quicbaas served key policy and crypto utilities over its own
`quicbaas.kms.v1` services, wrapping the go-xkms library. Those services move
into go-xkms's `xkms.v1` KeystoreService
(`pkg/api/grpc/proto/xkmsv1/xkms.proto`), so go-quicbaas re-exports one wire
surface per capability through `sdk/go`. DEK management is not here: go-qrdb
serves it through its `DEKClient`.

## Requirements

1. Every RPC below is declared on `xkms.v1` KeystoreService and served on
   every transport the existing key RPCs use, through gRPC handler, service
   layer and domain package; the handler holds no business logic.
2. Every RPC declares its permission with `(qrdb.v1.permission)`: reads take
   a read permission, mutations a write permission, and setting or clearing
   a safety limit an admin-grade write.
3. Every RPC is scoped to the caller's tenant through the service layer, as
   the existing key RPCs are; a request for another tenant's key is refused
   with a typed error.
4. Key and rotation policies, safety limits, key status and metadata persist
   in the deployment's one go-qrdb datastore through a feature-owned DAO in
   `pkg/keypolicy`. There is no other store.
5. Keys, versions and backends are the existing keystore's; this feature adds
   no parallel key model.
6. Crypto utilities use the backends' keys and the Go standard library. FIPS
   is the standard library's job (`GODEBUG=fips140=only`): a non-approved
   algorithm is refused with a typed error, never a panic, and go-xkms keeps
   no allowlist of its own.
7. Every RPC has an `sdk/go` client method on the embedded and the remote
   transports.

## RPCs

Request and response fields follow go-quicbaas `api/proto/kms.proto`, which
defines their semantics.

| Group | RPCs | Status |
| --- | --- | --- |
| Key management (18) | GetPublicKey, RevokeKey, UpdateKeyStatus, GetKeyMetadata, UpdateKeyMetadata, SetKeyPolicy, GetKeyPolicy, DeleteKeyPolicy, SetKeyRotationPolicy, GetKeyRotationPolicy, DeleteKeyRotationPolicy, GetSupportedAlgorithms, BackendStatus, BackendTest, SetKeySafety, ClearKeySafety, SafetyCheck, SafetyReport | served |
| Crypto utilities (9) | Rewrap, EncryptBatch, DecryptBatch, GenerateDataKey, GenerateWrappedDataKey, GenerateHMAC, VerifyHMAC, GenerateRandom, Hash | served |

`quicbaas.kms.v1.SecretsManagement` is go-quicbaas-native and out of scope.
`quicbaas.kms.v1.DEKManagement` is go-qrdb's `DEKClient`.

## Key management

Declared at `xkms.proto:243`–`xkms.proto:346`; the domain is
`pkg/xkms/servicer_keymgmt.go`. Policies, rotation policies, safety limits,
status and metadata are one record per key in the `pkg/keypolicy` store, a
go-qrdb DAO entity (`pkg/keypolicy/store.go:65`).

| RPC | Permission | REST | What it does |
| --- | --- | --- | --- |
| GetPublicKey | keys:get | `GET /api/v1/keys/{id}/public-key` | The DER SubjectPublicKeyInfo (RFC 5280 §4.1.2.7) of the named or current version; a symmetric key is refused (`servicer_keymgmt.go:129`). |
| RevokeKey | keys:delete | `POST /api/v1/keys/{id}/revoke` | Takes the key out of service for good; it stays in its backend (`servicer_keymgmt.go:191`). |
| UpdateKeyStatus | keys:rotate | `POST /api/v1/keys/{id}/status` | Enables or disables the key, or one version; a revoked key cannot change status (`servicer_keymgmt.go:221`). |
| GetKeyMetadata | keys:get | `GET /api/v1/keys/{id}/metadata` | The backend's algorithm and exportability with the record's status, name, tags and policy (`servicer_keymgmt.go:276`). |
| UpdateKeyMetadata | keys:rotate | `PUT /api/v1/keys/{id}/metadata` | Sets name and description, merges and removes tags (`servicer_keymgmt.go:322`). |
| SetKeyPolicy | keys:rotate | `PUT /api/v1/keys/{id}/policy` | Sets or replaces the access policy, each with the next version; a policy narrows RBAC, never widens it (`servicer_keymgmt.go:422`). |
| GetKeyPolicy | keys:get | `GET /api/v1/keys/{id}/policy` | The access policy, nil when RBAC alone governs the key (`servicer_keymgmt.go:491`). |
| DeleteKeyPolicy | keys:delete | `DELETE /api/v1/keys/{id}/policy` | Removes the access policy (`servicer_keymgmt.go:508`). |
| SetKeyRotationPolicy | keys:rotate | `PUT /api/v1/keys/{id}/rotation-policy` | Sets the rotation interval and next rotation; with rotation required, the key is refused once that time passes (`servicer_keymgmt.go:516`). |
| GetKeyRotationPolicy | keys:get | `GET /api/v1/keys/{id}/rotation-policy` | The rotation policy, nil when none (`servicer_keymgmt.go:644`). |
| DeleteKeyRotationPolicy | keys:delete | `DELETE /api/v1/keys/{id}/rotation-policy` | Removes the rotation policy (`servicer_keymgmt.go:660`). |
| SetKeySafety | keys:rotate | `PUT /api/v1/keys/{id}/safety` | Usage limits on a symmetric AEAD key; an AES-GCM operation limit above 2^32 is refused (NIST SP 800-38D §8.3), ChaCha20-Poly1305 is bounded by RFC 8439 §4; `rotate_at_percent` marks an `auto_rotate` key due for rotation (`servicer_keymgmt.go:673`). |
| ClearKeySafety | keys:rotate | `DELETE /api/v1/keys/{id}/safety` | Removes the usage limits (`servicer_keymgmt.go:717`). |
| SafetyCheck | keys:get | `GET /api/v1/safety/check` | The tenant's keys at or past their warning threshold (`servicer_keymgmt.go:741`). |
| SafetyReport | keys:get | `GET /api/v1/safety/report` | Usage of every key with limits, with warning and critical counts (`servicer_keymgmt.go:765`). |
| GetSupportedAlgorithms | keys:list | `GET /api/v1/backend/algorithms` | The key algorithms the backend declares in `Capabilities().KeyAlgorithms` (`pkg/types/types.go:1725`), named through the transport name maps; a shape without a transport name (an ML-DSA or ML-KEM parameter set) is left out, and under `GODEBUG=fips140=only` so are ChaCha20-Poly1305, XChaCha20-Poly1305 and X25519 (`servicer_keymgmt.go:856`). The Algorithms RPC reads the same declaration (`pkg/xkms/algorithms.go:43`), so the two agree. |
| BackendStatus | backends:read | `GET /api/v1/backend/status` | Type, capabilities and health (`servicer_keymgmt.go:911`). |
| BackendTest | backends:read | `POST /api/v1/backend/test` | A non-destructive seal round trip under the existing default sealing key, admitted through its status, policy and usage count; a failed or refused trip is `success: false`; a backend that cannot seal, or has no default sealing key yet, is refused and nothing is created (`servicer_keymgmt.go:962`, `servicer_keymgmt.go:993`). |

The routes are at `pkg/api/rest/routes.go:247`–`266`; the MCP methods are
`xkms.getPublicKey` … `xkms.safetyReport` (`pkg/api/mcp/server.go:315`–`334`).

Refusals are typed and classified by `KeyPolicyClassOf`
(`pkg/api/apierrors/tables.go`): an invalid policy, key kind or record key is
`InvalidArgument`; a policy the backend cannot enforce, or a backend that
cannot be tested, is `Unimplemented`; a forbidden status change or an
unavailable key is `FailedPrecondition`; a policy refusal is
`PermissionDenied`; an exhausted usage limit is `ResourceExhausted`; and a
service without a key policy store (`ErrKeyPoliciesNotConfigured`,
`pkg/xkms/key_policies.go:35`) is `Unavailable`.

Every key-use path is admitted through the key's record by `admitKey`
(`pkg/xkms/key_policies.go:482`): sign, verify, encrypt, decrypt, MAC, seal,
unseal, derive, ECDH, wrap and unwrap by ID, and the export paths (ExportKey,
ExportKeyMaterial, CopyKey and the key WrapKeyByID wraps). A key that is
revoked, disabled or pending deletion, or an operation its policy does not
allow, is refused before the backend is reached; a disabled key still
verifies. [engineering.md](engineering.md#key-states) lists the states. The export paths admit `OpExportKey`
(`pkg/keypolicy/record.go:85`), which no policy can name: a key whose policy
restricts its operations is never exported. Wrapping under an AES-GCM key
counts toward its usage limits. GetKey and AttestKey release no key material
and stay readable for a revoked key. GetPublicKey falls back to the backend's
signer or decrypter for a key whose private key never leaves its KMS
(`pkg/xkms/servicer_keymgmt.go:170`).

### Scheduled rotation

A rotation policy with `auto_rotate` set asks xkmsd to rotate the key once its
`next_rotation` time has passed, with no caller (`RunKeyRotation`,
`pkg/xkms/servicer_key_rotation.go`). `xkmsd` ticks once a minute
(`keyRotationInterval`, `pkg/server/server.go:3501`). `auto_rotate` needs an enabled policy
with an interval, and a key type that cannot be rotated, a key its consumers
resolve by exact name (as the barrier's seal wrapping key) and a service
without a key-version store are refused when the policy is set. A policy without `auto_rotate`, as every policy stored before
the scheduler, is never rotated by it. A disabled, revoked or pending-deletion
key is skipped, and so is a key whose whole-key deletion is unresolved. On several nodes a due key is rotated once. Each tick rotates
at most 100 keys per tenant, oldest due date first, and leaves the rest to the
next tick. A tick more than one minute ahead of the process clock is refused
with `RotationTickAheadError` and rotates nothing; `xkmsd` logs it and carries
on with the next tick. A host that embeds the service passes the current time.

A key with usage limits also rotates because of use (`kms-rotate-on-limit`).
`rotate_at_percent`, set with the limits by `SetKeySafety`, is the usage
percentage at which a key whose rotation policy sets `auto_rotate` is marked
due; 0, the default, is the critical level (95). The encryption that crosses
it sets `next_rotation` to now, once, in the same write that counts it; the
next tick rotates the key, and its counters restart at the new version. No
rotation runs inside the encryption. Until the tick the key encrypts up to its
limit, then refuses encrypt and wrap; decrypt keeps working. With
`rotation_required`, the key is refused at the time its schedule had set, not
at the earlier time a use marked it due. A key without `auto_rotate` is not
marked: its limit refuses it at 100%, as before. A host that embeds the
service may set `SetOnSafetyLevel(func(key, level))`, called once for each
rise of a key's level (`warning`, `critical`, `exceeded`) after the use is
recorded, for metrics and alerts; a use that passes more than one level at
once, such as a large plaintext under a byte limit, reports each of them in
rising order. A `warning_percent` above the critical level is reported only by
a use that reaches it. The threshold and the levels compare counts exactly: 29
uses of 100 reach 29%.

Saving a rotation policy keeps the due mark of a key a use marked due when the
saved policy is enabled with `auto_rotate` and its `next_rotation` is 0 or the
one read back, whether it was read before or after that use: the key stays
due, and `rotation_required` still waits for the
schedule's deadline, or for now plus the new interval when `next_rotation` is 0
and the interval changed. Another `next_rotation` is the operator's own time
and replaces the mark; a policy that is disabled or does not auto-rotate drops
it. An encryption in an unauthenticated mode the backend ignores is charged
after the backend ran, to the version that encrypted: once a rotation has
recorded a new version before that charge, the call is refused with a
key-version-missing error and no ciphertext, the new version is not charged,
and the caller may retry. The refusal's audit event names the version that
encrypted, as does that of any use a rotation refuses after it was allowed.

A cloud KMS backend charges for each key version it keeps, so every scheduled
rotation adds to the bill.

`retain_versions` (with `auto_rotate` only; without it the policy is refused
as unenforceable, and a negative value as invalid) keeps the newest N
versions, counted back from the current one, enabled after each scheduled
rotation. The enabled versions older than those are **disabled, never
retired**: their key material is kept, and `EnableKeyVersion` makes them
usable again. 0, the default, keeps every
version. A disabled version can no longer decrypt or verify, so **rewrap or
re-encrypt the data under a retained version before** you set
`retain_versions`. A version you enable again stays enabled until the next
scheduled rotation applies the policy. A manual `RotateKey` disables nothing.

Every scheduled rotation, its failure, and the versions it disables are
written to the audit log with the actor `scheduler`, the actions
`keys:rotate:scheduled` and `keys:versions:retain`, and the key's tenant as
`target_tenant`; a failure is recorded with the outcome `deny` and its error.
The gauge `xkms_keys_rotation_overdue` is the number of due keys the last tick
did not rotate: those whose rotation failed, and those past the per-tenant
limit. A refused tick leaves it at the last complete tick's count.

A pinned or certified key that is due is skipped with the reason
`RotateScopeKeys` gives, audited as `keys:rotate:scheduled:skip`. The scheduler
judges it again one interval later, and the gauge does not count it. Its
`next_rotation` does not move, so `rotation_required` still applies.

A key or a tenant that fails is reported and does not stop the others. On
several nodes, the version claim of `key-version-cas` decides which node
rotates a due key; the other nodes rotate nothing.

Acceptance for `kms-rotation-scheduler`:

- A due key is rotated on the tick, and its next rotation moves on by one
  interval. A key that is not yet due is untouched.
- Two nodes that tick together make one new version.
- A failing key does not stop the next one.
- A pinned key is skipped with its reason.
- After a rotation the retained versions still decrypt, and an older one does
  not.

Acceptance for `kms-rotate-on-limit`:

- Crossing the threshold marks the key due exactly once.
- The next tick rotates the key, and its counters restart at the new version.
- At 100% before a tick, encrypt is refused and decrypt still works.
- The same holds for an AES-GCM key and for a ChaCha20-Poly1305 key
  (RFC 8439 §4).

### DEK rewrap job (planned)

SPEC row `kms-dek-rewrap-job` (#2422). This job is not built yet.

For each named DEK wrapped under an older KEK version, the job unwraps the DEK
and wraps it under the current version. A host ticks the job in the same way
as the rotation scheduler.

The job needs two operations from go-qrdb: list the wrapped DEKs, and replace
one wrapped key under a guard. The DEK records stay in go-qrdb.

The job does not touch ciphertexts that a caller holds. The caller moves those
with `Rewrap`, or with a batch form of it, which is also planned.

Acceptance:

- After a rotation the job rewraps every DEK exactly once.
- A job stopped part way resumes at its cursor.
- A DEK under a revoked KEK is reported and unchanged.
- The old KEK version can be retired after the job, and every DEK still
  decrypts.

## Crypto utilities

Declared at `xkms.proto:185`–`xkms.proto:230`; the domain is
`pkg/xkms/servicer_cryptoutil.go`.

| RPC | Permission | REST | What it does |
| --- | --- | --- | --- |
| Rewrap | keys:decrypt | `POST /api/v1/keys/rewrap` | Decrypts with the source key and encrypts under the target key (default: the source key's current version); the plaintext is wiped (`servicer_cryptoutil.go:38`). |
| EncryptBatch | keys:encrypt | `POST /api/v1/keys/{id}/encrypt-batch` | 1 to 100 items under the key's current version; a failed item carries its error in its own slot (`servicer_cryptoutil.go:72`). |
| DecryptBatch | keys:decrypt | `POST /api/v1/keys/{id}/decrypt-batch` | As EncryptBatch, across key versions (`servicer_cryptoutil.go:173`). |
| GenerateDataKey | keys:encrypt | `POST /api/v1/keys/{id}/data-key` | A random 16, 24 or 32-byte key (default 32), returned in plaintext and wrapped by the key (`servicer_cryptoutil.go:334`). |
| GenerateWrappedDataKey | keys:encrypt | `POST /api/v1/keys/{id}/wrapped-data-key` | As GenerateDataKey, wrapped only (`servicer_cryptoutil.go:344`). |
| GenerateHMAC | keys:sign | `POST /api/v1/keys/{id}/hmac` | HMAC over the symmetric key's current version, SHA-256 by default (`servicer_cryptoutil.go:399`). |
| VerifyHMAC | keys:verify | `POST /api/v1/keys/{id}/hmac/verify` | Constant-time check against the named or every enabled version; a mismatch is `valid: false`, not an error (`servicer_cryptoutil.go:436`). |
| GenerateRandom | keys:verify | `POST /api/v1/random` | 1 to 1024 bytes from `crypto/rand` (`servicer_cryptoutil.go:508`). |
| Hash | keys:verify | `POST /api/v1/hash` | A digest, SHA-256 by default (`servicer_cryptoutil.go:526`). |

Rewrap is gated on keys:decrypt alone on every transport; the target encrypt
runs in the same tenant. The routes are at `pkg/api/rest/routes.go:236`–`244`;
the batch, HMAC and hash routes take caller data and use the 4 MiB bulk body
limit. MCP
methods are `xkms.rewrap` … `xkms.hash` (`pkg/api/mcp/server.go:302`–`310`).

Refusals are typed and map to `InvalidArgument` / 400: `ErrBatchSize`,
`ErrDataKeySize`, `ErrRandomLength`, `ErrInvalidHashFunction` (unknown, `NONE`
or unusable hash, `servicer_cryptoutil.go:541`), and `ErrHMACRefused` when the
standard library refuses the MAC, for example a key under 112 bits with
`GODEBUG=fips140=only` (`servicer_cryptoutil.go:495`).

## Name mapping

An existing `xkms.v1` RPC covers a `quicbaas.kms.v1` name only if it returns
what the quicbaas response carries. None does, so all 27 names are added.

| quicbaas.kms.v1 | Candidate in xkms.v1 | Decision | Why |
| --- | --- | --- | --- |
| GetPublicKey | `GetKey` (`xkms.proto:42`) | added | `GetKeyRequest` (`xkms.proto:1594`) has no version selector, and `GetKeyResponse` (`xkms.proto:1600`) returns the current version's PEM, not a chosen version's DER (PKIX) key and algorithm. |
| GetSupportedAlgorithms | `Algorithms` (`xkms.proto:747`) | added | `AlgorithmsResponse` (`xkms.proto:4052`) lists signing and key-encapsulation algorithms only; the quicbaas response names the symmetric AEAD algorithms (AES-GCM, ChaCha20-Poly1305) too. |
| BackendStatus | `GetBackendInfo` (`xkms.proto:27`), `Health` (`xkms.proto:17`) | added | `BackendInfo` (`xkms.proto:1506`) carries capability flags but no health status, device, region or PCR banks; `HealthResponse` (`xkms.proto:1500`) is the service's status and version only. |
| the other 24 | none of the same name | added | No `xkms.v1` RPC has the name or the behaviour. |
