# SSH Keys, Known Hosts & Authorized Keys — Engineering Contract

> **Status: NORMATIVE** · Feature: `ssh-keys` · Repo: `go-xkms` · Last verified: 2026-12-27

No build tag gates any symbol in this document — see
[`architecture.md`](architecture.md).

## Exported surface — `pkg/ssh/keys`

| Symbol | Contract |
|---|---|
| `Algorithm` (`key.go:29`) | `AlgorithmEd25519`, `AlgorithmRSA`, `AlgorithmECDSAP256`, `AlgorithmECDSAP384`, `AlgorithmECDSAP521`. String values are the canonical on-disk identifiers — "MUST NOT change without a storage migration." |
| `GenerateOptions{Algorithm, RSABits, Comment}` / `Generate(ctx, opts) (*Key, error)` | `generate.go:39,65`. `RSABits` defaults to 4096 when zero; the enforced range is 2048 to 4096 (`types.ValidateRSAKeySize`) — a size outside it is `*InvalidKeySizeError`. Dispatches with an explicit `switch`, deliberately not a `map[Algorithm]func` — "each generator has a slightly different parameter signature; a map would force either an interface box... or a wrapper struct" (`generate.go:78-82`). |
| `Key` (`key.go:76`) | `IsBackendBacked() bool`, `ID() string`, `Destroy()`. `Material` is nil for a backend-backed key. |
| `(*Key).Signer() (ssh.Signer, error)` / `SignerWithClose()` | `signer.go:40,73`. Software-key signer. |
| `(*Key).BackendSigner(ctx, BackendProvider) (ssh.Signer, error)` | `signer.go:120`. Backend-backed signer — see `pkg/ssh/backend`. |
| `Store` interface: `Put`/`Get`/`Delete`/`List` (`store.go:35`) | `Get`/`Delete` on a missing key, or on a tenant-scoped key held by another owner, return `*KeyNotFoundError`. `Put` over a tenant-scoped key held by another owner is `*OwnerConflictError`. `List` returns records with `Material == nil` — the envelope is not opened during a list. |
| `DAOStore` (`store.go:90`) | The production `Store`. `NewDAOStore(daos *qrdbsdk.DAOFactory) (*DAOStore, error)` (nil → `*NilInputError`); `Partition(tenantID)` (`store.go:111`) is the view through one tenant's partition (`""` = platform), sharing the DAO. Each key is a `records.Entity` in the `ssh` go-qrdb database (`pkg/ssh/records`), natural key `{tenant}/` + `scope.KindKeys.RecordPath` — `{tenant}/ssh/shared/keys/<name>`, `{tenant}/ssh/users/<owner>/keys/<name>`, `{tenant}/ssh/services/<owner>/keys/<name>`. Records written by the earlier `storage.Backend` store are not read until `pkg/ssh/migrate` (below) moves them. |
| `Fingerprint(pub ssh.PublicKey) string` | `fingerprint.go:26`. OpenSSH `SHA256:<base64-no-padding>` form. |
| `ParsePEM(ctx, pemBuf *secure.Buffer, provider secure.PassphraseProvider) (*Key, error)` | `parse.go:51`. An encrypted PEM with no matching provider is `*PassphraseRequiredError`. |
| Typed errors (`errors.go`) | `NilInputError`, `UnsupportedAlgorithmError`, `InvalidKeySizeError`, `PassphraseRequiredError`, `PEMParseError`, `KeyMaterialError`, `KeyNotFoundError`, `OwnerConflictError`, `StorageError`, `ClosedSignerError`, `BackendKeyIDTooLongError`. |

### `backendKeyID` — the backend CN encoding (go-xkms#1238)

`backendKeyID(sc scope.Scope, owner, name string) (string, error)`
(`generate.go:281`) derives `GenerateOnBackend`'s `types.KeyAttributes.CN`
from an SSH key's `(scope, owner, name)` identity. It is unexported —
`GenerateOnBackend` (`generate.go:192`) is the only caller — but the
encoding is a correctness invariant every backend-backed SSH key depends on,
so it is documented here rather than left to the source comment alone.

- **Injective.** `owner` and `name` are hex-encoded independently
  (`encoding/hex`) and joined as `"ssh-" + scope + "-" + hex(owner) + "-" +
  hex(name)` (`generate.go:281-298`). `hex.EncodeToString` only ever emits
  `[0-9a-f]`, so a `-` in the result can only be one of the three literal
  separators `backendKeyID` writes — it can never occur inside a hex segment
  — making the join unambiguous for any bytes `owner` or `name` contain. The
  prior encoding (`"ssh-" + strings.ReplaceAll("<scope>/<owner>/<name>",
  "/", "-")`) was not: `owner="a-b", name="c"` and `owner="a",
  name="b-c"` both flattened to `"ssh-user-a-b-c"`, so one caller's key
  could silently address, and overwrite, another's backend CN. See
  `pkg/ssh/keys/backend_keyid_test.go` (`TestBackendKeyID_PropertyNoCollisions`,
  `FuzzBackendKeyID_Injective`) and
  the end-to-end regression `pkg/ssh/tenancy/client_test.go`
  (`TestBackendKeys_DistinctAddressesDoNotCollide`).
- **Validated before encoding.** `scope.BuildKeyID(sc, owner, name)`
  (`generate.go:282`, `pkg/ssh/scope/scope.go:73`) is called first purely
  for its checks — non-empty `owner`/`name`, a valid `scope`, no embedded
  `/` — so callers keep seeing the same `*scope.ScopeInvalidError` /
  `*scope.KeyIDMalformedError` the old implementation returned; its
  `"<scope>/<owner>/<name>"` result is discarded, not reused for the CN.
- **Character set.** The result contains only `[a-z0-9-]` (the fixed `"ssh-"`
  prefix, the fixed scope word, and lowercase hex). That is colon-free,
  which the unified xkms key ID format requires — `types.KeyAttributes.ID()`
  (`pkg/types/types.go:1451`) and `pkg/keyprovider/pkcs8`'s
  `parseStorageKeyID` (`pkg/keyprovider/pkcs8/pkcs8.go:861`) split on `:`,
  so a `:` inside a CN shifts every field after it — and `/`-free, which the
  software and tpm2 backends require because they use the CN directly as a
  storage key (`pkg/storage.KeyPath`, `pkg/storage/namespace.go:24`;
  `attrsName`, `pkg/tpm2/store/blob.go:142`), where an
  embedded `/` would nest a path instead of naming one key.
- **Bounded length.** `maxBackendKeyIDLen = 255` (`generate.go:251`) matches
  `pkg/validation.ValidateKeyID`'s own limit on every other xkms key
  identifier (`pkg/validation/validation.go:134`) and stays inside
  `NAME_MAX` on the filesystems the software/tpm2 file-per-key storage is
  deployed on. An identity whose encoded CN would exceed it is refused with
  `*BackendKeyIDTooLongError{Length, Max}` (`errors.go:22`) rather than
  truncated — truncation could itself collide two identities the same way
  the bug being fixed did.

## Exported surface — `pkg/ssh/scope` (identifier and storage layout)

| Symbol | Contract |
|---|---|
| `Scope`, `Tenant`/`User`/`Service`, `Parse` (`scope.go`) | Aliases of `pkg/scope`. |
| `BuildKeyID` / `ParseKeyID` (`scope.go`) | The `"<scope>/<owner>/<name>"` identifier. Not a storage path. |
| `Feature` (`layout.go:23`) | `"ssh"`, the `pkg/scope` feature every SSH record is stored under. |
| `Kind`: `KindKeys`, `KindKnownHosts`, `KindAuthorizedKeys`; `Valid()` (`layout.go:27,42`) | The store a record belongs to; the segment after the scope's keyspace. |
| `(Kind).RecordPath(sc, owner, name) (string, error)` (`layout.go:66`) | `ssh/shared/<kind>/<name>`, `ssh/users/<owner>/<kind>/<name>`, `ssh/services/<owner>/<kind>/<name>`, via `scope.FeaturePrefix`. `owner`/`name` validated as `BuildKeyID` does (`*KeyIDMalformedError`); invalid scope `*ScopeInvalidError`; invalid kind `*KindInvalidError`; a traversal owner (`..`) `*scope.InvalidSegmentError` from `pkg/scope`. The owner is validated but not written for Tenant scope. |
| `ValidateFilter(sc, owner) error` (`layout.go:90`) | Validates a listing's filter: an empty scope lists every scope and ignores the owner; an empty owner lists every owner within the scope. An invalid scope is `*ScopeInvalidError`; an owner containing `/` is `*KeyIDMalformedError`. |

## Exported surface — `pkg/ssh/backend`

| Symbol | Contract |
|---|---|
| `Resolver` / `ResolverFunc` (`provider.go:36,44`) | `ResolveKeyProvider(ctx, backendID string) (types.KeyProvider, error)` — the daemon wires this to `s.xkmsService.LookupBackend`. |
| `Provider` (`provider.go:51`) | `New(resolver Resolver) (*Provider, error)`. `GenerateKey(ctx, backendID, keyID string, algo keys.Algorithm, rsaBits int) (crypto.Signer, error)`, `Signer(ctx, backendID, keyID string, algo keys.Algorithm) (crypto.Signer, error)`, `DeleteKey(ctx, backendID, keyID string, algo keys.Algorithm) error`. |
| `SupportedAlgorithms(storeType types.StoreType) []keys.Algorithm` | `algorithms.go:61`. TPM 2.0 → RSA + ECDSA P-256/384/521 only (no Ed25519 key object type in TPM 2.0 — cites `pkg/backend/tpm2/backend.go`'s `GenerateKey` switch and `pkg/tpm2/ecdsa.go`'s `CreateECDSA`). Every other recognized store type, and any unrecognized one, gets the full 5-algorithm set — this function does not special-case cloud backends; each backend's own `GenerateKey` is authoritative for what it actually accepts. Returns a defensive copy. |
| Typed errors (`errors.go`) | `NilInputError`, `BackendNotFoundError`, `UnsupportedAlgorithmError`, `GenerateError`, `SignerError`, `DeleteError`. |

## Exported surface — `pkg/ssh/known_hosts`

| Symbol | Contract |
|---|---|
| `Pin` (`pin.go:53`) | `Host`, `Fingerprint` (`SHA256:...`), `Algorithm`, `Scope`, `Owner`, `AddedAt`, `Source`, `PublicKey []byte` (SSH wire format; required — `Add` rejects a nil `PublicKey` with `*PublicKeyRequiredError`). `Source` constants: `SourceManual`, `SourceFirstContact`, `SourceImport` (prefix, full value typically `"imported:<origin>"`). |
| `Store` interface: `Add`/`Get`/`List`/`Remove` (`store.go:30`) | |
| `DAOStore` (`store.go:69`) | `NewDAOStore(daos *qrdbsdk.DAOFactory) (*DAOStore, error)`; `Partition(tenantID)` (`store.go:90`). Pins are `records.Entity` values in the `ssh` database at `{tenant}/` + `scope.KindKnownHosts.RecordPath` (`{tenant}/ssh/…/known_hosts/<host>`); a tenant-scoped pin held by another owner answers as `*NotFoundError`, and `Add` over it is `*DuplicateError`. |
| `Verify` | Compares the full public key, not the fingerprint field alone. |
| `Callback` | Builds an `ssh.HostKeyCallback` from `Verify`. |
| Typed errors (`errors.go`) | `NilInputError`, `NoPublicKeyError`, `NotFoundError`, `DuplicateError`, `MismatchError`, `RejectedError`, `InvalidHostError`, `PublicKeyRequiredError`, `InvalidFingerprintError`, `StorageError`, `SerializationError`. |

## Exported surface — `pkg/ssh/authorized`

| Symbol | Contract |
|---|---|
| `Entry{Key *keys.Key, Options []string, Comment string}` | `entry.go:34`. Models exactly one `authorized_keys` line. `Options` are preserved verbatim; this package does not validate option semantics. |
| `Record{Scope, Owner, Name, AddedAt, Entry *Entry}` | `record.go:38`. Store metadata + parsed `Entry`; `Entry` is never nil on a `Record` this package produces. |
| `Store` interface: `Add`/`Get`/`List`/`Remove` (`store.go:32`) | |
| `DAOStore` (`store.go:59`) | `NewDAOStore(daos *qrdbsdk.DAOFactory) (*DAOStore, error)`; `Partition(tenantID)` (`store.go:88`). Entries are `records.Entity` values in the `ssh` database at `{tenant}/` + `scope.KindAuthorizedKeys.RecordPath` (`{tenant}/ssh/…/authorized_keys/<name>`); a tenant-scoped entry held by another owner answers as `*NotFoundError`, and `Add` over it is `*DuplicateError`. |
| `ParseLine` / `Emit` | Parse an `authorized_keys`-format line into an `Entry`; render an `Entry` back to a line. |
| Typed errors (`errors.go`) | `NilInputError`, `MalformedLineError`, `NotFoundError`, `DuplicateError`, `InvalidNameError`, `StorageError`. |

## Exported surface — `pkg/ssh/tenancy` (the server-side SSH service)

| Symbol | Contract |
|---|---|
| `Options{DAOs, Resolver, Permissions}` / `New(opts) (sdkssh.Client, error)` | `client.go:78-144`. `DAOs` (`*qrdbsdk.DAOFactory` serving the `ssh` database) is required (`*NilInputError` otherwise); the datastore behind it is the caller's, so `Close` releases nothing. `Resolver` is optional and unscoped; the client narrows it per partition. `Permissions` answers `ssh:service`; nil closes the service scope. |
| Owner binding | `client.go:199-224,278-315`. Every caller may address `scope=tenant` only for its own tenant (`owner` naming it), `scope=user` only for `owner == identity.Subject`, and `scope=service` for any `owner` in its own tenant when it holds `ssh:service` (`PermissionService`, `client.go:104`) — the system tenant included; there is no platform caller (go-xkms#1406). A request with no identity owns nothing: it is refused as a missing asset, with `OwnerBindingError.Cause` a `*scope.UnauthenticatedError`. |
| Partition choice | `client.go:317-380`. Every caller: its own tenant's partition, always — `system/` for a system-tenant caller. A listing with no identity reads the empty partition. Every partition, the platform's included, is the tenant root `scope.TenantRoot(tenantID)` prefixed to each record's natural key — `{tenant}/`, and `system/` for the platform — via `sdkssh.Stores.Partition`. |
| Backend namespace | `client.go:382-399`, `keyprovider.go:33-105`. The platform partition keeps the unscoped resolver. A tenant partition's `KeyProvider` sets `KeyAttributes.TenantID` on every call, never mutating the caller's attributes; `ListKeys` returns only its tenant's keys; `Close` releases nothing (the provider is shared). A resolver that returns no provider is `*backend.BackendNotFoundError`. |
| Refusals | Reads, deletes, `Verify` and `Callback` on an address the caller does not own are served by the empty partition and wrapped in `*OwnerBindingError` (`client.go:401-425`). Writes (`Generate`, `Import`, known-hosts `Add`, authorized-keys `Add`) are answered with the empty partition's lookup of the same address and never touch a store or backend (`ops.go:38-63,142-147,161-173,251-263`). `Emit` addresses no asset and is not bound (`ops.go:323-325`). |
| Omitted owner | On a lookup by address or a signing request, an omitted `scope=user` owner is the caller's own subject (`ownerOf`, `client.go:260-273`). Writes, removals and an authorized-key `Get` need an explicit owner. |
| Listings | `ops.go:81-97,177-193,289-305`. The listing reads the caller's partition and drops every item the caller does not own; filters never widen it. |
| Sessions / console | `ops.go:354-387`: key and host-key pins must both be owned and in one partition. `client.go:161-172`: the console binds `(KeyScope, KeyOwner)`, which addresses both. |
| Typed errors (`errors.go`) | `NilInputError`; `CallerTenantError` (a tenant-scoped identity whose tenant fails `storage.ValidateTenantID`: an internal invariant failure); `OwnerBindingError{Op, Scope, Owner, CallerTenantID, CallerSubject, Cause, Err}` — `Cause` is the scope rule's reason, for diagnostics only; `Error()` is `Err.Error()` and `Unwrap()` is `Err`, the genuine-miss answer, so every transport's classifier maps it exactly as the miss; `EmptyPartitionError` (the empty partition answered a lookup — still a refusal, reported as internal). |

## Exported surface — `sdk/go/client/ssh` (the transport-agnostic client)

`Client` interface (`client.go:26`): `Keys() KeysClient`, `KnownHosts()
KnownHostsClient`, `AuthorizedKeys() AuthorizedKeysClient`, `Session()
SessionClient` (out of scope here — see `../ssh-agent-sessions/`),
`Console(...)` (embedded-only; out of scope here).

- `KeysClient` (`client.go:71`): `Generate`, `Import`, `Get`, `List`,
  `Delete`, `ExportPublic`, `Signer`.
- `KnownHostsClient` (`client.go:100`): `Add`, `List`, `Remove`, `Verify`,
  `Callback`.
- `AuthorizedKeysClient` (`client.go:117`): `Add`, `Get`, `List`, `Remove`,
  `Emit`, `Verify`.

`NewClientForServer(server, tlsCA, token)` dispatches to one of the embedded/
REST/gRPC/unix/QUIC/MCP implementations by URL scheme (see
architecture.md). `GenerateRequest.Backend` (`types.go:108-122`): empty
string generates a software key sealed in-process; a non-empty backend ID
generates the key on that crypto backend via `pkg/ssh/backend.Provider`, and
signing is delegated so a hardware-backed private key never leaves the
device.

`MigrateLegacyStores` (`stores.go:92`) is the exported entry to
`pkg/ssh/migrate`, below; `MigrateReport`, `MigrateRecordError` and
`MigrateRecordsFailedError` are aliases of that package's types, and
`ErrMigratePartitionedSource` is its `ErrPartitionedSource`.

## Exported surface — `pkg/ssh/migrate` (the pre-DAO migrator)

`Run(ctx, legacy storage.Backend, daos *qrdbsdk.DAOFactory) (Report,
error)` (`migrate.go:107`) moves every SSH record of the old sealed-KV layout
into the DAO catalogs:

| Old key | Imported by |
|---|---|
| `[{tenant}/]ssh/{shared\|users/<o>\|services/<o>}/keys/<name>` | `keys.DAOStore.ImportLegacy` (`pkg/ssh/keys/store.go:233`) |
| `[{tenant}/]ssh/.../known_hosts/<host>` | `known_hosts.DAOStore.ImportLegacy` (`pkg/ssh/known_hosts/store.go:184`) |
| `[{tenant}/]ssh/.../authorized_keys/<name>` | `authorized.DAOStore.ImportLegacy` (`pkg/ssh/authorized/store.go:172`) |
| `ssh/sessions/<id>` | `sessions.DAOStore.ImportLegacy` (`pkg/ssh/sessions/store.go:166`) |
| `ssh/profiles/<id>.json` | `profile.DAOStore.ImportLegacy` (`pkg/ssh/profile/store.go:429`) |
| `ssh/profiles/__folders__/<path>` | `profile.DAOStore.ImportLegacyFolder` (`pkg/ssh/profile/store.go:456`) |

`legacy` must be the unpartitioned backend. Any `*storage.PrefixBackend` is
refused with `ErrPartitionedSource` (`migrate.go:61`) before anything is
listed. `RunNamespace(ctx, root, daos)` (`migrate.go:119`) is `Run` for a
store written through the `ssh/` namespace view; it takes the backend under
that view.

The three scoped stores import through `records.Table.Import`
(`pkg/ssh/records/legacy.go:47`) into the partition of the old key's tenant
prefix (none is the system tenant). It decodes the old JSON's `scope`,
`owner` and `name`/`host`, refuses a record whose own path differs from its
key (`*records.LegacyPathError`), runs the store's validation
(`*records.LegacyRecordError` on failure) and never overwrites a record: one
the same owner already holds is kept as the newer data, and one another owner
holds is `*records.LegacyOwnerConflictError`. Sessions and profiles
keep their IDs and wrap failures in `sessions.ErrLegacyRecord` /
`profile.ErrLegacyRecord`.

Invariants:

- **Delete after import.** Each record is read, imported, wiped from memory
  (`secure.Wipe`) and only then deleted from `legacy`. A failure at any step
  leaves the old key in place.
- **Idempotent.** A migrated key is gone from `legacy`, so a second run
  migrates nothing: its `Report` has `Migrated` and `Failed` at zero and
  `Skipped` unchanged. A record imported but not deleted (a `delete` failure)
  keeps its catalog copy on the next run, which then deletes the old key
  (`TestRunRetriesAfterFailedDelete`).
- **Counts.** `Report{Migrated, Skipped, Failed}`. Skipped: tenant-prefixed
  sessions and profiles, and `ssh/` keys matching no layout. Keys outside
  `ssh/` are not counted.
- **Errors** (`errors.go`): `NilInputError{Field}`, `OpenError{Store, Err}`,
  `ListError{Err}`, `RecordError{Path, Op, Err}` (`Op` is `read`, `import`
  or `delete`) and `RecordsFailedError{Errs}`, whose `Unwrap() []error` lets
  `errors.As` reach each `*RecordError`. Other records still migrate when one
  fails. A done `ctx` stops the run and returns `ctx.Err()`.

## Daemon wiring (`pkg/server/server.go`)

`ensureSSHClient()` (`server.go:690-709`, `sync.Once`-guarded) is the only
place an `sdkssh.Client` is constructed for `xkmsd`. It:

1. Returns `nil` immediately if `s.xkmsService == nil` — every REST/gRPC/MCP
   SSH route is `Enabled: hasSSH` (`s.sshHandlers != nil`), so the whole
   feature is not served when there is no `XKMSService`.
2. Opens the `ssh` database on the server's go-qrdb datastore and takes its
   DAO factory (`s.daoFactory(sshrecords.DatabaseName)`).
3. Calls `compose.BuildSSHClient(daos, s.xkmsService.LookupBackend,
   s.xkmsService)`, which builds the unscoped `sshbackend.ResolverFunc` and
   constructs `tenancy.New(tenancy.Options{DAOs, Resolver, Permissions})`;
   the result is stored as `s.sshClient`.

Every transport's SSH handlers hold a reference to this one client; none
constructs its own, and none performs its own owner check.

## REST/gRPC/MCP handler files (thin, transport-only)

`pkg/api/rest/handlers_ssh.go` (`SSHHandlers`), `pkg/api/grpc/service_ssh.go`
(`Service`), `pkg/api/mcp/handlers_ssh.go` (`Server`) each decode a
transport-specific request into the corresponding `sdkssh` request struct
and call the matching `s.sshClient`/`h.client` method. None re-implements
key generation, storage, verification, or owner binding logic — see architecture.md for
the one exception (gRPC's client-side `Verify`/`Emit`), which lives in the
SDK client, not the server handler.

### Error mapping, shared across transports

One table, `classify` (`sdk/go/client/ssh/rest_status_dispatch.go:59`), sorts
store errors into classes, and each transport maps the class:
`HTTPStatusForError` (`rest_status.go:54`, via `httpStatusDispatch`
`rest_status_dispatch.go:130`), `GRPCCodeForError` (`grpc_status.go:43`) and
`JSONRPCCodeForError` (`mcp_status.go:64`).

| Store error | REST | gRPC | MCP JSON-RPC |
|---|---|---|---|
| `*keys.KeyNotFoundError`, `*known_hosts.NotFoundError`, `*authorized.NotFoundError` | 404 | `NotFound` | -32001 |
| `*known_hosts.DuplicateError`, `*authorized.DuplicateError`, `*keys.OwnerConflictError` | 409 | `AlreadyExists` | -32005 |
| `*known_hosts.MismatchError` (presented host key does not match the pin) | 409 | `FailedPrecondition` | -32006 |
| validation errors (`isBadRequest`) | 400 | `InvalidArgument` | -32602 |
| `*NotImplementedError` | 501 | `Unimplemented` | -32601 |
| anything else | 500 | `Internal` | -32603 |

The JSON-RPC codes are constants in `mcp_status.go:37-56`. gRPC alone maps
`*BackendUnavailableError` to `FailedPrecondition` before classifying
(`grpc_status.go:48-51`). The gRPC service never echoes an unclassified
error: it answers the fixed message `"ssh: internal error"`
(`pkg/api/grpc/service_ssh.go:375`).

## Testing

- Backend CN injectivity (go-xkms#1238): `pkg/ssh/keys/backend_keyid_test.go`
  covers a property test over adversarial
  owner/name fragments, a native Go fuzz target
  (`FuzzBackendKeyID_Injective`), the backend character-set/length
  constraints, and the `*BackendKeyIDTooLongError` refusal.
  `pkg/ssh/tenancy/client_test.go`'s `TestBackendKeys_DistinctAddressesDoNotCollide`
  is the end-to-end regression: it generates, signs and `Get`s both
  addresses through the real software backend.
- Owner binding (go-xkms#1230): `pkg/ssh/tenancy/client_test.go` and
  `keyprovider_test.go` cover every operation across the owner matrix, the
  partition rules, the system tenant's confinement and the refusal of a
  missing identity (go-xkms#1406), the per-tenant backend namespace and the
  refusal errors. Each transport repeats the attack matrix end to end —
  `pkg/api/rest/handlers_ssh_crosstenant_test.go`,
  `pkg/api/grpc/service_ssh_crosstenant_test.go`,
  `pkg/api/mcp/handlers_ssh_crosstenant_test.go`: tenant A's alice against
  tenant B's assets, against bob's, and against the same-subject alice of
  tenant B. Every read must equal the genuine-miss response byte for byte and
  leave the asset in place; no listing may show it; no write may land.
  `pkg/api/rest/server_ssh_authz_test.go` pins each REST route's permission.
- Storage layout: `pkg/ssh/scope/layout_test.go` pins `RecordPath` for every
  scope and kind, its validation errors and `ValidateFilter`. Each store's
  `store_layout_test.go` (`pkg/ssh/keys`, `pkg/ssh/known_hosts`,
  `pkg/ssh/authorized`) runs over an in-process go-qrdb DAO factory and asserts the natural key a write lands at, that a
  tenant-scoped record held by another owner answers as missing, survives a
  delete, refuses an overwrite and is filtered from that owner's listing, and
  that a listing never picks up another kind's record under the same scope and
  owner. `pkg/ssh/tenancy/layout_test.go` pins the full
  `{tenant}/ssh/...` keys through the server-side service, the platform's
  under `system/`, and that equal subjects in two tenants never share one.
- Unit: `go test ./pkg/ssh/...`. Also
  `go test -tags codec_json ./pkg/gui/services/ -run SSH` in go-xkey and the SDK +
  gRPC-service SSH test files (`sdk/go/client/ssh/*_test.go`,
  `pkg/api/grpc/service_ssh_test.go`, `pkg/api/rest/handlers_ssh_test.go`,
  `pkg/api/mcp/handlers_ssh_test.go`).
- Integration (devcontainer only, per this repo's testing rules):
  `make integration-test-ssh-backends` runs `./test/integration/sshbackend/...`
  with the `tpm_simulator pkcs11 awskms gcpkms azurekv` tags against a Floci
  AWS KMS emulator (`Makefile:5698`), confirming generate → derive
  public key → sign → verify per backend.
