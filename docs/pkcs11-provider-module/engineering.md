# PKCS#11 Provider Module — Engineering Contract

> **Status: NORMATIVE** · Feature: `pkcs11-provider-module` · Repo: `go-xkms` · Last verified: 2026-12-27

## Build

```
make build-pkcs11-module        # build/lib/libxkms_pkcs11.so
make build-pkcs11-module-fips   # build/lib/libxkms_pkcs11_fips.so
```

Both targets pass the root build's tag set (`TAG_FLAGS`), so the `WITH_*`
toggles choose the backends: `WITH_TPM2=1` (the default) compiles in
`pkg/pkcs11/module/backend_tpm2.go`, which a plain `go build` with no `-tags`
silently leaves out. `GOFIPS140` is honoured by the build. The artifact is
a Cryptoki `.so`; there is no separate binary.

## Exported surface

The exported surface is **the Cryptoki C ABI**, not a Go API:

| File | Contents |
|---|---|
| `cmd/pkcs11-module/exports.go` | 92 `C_*` functions — the PKCS#11 v3.0 set |
| `cmd/pkcs11-module/exports_v32.go` | 12 `C_*` functions — the v3.2 additions |
| `cmd/pkcs11-module/function_list.go` | the dispatch table returned by `C_GetFunctionList` |
| `cmd/pkcs11-module/mechparam.go` | mechanism-parameter marshalling across the CGO boundary |
| `cmd/pkcs11-module/offline.go` | offline-mode wiring and its environment contract |
| `cmd/pkcs11-module/include/` | headers |

Go-side logic is `pkg/pkcs11/module` (sessions, objects, mechanisms, crypto,
errors), `pkg/pkcs11/localseal` (offline at-rest), `pkg/pkcs11/manager` (token
management), and `pkg/pkcs11state.Store` for the remote state plane.

### `pkg/pkcs11state`

| Name | Contract |
|---|---|
| `NewStore(daos *qrdbsdk.DAOFactory) (*Store, error)` | `daos` must serve `DatabaseName` (`"pkcs11state"`); over xkmsd's embedded node the datastore runs every DAO call as the service principal (`datastore.WithCallContext`) |
| `Put`, `PutIfAbsent`, `CompareAndSwap`, `CompareAndDelete`, `Get`, `Delete`, `List` | each takes `(ctx, tenantID, token, key, ...)`; the guarded three follow `storage.CompareAndSwapper` / `CompareAndDeleter`: an absent record refuses, a nil `expected` matches only a stored empty value |
| `Record{ID, Name, Scope, Key, Value}` | the `pkcs11_state_records` entity; `Name` is `<tenant>/<token>/<key>` |
| `ErrNilDAOFactory` | `NewStore` without a factory |
| `StoreError{Op, Key, Err}` | any store failure; `Op` is `open`, `put`, `put-if-absent`, `compare-and-swap`, `compare-and-delete`, `get`, `delete` or `list`. A failed guarded write's outcome is unknown, so it is never reported as a refusal |

### Go surface for CGO-free callers

| Name | Contract |
|---|---|
| `ProvisionECKeyPair(ctx, ProvisionConfig, KeyPairRequest) (*ProvisionedKeyPair, error)` | create a P-256 or P-384 key pair with the requested `CKA_LABEL`/`CKA_ID` on the token; initializes an uninitialized token with `SOPIN` and sets the user PIN; idempotent |
| `ProvisionConfig{Client, Storage, Backend, Timeout}` | the key service transport, the token store, the backend that holds the key |
| `KeyPairRequest{Label, ID, Curve, UserPIN, SOPIN, TokenLabel}` | the key to create |
| `ProvisionedKeyPair{Label, ID, KeyID, Backend, Curve, PublicKey, Created}` | `KeyID` is what a sign request names; `Created` is false for an existing identical key |
| `NewRemoteStorage(client PKCS11StateClient, tenantID, token)` | the token store a remote-mode module reads |
| `ProvisionError{Step, Err}` | the Cryptoki step that failed |

Idempotency: the same label, id and curve returns the existing key with
`Created` false. A different key under either the label or the id, or the same
pair on another curve, is `ErrProvisionKeyConflict` and nothing is created.
Other sentinels: `ErrProvisionClientRequired`, `ErrProvisionStorageRequired`,
`ErrProvisionLabelRequired`, `ErrProvisionIDRequired`,
`ErrProvisionCurveUnsupported`, `ErrProvisionUserPINRequired`,
`ErrProvisionSOPINRequired`, `ErrProvisionECPoint`. A wrong PIN surfaces as the
module's `ErrPINIncorrect` under `ProvisionError{Step: "C_Login(CKU_USER)"}`.
The same names are re-exported by `sdk/go/signserver`.

### `pkg/pkcs11/manager`

Loads third-party Cryptoki libraries and manages their tokens for the CLI and
GUI. The real implementation is build-tagged `pkcs11`
(`manager_pkcs11.go:1`); without the tag every call returns
`ErrPKCS11Disabled` (`errors.go:21`, `manager_stub.go`).

| Name | Contract |
|---|---|
| `New(opts ...Option) Manager` (`manager_pkcs11.go:55`), `WithLogger` (`manager.go:265`) | constructor |
| `Manager` (`manager.go:48-97`) | `IsAvailable`, `RegisterModule(path, name) (id, error)`, `UnregisterModule`, `RefreshSlots` (hot-plug), `GetModule`, `ListModules`, `ListTokens`, `InitializeToken(id, slot, label, soPin, userPin)` (`C_InitToken` + `C_InitPIN`), `TestLogin`, `Connect(id, slot, userPin, soPin) (Backend, error)`, `Disconnect`, `GetConnection`, `ListConnections`, `Close` |
| `ProbeModulePaths`, `ProbeModulesWithNames` (`probe.go:85`, `:103`) | find installed Cryptoki libraries |
| `DeriveModuleID` (`probe.go:192`), `DetectDevice` (`detect.go:62`) | stable module ID; device type, `IsHardwareBacked` (`:150`) |

## Configuration — environment and an optional file

Cryptoki consumers cannot pass configuration, so the module reads it itself.
Constants are in `pkg/pkcs11/module/config.go` (environment names at `:55-74`)
and `cmd/pkcs11-module/offline.go`.

- **Remote mode** — `C_Initialize` (`cmd/pkcs11-module/exports.go:281`) calls
  `Module.Initialize(nil)`, which runs `Load()` (`module.go:560`) →
  `LoadWithPath(DefaultConfigPath)` (`config.go:985-1018`). That reads the INI
  file `/etc/xkms/pkcs11.conf` (`config.go:42`) **if it exists**; one that
  cannot be looked up is an error, not a reason to use the defaults
  (`LoadFromFile`, `:884`), then applies the environment over it
  (`applyEnvOverrides`, `:1021` — **the environment wins**), fills defaults and
  validates. Any failure answers `CKR_GENERAL_ERROR` (`module.go:562`,
  `:572`). A server the module cannot reach, one whose barrier is sealed, or a
  token storage that does not open answers `CKR_DEVICE_ERROR` (`:589`,
  `:602`). So does a token record that cannot be read (`:633`).
  Cryptoki has no room for the reason, so `Module.Initialize` writes the step
  that failed and its cause to standard error as
  `pkcs11: cannot initialize the module` (`failInit`, `:254`), without the user
  information, query or fragment of the target, a `unix://` one included; a
  target that is itself a file path is shown as it is (`safeTarget`,
  `config.go:311`). An error text that may repeat a hidden part in another
  spelling is not shown; only a cause that is the same for every target is. The
  same holds for a target or a text longer than 4096 bytes and for one that is
  percent-encoded more than eight times (`hideTarget`, `config.go:361`). Of a
  URL the transport dialed, only the configured address and the health check's
  path are shown, because a redirect chooses any other path.
  The line is written after the lock is released, so a log handler may call the
  module, `C_Initialize` included. A caller with a lock of its own releases it
  first: `InitializeUnlogged` (`module.go:517`) hands it the line to write. A
  refused `Initialize` closes and drops the client and the token storage it made,
  whatever refused it, a panic in its last step included (`releaseRefusedInit`,
  `:697`), and the next one reads the file and the environment again, unless the
  caller passed a configuration to `Initialize` or `WithConfig`. A configuration
  that has initialized the module stays over `C_Finalize`. What `WithClient` or
  `WithStorage` handed in stays open.
  `C_Initialize` logs the
  same line for arguments it refuses, for a process it cannot harden and for a
  recovered panic (`refuseInitialize`, `exports.go:63`), and offline mode for a
  module it cannot build (`offline.go:157`). The text of a panic is shown only
  for an error type the Go runtime declares (`panicCause`, `exports.go:82`).
  When the log handler itself panics, `C_Initialize` answers
  `CKR_FUNCTION_FAILED` without a line (`exports.go:218`).
- **Offline mode** reads the environment only (`LoadFromEnv`, `offline.go:181`,
  `config.go:783`).

The file is refused unless its mode grants nothing to group or other
(`checkConfigFilePermissions`, `config.go:859-871`, `ErrConfigFilePermissions`),
and an unknown key is an error.
Its keys (`config.go:938-979`) mirror the remote-mode variables below:
`target`, `tls_enabled`, `tls_cert`, `tls_key`, `tls_ca`,
`allow_insecure_transport`, `timeout`, `default_backend`, `auto_init_token`,
`so_pin`, `user_pin`, `token_label`, `storage_type`, `storage_path`,
`piv_backends`. `TenantID` (`config.go:166`) is settable from Go only.

Defaults: target `unix:///var/run/xkms/xkms.sock` (`config.go:48`), timeout 30s
(`:45`), backend `software` (`:51`).

A `unix://` target dials with the same transport options as a network target
(`createUnixClient`, `module.go:1160-1162`). xkmsd's socket is the embedded
qrdb node's TLS listener and refuses anonymous callers, so reaching it takes
`tls_enabled` with `tls_cert`/`tls_key`/`tls_ca`; only the sign server's
socket is plaintext.

`Validate` (`config.go:211`) refuses: a nil config (`ErrNilConfig`, `:212`), an
empty target (`ErrEmptyTarget`, `:216`), a non-`unix://` target without TLS
unless insecure transport is allowed (`ErrInsecureRemoteTarget`, `:236`;
`isLocalTarget`, `:260-262`), a negative timeout (`ErrInvalidTimeout`,
`:241`; 0 becomes the default), inconsistent storage settings (`:670-684`), incomplete TLS material
(`:693-713`), and an MCP target (`ErrMCPTargetNotSupported`, `:756`).

### Mode selection

| Variable | Values | Default |
|---|---|---|
| `XKMS_PKCS11_MODE` | `local` / `offline` → offline mode; **anything else, including unset → remote** | remote |
| `XKMS_PKCS11_LOCAL_KEYDIR` | offline key material location | `<StoragePath>/keys`, else `~/.xkms/pkcs11/keys`, else `xkms-pkcs11-keys` in the temporary directory (`localKeyDir`, `offline.go:93`) |
| `XKMS_PKCS11_SEAL_STRATEGY` | `passphrase` \| `none` | **`passphrase`** |

`XKMS_PKCS11_SEAL_STRATEGY=passphrase` keys offline key material under the user
PIN via go-qrdb's barrier. `none` stores it in **cleartext**, matching SoftHSM's
unencrypted default — development and test only. `offlineSealStrategy()`
defaults to `passphrase`: only the exact string `none` (case-insensitive,
trimmed) opts out.

The offline root key path is `pkcs11/token/root-key`.

The embedded service serves one backend, `software` (`NewEmbeddedService`,
`sdk/go/embedded.go:83`), so offline mode leaves `XKMS_PKCS11_DEFAULT_BACKEND`
at its default. Offline mode turns `memory` storage into `file` storage, with
the token and object state in a `state` directory beside the key directory
unless `XKMS_PKCS11_STORAGE_PATH` is set (`offline.go:183-193`). Its key-use
audit trail is an in-process ring of 1024 events that ends with the process
(`offline.go:123`).

### Offline module lifecycle

`C_Initialize` in offline mode goes through `initializeOffline()`, which holds
one lock while it decides, builds, installs and initializes. It builds the
embedded service and a module wired to it when no global module is installed,
and **rebuilds** it when the installed module is the one the library built and
has been finalized: `C_Finalize` closes and drops the embedded client and the
object store, so that module cannot come back up on its own. PKCS#11 v3.2 §5.4
allows initializing again after `C_Finalize`, and `p11-kit server` always does
it (a probe initialize and finalize, then the RPC client's initialize). A global
module a Go caller installed (xkey) is never replaced; it is initialized as it
is. The token itself lives in the key and state directories, so a rebuilt module
sees the same token, PINs and keys.

### Remote mode and token identity

| Variable | Purpose |
|---|---|
| `XKMS_PKCS11_TARGET` | the xkmsd endpoint |
| `XKMS_PKCS11_TLS_ENABLED` | enable TLS |
| `XKMS_PKCS11_TLS_CERT` / `_TLS_KEY` / `_TLS_CA` | client mTLS material |
| `XKMS_PKCS11_TIMEOUT` | operation timeout; a value that does not parse is ignored here and is an error in the file |
| `XKMS_PKCS11_ALLOW_INSECURE_TRANSPORT` | **defaults off**; enabling sends token operations unauthenticated |
| `XKMS_PKCS11_DEFAULT_BACKEND` | which keystore backend the token's keys use |
| `XKMS_PKCS11_SO_PIN` / `XKMS_PKCS11_USER_PIN` | PINs — no prompt is possible in this context |
| `XKMS_PKCS11_TOKEN_LABEL` | token label presented to consumers |
| `XKMS_PKCS11_AUTO_INIT_TOKEN` | at `C_Initialize`, initialize a token that is not initialized yet. Needs the SO PIN; the label defaults to `XKMSToken`. A failure is logged and does not fail `C_Initialize` (`module.go:652-659`) |
| `XKMS_PKCS11_STORAGE_TYPE` / `_STORAGE_PATH` | state storage: `memory` (the default), `file` (needs the path) or `remote` (needs the token label) |
| `XKMS_PKCS11_PIV_BACKENDS` | PIV backends exposed through the token; see [PIV objects](#piv-objects) |
| `XKMS_PKCS11_ALLOW_WEAK_HASH_SIGNING` | `true`/`1`/`yes`/`on` keeps `CKF_SIGN` on `CKM_SHA1_RSA_PKCS` and `CKM_ECDSA_SHA1`; otherwise they advertise verify only (`mechanism.go:2386-2407`). Both modes |

**Backend names are not checked against the build:** the configuration check
refuses only a blank name in `XKMS_PKCS11_DEFAULT_BACKEND` or
`XKMS_PKCS11_PIV_BACKENDS` (`validateBackends`, `config.go:642`,
`ErrEmptyBackendName`). It does not look at the build tags of this module: in
remote mode the xkms daemon decides which backends it serves, and its refusal
names the backend.

## Invariants

- **`C_Initialize` fails closed.** An unreachable target, a blank backend
  name, unusable storage, or a stored PIN verifier that cannot be read all fail
  it. A backend name the daemon does not serve is refused by the daemon when it
  is used, not here. A consumer whose `C_Initialize` succeeded has a working
  token.
  Loading PIV objects is the one best-effort step (see [PIV objects](#piv-objects)).
- **The module never builds its own sealer.** Offline at-rest protection uses
  go-qrdb's barrier (`offline.go`). A local sealer would be a second,
  unreviewed barrier.
- **The secure seal strategy is the default.** `passphrase` unless explicitly
  set to `none`.
- **`CKR_FUNCTION_NOT_SUPPORTED` is a contract, not a failure.**
  `crypto.go:3518` states the intent: the caller must be able to distinguish
  "this token will never do that" from "that operation failed". Do not collapse
  it into a generic error.
- **Remote token state is CAS-guarded.** `PKCS11StateCAS` and
  `PKCS11StatePutIfAbsent` exist so concurrent sessions cannot clobber token
  state. Use them; a plain `Put` in a concurrent path is a defect.
- **A guarded create is released by a guarded delete.** `PKCS11StateCAD`
  removes a record only if it still holds the value the caller observed, and
  the server evaluates the guard; the remote backend therefore claims
  `storage.CompareAndDeleter` and never emulates the guard with a local lock,
  which would guard nothing across the hosts sharing one token. An absent key
  or a different value is a refusal (`deleted=false`, no error); an error means
  the outcome is unknown, and a caller must not read it as a refusal.
- **Remote state is namespaced by the authenticated tenant.** The service
  derives the tenant (`pkcs11StateScope`, `pkg/xkms/servicer_pkcs11state.go:92`).
  A request's `tenant_id` may be empty or the caller's own tenant. Anything else
  fails with `ErrPKCS11StateTenantMismatch`. Token labels must not contain `/`
  (`ErrPKCS11StateTokenSeparator`). Never add a transport path that passes a
  request tenant to `pkcs11state.Store`. The store has no isolation of its own
  (`pkg/pkcs11state/store.go:14-24`).
- **Session and object handles are per-process.** They are not portable across
  processes even in remote mode, where the *state* is shared but the handles are
  not.
- **The PIN budget is shared by every process on the token.** An attempt is
  charged to the durable counter before its PIN is checked, and a store
  failure refuses the login; see [PIN lockout](#pin-lockout).
- **Concurrency.** Cryptoki permits concurrent sessions; the module serialises
  where the backend requires it and relies on CAS for shared state.
- **A named curve is never substituted.** Where a template carries
  `CKA_EC_PARAMS`, `C_GenerateKeyPair` and `C_UnwrapKey` both resolve it through
  `extractCurveFromParams` and both answer a value the module does not
  recognise with `CKR_CURVE_NOT_SUPPORTED`. Producing a key on a different
  curve than the caller named is a dropped parameter, not a default. An
  **absent** `CKA_EC_PARAMS` is not an error on the unwrap path: v3.2 Table 13
  footnote 6 says an EC private key's must not be specified there, so the
  service's own default stands for a caller that sends none.

## Error semantics

`pkg/pkcs11/module/errors.go` maps Go errors to `CK_RV` values and back:
`NewPKCS11ErrorWithMessage(rv, msg)`, `NewPKCS11ErrorFull(...)`,
`backendCKRV(err, fallback)`. Every `CKR_*` constant has a string form and a Go
sentinel — `CKR_FUNCTION_NOT_SUPPORTED` (`0x00000054`) ↔ `ErrFunctionNotSupported`.

**Fail-closed paths:** `C_Initialize` with an unreachable target, or in a process
that cannot be hardened (`cmd/pkcs11-module/harden.go:35`, `CKR_GENERAL_ERROR`;
hardening runs once, and every refused call logs its error);
any operation before `C_Login` where the mechanism requires it; a CAS conflict
on token state; an unusable offline key directory.

**`GODEBUG=fips140=only` and authenticated wrapping:** Go's `crypto/cipher`
refuses arbitrary-IV GCM in the only mode (not under `fips140=on`, where it
works), and every parameter form of `C_WrapKeyAuthenticated` /
`C_UnwrapKeyAuthenticated` supplies an IV — the token-generated form included.
The three verbs (wrap, size query, unwrap) refuse at the mechanism check with
`CKR_MECHANISM_INVALID` before any handle is resolved, instead of surfacing the
runtime refusal from inside the wrap as `CKR_FUNCTION_FAILED` (#292). The gate
is `aead.ArbitraryIVGCMUsable`, a cached runtime probe rather than a FIPS
predicate, because `fips140.Enabled()` is true under both modes and no exported
predicate names the only mode. `CKM_AES_GCM` stays in `C_GetMechanismList`: its
`C_Encrypt` / `C_Decrypt` / `C_WrapKey` surface performs GCM in the service
process, whose own FIPS posture governs it.

## Persistence

- **Remote mode with `storage_type = remote`** — token and object state through
  `pkg/pkcs11state.Store` over
  the `PKCS11State*` RPCs: one `pkcs11_state_records` DAO entity per record in
  the `pkcs11state` go-qrdb database, named `<tenant>/<token>/<key>`, with the
  system scope under `system/<token>/`. xkmsd opens the database and writes it
  as the embedded node's service principal.
- **Offline mode** — key material under `XKMS_PKCS11_LOCAL_KEYDIR`, protected by
  `pkg/pkcs11/localseal` per `XKMS_PKCS11_SEAL_STRATEGY`, rooted at
  `pkcs11/token/root-key`.

Handles are ephemeral; state is durable. A restart re-derives handles from state.

### CKM_ECDSA and caller-supplied digests

CKM_ECDSA signs a digest the caller built, so the module sends the digest under
hash `"NONE"`. Since Go 1.27, `ecdsa.PrivateKey.Sign` refuses
`crypto.Hash(0)`, and a TPM or PKCS#11 signer derives its scheme from the hash.
The service therefore names the SHA-2 function the digest length implies: 28,
32, 48 or 64 bytes map to SHA-224, SHA-256, SHA-384 or SHA-512. Any other
length, including SHA-1's 20, is refused with `ErrInvalidHashFunction`.

### Confirmed mechanisms and lookup

The sequence an IKE daemon (strongSwan's pkcs11 plugin) issues is verified
through the C ABI against a remote-mode token served by
[`../sign-server/`](../sign-server/engineering.md), and in Go by the
`pkg/signserver` tests: `C_GetFunctionList`, `C_Initialize` with
`CKF_OS_LOCKING_OK`, `C_GetSlotList`, `C_OpenSession`, `C_Login(CKU_USER)`,
`C_FindObjects` by `CKA_CLASS`+`CKA_LABEL` and by `CKA_CLASS`+`CKA_ID` (both
naming the same object), `C_SignInit(CKM_ECDSA)`, then `C_Sign` with a length
query and the real call. The signature is raw `r || s`: 64 bytes on P-256, 96 on
P-384, and it verifies under OpenSSL.

## PIN lockout

The PIN budget belongs to the token, not to the process: every process that
opens the same token shares one counter per PIN (`MaxPINAttempts`,
3, `pkg/pkcs11/module/session.go:1205`) under the dedicated keys
`pkcs11/counters/token/<slot>/failed_{user,so}` (`storage.go:220`).

- **An attempt is spent before it is checked** (#1144).
  `finishPINVerification` (`session.go:1169`) charges the attempt through the
  `AttemptLedger` (`session.go:733`) and runs the PIN key derivation only if
  the ledger admits it. A wrong PIN leaves the attempt spent; a correct one is
  refunded. The ledger's answer is the only thing that admits a derivation,
  so a process whose cached count is stale cannot verify a PIN, or clear a
  lock, once the shared counter is exhausted.
- **The spend is a guarded write.** `ModuleStorage.SpendFailedAttempt`
  (`storage.go:270`) increments only while the counter is below the limit, and
  writes nothing once it is not. It runs through `updateViaCAS`
  (`storage.go:333`): `PutIfAbsent` creates the key, and `CompareAndSwap`
  retries against the value the failed swap observed. Remote tokens reach the
  server's compare-and-swap through `PKCS11StateCAS` (`storage_remote.go:148`,
  `pkg/pkcs11state/store.go:133`), so the guard holds across hosts.
- **A local file token's guard holds across processes, not only goroutines**
  (#1157). `StorageTypeFile` opens `pkg/storage/file.FileStorage`, whose
  `Put`, `Delete`, `PutIfAbsent`, `CompareAndSwap` and `CompareAndDelete` each
  hold an advisory `flock` on the token directory itself
  (`pkg/storage/file/lock.go`) for the whole guarded read-compare-write, as
  does opening the store.
  Before this, the wrapped engine's atomicity (`pkg/storage/engine.go`'s
  `engineBackend`, still the in-process guarantee this lock is layered over)
  was a process-local mutex: two module instances pointed at the same file
  token directory could interleave their `SpendFailedAttempt` read and write
  and both succeed, undercounting the shared budget. See
  [`../datastore/engineering.md`](../datastore/engineering.md)
  for the lock's design.
- **A refund never erases someone else's failure.**
  `RefundFailedAttempt` (`storage.go:283`) applies `refundedCount`
  (`session.go:1352`). If nothing touched the counter since the spend, it resets
  to zero, because a success ends the run of consecutive failures. If later
  attempts were charged, only this attempt's own charge is returned. If the
  counter was reset underneath, nothing is returned.
- **The ledger fails closed.** An error from the spend or the refund answers
  `CKR_DEVICE_ERROR` and grants nothing. The cause is recorded through
  `LastStorageError` by `tokenAttemptLedger` (`module.go:325`). `C_InitToken`, `C_InitPIN` and
  `C_SetPIN` answer `CKR_DEVICE_ERROR` when the counter reset they perform does
  not reach the store (`ResetPINAttempts`, `session.go:1367`).
- **The in-memory counters are a cache.** With a store configured they only
  feed the `CKF_*_PIN_*` flags in `CK_TOKEN_INFO` (`PINAttemptStatus`,
  `session.go:1452`). Those flags show the last value this process saw. A
  module with no store (`ModuleStorage.Durable` false) keeps the budget in
  memory, with the same spend-first rule.
- **Limits.** A correct PIN that succeeds while other processes are mid-guess
  can reset their in-flight charges. That is the normal "a success resets the
  budget" rule, applied during a race.

## Interfaces and v3.2 status

`C_GetInterface` (`exports.go:374-436`) accepts only the name `"PKCS 11"`
(`:404`) and refuses any non-zero flags, `CKF_INTERFACE_FORK_SAFE` included
(`:392`). A NULL name or version returns v3.2; version 2 returns the v2.40
list, 3.0 the 3.0 list, 3.2 the 3.2 list; anything else is
`CKR_ARGUMENTS_BAD`. The v3.2 functions are only in `functionList32`
(`function_list.go:343`; `C_EncapsulateKey` at `:444`).

Implemented v3.2 surfaces:

| Surface | Where |
|---|---|
| KEM — `C_EncapsulateKey` / `C_DecapsulateKey` | `module_kem.go`, `module_kem_quantum.go` |
| Authenticated wrapping | `module_authwrap.go:531` (wrap), `:933` (unwrap) |
| Signature-first verification — `C_VerifySignature*` | `module_verifysig.go:50`, `:152`, `:207`, `:255` |
| `C_GetSessionValidationFlags` | `module_validation.go:59-84` |

Authenticated wrap refuses a wrapping key whose value is shorter than the
target key's with `CKR_WRAPPING_KEY_SIZE_RANGE`
(`requireWrappingKeyStrength`, `module_authwrap.go:111`); the wrap
(`:679`) and its size query (`:860`) apply it, unwrap and plain `C_WrapKey`
do not.

Only these answer `CKR_FUNCTION_NOT_SUPPORTED`: the asynchronous functions
(`module_async.go:79`, `:115`, `:152`) and
`C_WaitForSlotEvent` without `CKF_DONT_BLOCK` (`exports.go:2140-2147`). The
message-based signature-first verification functions
(`C_MessageVerifySignatureInit` and its siblings) do not exist; ordinary message
verification does (`module.go:5579-5782`). Changes from v3.0:
[`../references/pkcs11-v3.0-to-v3.2-changes.md`](../references/pkcs11-v3.0-to-v3.2-changes.md).

## Mechanisms

Three registries describe every mechanism: `mechanismRegistry`
(`mechanism.go:1363`, 48 entries), `v32MechanismRegistry`
(`mechanism_v32.go:272`, 34, merged at `:687`) and
`quantumMechanismRegistry` (`mechanism_quantum.go:197`, 15, merged at
`:374`). 46 of the 97 are advertised. The descriptor at each cited line is
the authority for flags and key sizes.

`C_GetMechanismList` / `C_GetMechanismInfo` read `defaultMechanismInfo`
(`token.go:1096-1124`): unadvertised entries are skipped, non-FIPS entries are
skipped when FIPS mode is on (`:1105`), and key sizes and flags come from
`effectiveKeySizeRange` (`mechanism.go:2495`) and
`effectiveMechanismFlags` (`:2402`).

| Family | Advertised (`mechanism.go` line) |
|---|---|
| RSA | `CKM_RSA_PKCS_KEY_PAIR_GEN` 1371, `CKM_RSA_PKCS` 1382, `CKM_RSA_PKCS_OAEP` 1435, `CKM_RSA_PKCS_PSS` 1448, `CKM_SHA1_RSA_PKCS`\* 1461, `CKM_SHA256/384/512_RSA_PKCS` 1472/1483/1494, `CKM_SHA256/384/512_RSA_PKCS_PSS` 1505/1518/1531 |
| EC | `CKM_EC_KEY_PAIR_GEN` 1551, `CKM_ECDSA` 1561, `CKM_ECDSA_SHA1`\* 1585, `CKM_ECDSA_SHA224/256/384/512` 1594/1604/1614/1624, `CKM_ECDH1_DERIVE` 1640, `CKM_ECDH1_COFACTOR_DERIVE` 1669 |
| EdDSA | `CKM_EC_EDWARDS_KEY_PAIR_GEN` 1688, `CKM_EDDSA` 1698 (FIPS-approved, `:1701`) |
| AES | `CKM_AES_KEY_GEN` 1764, `CKM_AES_ECB` 1774, `CKM_AES_CBC` 1798, `CKM_AES_CBC_PAD` 1810, `CKM_AES_GCM` 1822, `CKM_AES_KEY_WRAP` 1841, `CKM_AES_KEY_WRAP_KWP` 1861, `CKM_AES_KEY_WRAP_PAD` 1871 |
| Digest | `CKM_SHA_1` 1889, `CKM_SHA256` 1897, `CKM_SHA384` 1905, `CKM_SHA512` 1913, `CKM_SHA224` 1921, `CKM_SHA512_224` 1940, `CKM_SHA512_256` 1948 |
| KDF | `CKM_HKDF_DERIVE`\* 2060, `CKM_HKDF_DATA`\* 2072, `CKM_SP800_108_COUNTER_KDF` 2103, `CKM_SP800_108_FEEDBACK_KDF` 2115, `CKM_SP800_108_DOUBLE_PIPELINE_KDF` 2127 |
| PQC (`mechanism_v32.go`) | `CKM_ML_KEM_KEY_PAIR_GEN` 277, `CKM_ML_KEM` 294, `CKM_ML_DSA_KEY_PAIR_GEN` 316, `CKM_ML_DSA` 328 (advertised at `:287`, `:305`, `:323`, `:335`) |

\* Not FIPS-approved: withheld from both list and info in FIPS mode. SHA-1 and
ECDSA-SHA1 signing is additionally withheld unless
`XKMS_PKCS11_ALLOW_WEAK_HASH_SIGNING` is set (`weakHashSignatureMechanisms`,
`mechanism.go:2375-2378`). RSA keys are 2048 (`:1332`) to 4096 bits (`:1352`),
3072 at most in FIPS mode (`:1359`).

Registered but **not advertised** (`mechanismsAwaitingAnImplementation`,
`mechanism_conformance_test.go:324`, reasons at `:334-351`):

| Mechanism | Reason |
|---|---|
| `CKM_RSA_X_509` (`mechanism.go:1426`) | only verify-recover is performed (`CKF_VERIFY_RECOVER`, `:1432`) |
| `CKM_SHA256/384/512_HMAC` (`:2002`, `:2011`, `:2020`) | no backend performs a symmetric MAC; the constants remain KDF PRF selectors |
| `CKM_EC_MONTGOMERY_KEY_PAIR_GEN` (`:1715`) | no backend generates an X25519/X448 pair |
| `CKM_GENERIC_SECRET_KEY_GEN` (`:2167`) | generates only AES sizes, so no truthful key-size range exists |
| the rest of `mechanism_v32.go` (HashML-DSA `352-432`, SLH-DSA `442`/`449`, HashSLH-DSA `472-532`, HSS `540`/`547`, XMSS `564`/`571`, XMSS^MT `588`/`595`) and every vendor entry in `mechanism_quantum.go` (ML-DSA-44/65/87 `203-252`, ML-KEM-512/768/1024 `286-362`) | descriptors with no end-to-end operation |

`TestNoMechanismIsUndiscoverableButUsable` (`mechanism_conformance_test.go:368`)
and `TestEveryDigestMechanismIsBothRegisteredAndImplemented` (`:74`) keep the
list and the implementations aligned. There is no SHA-3 digest, HMAC or CMAC
signing, AES-CTR or AES-CCM, and no DSA, DH, DES, RC2, RC4 or IDEA mechanism.

### Key derivation

`C_DeriveKey` sends the base key's `CKA_VALUE` when it has one, otherwise its
backend key identifier, so the KDF runs inside the backend over the key it
already holds (`module.go:7766-7775`). A base key with neither is
`CKR_KEY_HANDLE_INVALID`. Backends implementing `types.SymmetricKeyDeriver`
(`pkg/types/kdf.go:138`): software (`pkg/backend/software/software.go:474`),
the symmetric key provider (`pkg/keyprovider/symmetric/kdf.go:43`), TPM 2.0
(`pkg/backend/tpm2/kdf.go:51`) and PKCS#11 (`pkg/backend/pkcs11/pkcs11_kdf.go:49`).
A derivation naming any other backend is refused.

### Daemon policy

Advertising is the module's; performing is the daemon's. Two `crypto` settings
in `pkg/config/config.go` refuse operations the module still lists:

- `allow_weak_hashes` (`:125`, default off) refuses SHA-1 signing in the
  service layer.
- `allow_legacy_key_wrap` (`:148`, default off) refuses `CKM_RSA_PKCS`,
  `CKM_AES_CBC_PAD` and `CKM_AES_CBC` for wrap/unwrap and RSA PKCS#1 v1.5
  encrypt and decrypt (`pkg/xkms/servicer_wrapkey.go:199`;
  `pkg/xkms/servicer_crypto.go:1334`, `:1608`); xkmsd warns when it is on
  (`pkg/server/server.go:885`). In FIPS mode `types.SetAllowLegacyKeyWrap`
  ignores a request to enable it (`pkg/types/wrappolicy.go:94-97`).

## Deviations and limits

- **Init gates on registration only.** `validateInitMechanism`
  (`module.go:3089-3097`) checks `GetMechanismDescriptor`, so a registered but
  unadvertised mechanism passes `C_*Init` and fails at the operation.
- **No raw RSA sign or decrypt.** `CKM_RSA_X_509` is verify-recover only.
- **RSA-PSS** (`validateRSAPSSParams`, `crypto.go:1271-1315`): parameters are
  required; `hashAlg` must match the mechanism's hash; `mgf` must be 0 or
  the matching MGF1; `sLen` 0 is `CKR_MECHANISM_PARAM_INVALID`. There is no upper
  bound on `sLen`.
- **RSA-OAEP** (`ValidateRSAOAEPParams`, `mechanism.go:767-787`): `mgf` 0 or the
  matching MGF1; `source` 0 or `CKZ_DATA_SPECIFIED`, which source data requires.
- **ECDH peer points** (`ValidateECDHPeerPoint`, `mechanism.go:968-983`) must be
  uncompressed (`0x04`), of the curve's length and on the curve, else
  `CKR_MECHANISM_PARAM_INVALID`.
- **Caller-supplied digests.** `CKM_RSA_PKCS` and `CKM_ECDSA` are sent with hash
  `"NONE"` (`crypto.go:2298`, `:2308`).
- **One-way attributes.** Once reached, `CKA_SENSITIVE` and
  `CKA_WRAP_WITH_TRUSTED` true, and `CKA_EXTRACTABLE` and `CKA_COPYABLE` false,
  cannot be reversed (`oneWayBoolAttributes`, `object.go:915-920`;
  `checkOneWayTransition`, `:929`). Setting `CKA_TRUSTED` is SO-gated, and a
  trusted certificate is immutable (`checkTrustedAssertion`, `:965-975`).
- **Objects are not slot-scoped** (`destroyTokenObjects`, `module.go:3126`).
- **`C_InitToken` on an initialized token** requires its existing SO PIN
  (`module.go:1555-1559`).
- **`*Update` length queries** do not consume input (`exports.go:1053`,
  `:1197`).
- **No fork safety**; `CKF_INTERFACE_FORK_SAFE` is refused.
- **Finalize** destroys session objects and zeroizes the object manager
  (`module.go:1184`, `:1192`; `ObjectManager.Zeroize`, `object.go:3213`).
  `C_CloseAllSessions` destroys the slot's session objects (`module.go:1901`).

## PIV objects

With `piv_backends` set, `Initialize` calls `LoadPIVObjects`
(`module_piv.go:305`) for each listed backend (`module.go:664-675`). This is
**best effort**: a failure is logged (`logInitWarning`, `:672`) and does not
fail `C_Initialize`.

Each occupied slot yields a certificate, public key and private key sharing
`CKA_ID` = first 20 bytes of SHA-256 over the certificate's SubjectPublicKeyInfo
(`computePIVObjectID`, `module_piv.go:266-267`) and `CKA_LABEL` `piv:<slot>`
(`:358`).

| Object | Attributes |
|---|---|
| Certificate | `CKA_SUBJECT`, `CKA_ISSUER`, `CKA_SERIAL_NUMBER`, `CKA_PRIVATE` false (`:394-408`) |
| Public key | `CKA_PRIVATE` false, `CKA_VERIFY`, `CKA_ENCRYPT` (`:428-430`) |
| Private key | `CKA_PRIVATE` per slot, `CKA_SENSITIVE`, `CKA_SIGN`, `CKA_DECRYPT`, `CKA_EXTRACTABLE` false, `CKA_NEVER_EXTRACTABLE`, `CKA_ALWAYS_SENSITIVE` (`:459-465`) |

Slot policy (`pivSlotPolicies`, `:125-126`): `9c` is private with
`CKA_ALWAYS_AUTHENTICATE`; `9e` is not private; every other slot is private
(`:133`). A slot's objects are replaced, not accumulated
(`DestroyObjectsForKey`, `:367`), and `DeletePIVCertificate` removes them
(`:680`). The Go methods `StorePIVCertificate`, `DeletePIVCertificate`,
`ImportPIVCertificate`, `ExportPIVCertificate`, `GeneratePIVCSR` and
`GeneratePIVKeyPair` (`:490`) maintain the objects; no Cryptoki function routes
to `GeneratePIVKeyPair`, and its private key is always `CKA_PRIVATE` true
(`:561`).

## Test strategy

- **Unit** — `cmd/pkcs11-module/exports_test.go`, `exports_twocall_test.go`
  (the Cryptoki two-call idiom, where the first call sizes the buffer),
  `exports_random_test.go`, `offline_test.go`; and the large
  `pkg/pkcs11/module` suite, including per-v3.2-surface tests
  (`module_kem_test.go`, `module_authwrap_*_test.go`,
  `module_verifysig_*_test.go`, `module_async_test.go`). The cross-process
  lockout is pinned by `session_pin_ledger_test.go`. Two `Module` values over
  one backend stand in for two processes, sharing the same in-process
  `storage.Backend`, so this suite pins the ledger's semantics rather than
  cross-process file-lock atomicity. The tests cover the shared budget, a
  stale instance, concurrent guessing (counted by derivations), a reset on
  success, and a store fault. Each runs for both the user PIN and the SO PIN.
  `pkg/pkcs11/module/storage_crossprocess_test.go`'s
  `TestModuleStorage_FailedAttemptCounter_CrossProcessAccumulates` is the
  genuinely cross-process counterpart (#1157): it re-execs the test binary as
  several real OS processes sharing one `StorageTypeFile` token directory,
  each spending failed attempts concurrently, and asserts the durable counter
  is the exact combined total.
- **Remote state store** — `pkg/pkcs11state/store_test.go` round-trips every
  operation through a real in-process DAO, survives a reopen over the same
  store, and races 32 `PutIfAbsent` writers and 16 `CompareAndSwap`
  incrementers to prove exactly one create and no lost update. It also pins
  each operation's `StoreError` on a failing store and that every call runs on
  the bound context.
- **Tenant isolation of remote state** —
  `pkg/xkms/servicer_pkcs11state_tenant_test.go` drives all seven operations
  through one table and checks four things. A foreign or `system` tenant is
  refused. The caller's own tenant, stated or omitted, is accepted. A `/` in the
  token is refused. Two tenants using the same token and key stay isolated.
  Transport tests: `pkg/api/rest/pkcs11state_tenant_handler_test.go` (400) and
  `pkg/api/grpc/service_pkcs11state_tenant_test.go` (`InvalidArgument`, which
  also covers Unix).
- **Integration** — `test/integration/pkcs11`, driving real consumers.
- **Compatibility** — the two-call convention and mechanism-parameter
  marshalling are the fragile CGO seams and have dedicated suites.
- **Conformance under `GODEBUG=fips140=only`** — `TestPKCS11V3Suite` runs the
  shared `pkg/testing/pkcs11test` suite against a module whose backend is the
  in-process `CryptoMockClient`. That mock answers a raw `CKM_RSA_PKCS`
  `C_Sign` / `C_SignRecover` (hash `NONE`) the way the service does: with
  `types.ErrRawPKCS1v15Enforced`, so the verb fails as `CKR_FUNCTION_FAILED`
  instead of dying in `crypto/rsa`, which panics on `crypto.Hash(0)` in the
  only mode. Expectations that a
  non-approved form succeeds — the `SignRecover` happy path among them — are
  therefore ordinary failures in that mode, not crashes; the mock's own
  `crypto_mock_client_fips_test.go` re-execs under both modes to hold that.

## Observability

The module logs into the consumer's process, which is a constraint rather than a
choice — it cannot assume a log destination. Failures surface as `CK_RV` values,
so `CKR_*` codes are the primary diagnostic; keep the string mapping in
`errors.go` complete, because a bare hex code in a consumer's log is otherwise
unreadable.
