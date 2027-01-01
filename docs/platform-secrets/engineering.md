# Platform Secrets — Engineering Contract

> **Status: NORMATIVE** · Feature: `platform-secrets` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface — `pkg/seal`

```go
type PlatformStore interface {
	// Put stores a secret under the given name. If a secret already exists
	// with this name it is overwritten with a fresh seal operation.
	Put(ctx context.Context, name string, secret []byte) error

	// Get retrieves and unseals the secret. ErrSecretNotFound if absent.
	Get(ctx context.Context, name string) ([]byte, error)

	// Delete removes the secret. ErrSecretNotFound if absent.
	Delete(ctx context.Context, name string) error

	// Exists reports whether a secret with the given name is stored.
	Exists(ctx context.Context, name string) (bool, error)

	// List returns the names of all stored secrets (without the internal
	// storage prefix).
	List(ctx context.Context) ([]string, error)

	// Reseal reads the current plaintext, deletes the old sealed copy, and
	// writes it back sealed with the current backend state (e.g. fresh TPM
	// PCR values). Returns ErrResealFailed wrapping the cause on failure.
	Reseal(ctx context.Context, name string) error
}

var _ PlatformStore = (*SealedPlatformStore)(nil)

type SealedPlatformStore struct {
	mu      sync.RWMutex
	backend storage.Backend
	logger  *slog.Logger
}

func NewPlatformStore(backend storage.Backend, logger *slog.Logger) (*SealedPlatformStore, error)
```

Client contract — `sdk/go/transport` (an alias of `pkg/api/transport`):

```go
type SealStoreService interface {
	SealStorePut(ctx, req *SealStorePutRequest) error
	SealStoreGet(ctx, req *SealStoreGetRequest) (*SealStoreGetResponse, error)
	SealStoreDelete(ctx, req *SealStoreDeleteRequest) error
	SealStoreList(ctx) (*SealStoreListResponse, error)
	SealStoreReseal(ctx, req *SealStoreResealRequest) error
	SealStoreStatus(ctx) (*SealStoreStatusResponse, error)
}
```

Note the asymmetry: the Go interface has `Exists`, the transport interface has
`SealStoreStatus`. They are not the same operation — `Exists` is per-name,
`SealStoreStatus` reports the store's own state.

Every name is stored under the internal key prefix `platform-store/`
(`pkg/seal/platform_store.go:50`), which `List` strips. Well-known names
(`pkg/seal/platform_store.go:32-45`); callers may use any other non-blank name:

| Constant | Name | Read by |
|---|---|---|
| `SecretUserPIN` | `platform/user-pin` | — |
| `SecretLUKSPassphrase` | `platform/luks-passphrase` | — |
| `SecretPKCS11PIN` | `platform/pkcs11-pin` | `pkg/pkcs11strategy/sealed_pin.go:54`, `pkg/preseal/store.go:53` |
| `SecretTPM2Auth` | `platform/tpm2-auth` | — |
| `SecretVaultToken` | `platform/vault-token` | `pkg/preseal/store.go:57` |

A cloud seal with `credential_source: preseal` reads
`platform/<strategy>-credential` from the pre-barrier store; that name has no
constant.

## Invariants

- **Sealing belongs to the backend.** `SealedPlatformStore` never encrypts. With
  a `sealed.Backend` values are sealed; with a plain file or memory backend they
  are stored as-is. The store cannot tell you which you have — the deployment's
  configuration can.
- **`Put` overwrites with a fresh seal.** No versioning, no previous value.
- **`Get` can fail on a TPM-sealed backend after a platform state change**, and
  that is the intended behaviour, not a fault to route around.
- **`Reseal` is explicit and re-binds to current state.** Never call it
  automatically on a read: it would rebind a secret to whatever state the
  machine is in, including a compromised one.
- **`List` returns names without the internal storage prefix.** Callers must not
  reconstruct raw storage keys.
- **All operations take a read-write mutex** — safe for concurrent use.
  `Get`, `Exists` and `List` take the read lock, `Put` and `Delete` the write
  lock (`pkg/seal/platform_store.go:118,134,152,169,181`). `Reseal` takes no
  lock of its own: it calls `Get`, `Delete` and `Put` in turn
  (`pkg/seal/platform_store.go:197-217`), so the sequence is not atomic
  against a concurrent writer of the same name. A `Put` that fails after the
  `Delete` leaves the secret absent
  (`TestPlatformStore_Reseal_PutFailure`).
- **The store is platform-scoped, and reached only through the service.**
  Every `XKMSService.SealStore*` method refuses a tenant-scoped caller with
  `*xkms.TenantBindingError` before the store is touched
  (`pkg/xkms/servicer_seal_store.go:48,66,91,110,128,147`, go-xkms#1226), and
  no transport holds the `PlatformStore`: REST
  (`pkg/api/rest/seal_store_handlers.go`), gRPC/Unix
  (`pkg/api/grpc/service_seal_store.go`) and MCP
  (`pkg/api/mcp/handlers_seal_store.go`) hold the service. `rest.Config` has
  no `PlatformStore` field. The routes' `keys:*` grants are self-scoped, so
  without this a tenant-local Admin could read and overwrite the platform's
  backend credentials. Tests: `pkg/xkms/platform_scope_test.go`, and the
  per-transport `platform_scope_test.go` in `pkg/api/rest`, `pkg/api/grpc`,
  `pkg/api/mcp`.
- **The `credentials/` namespace is not a platform secret.** The hardware and
  cloud credential strategies keep backend credentials in this store under
  `credentials/<name>`, and a credential's value is write-only. The service
  refuses Put/Get/Delete/Reseal of a name for which `credentials.InNamespace`
  holds (the name is `path.Clean`ed first) with `xkms.ErrReservedSecretName`
  (403 / `PermissionDenied` / `ErrCodeForbidden`), and List/Status omit those
  names (go-xkms#1465). The credentials service holds the `PlatformStore`
  directly and is the namespace's only reader. Tests:
  `pkg/xkms/servicer_seal_store_test.go`
  (`TestSealStore_CredentialNamespaceRefused`, a credential submitted through
  the real credentials service), and the per-transport
  `*CredentialNamespace*` tests in `pkg/api/rest`, `pkg/api/grpc`,
  `pkg/api/mcp`.
- **`ErrSecretNotFound` distinguishes absent from unreadable.** A sealed secret
  that will not unseal is not "not found", and code that collapses the two makes
  a PCR mismatch look like a missing configuration key.

## Error semantics

| Error | Condition |
|---|---|
| `ErrNilSealedBackend` | `NewPlatformStore` was given a nil backend (`pkg/seal/platform_store.go:102`) |
| `ErrInvalidSecretName` | the name is empty or whitespace-only (`pkg/seal/platform_store.go:220-225`) |
| `ErrSecretNotFound` | the name is not present |
| `ErrResealFailed` | `Reseal` failed; wraps the underlying cause, so `errors.Is` also matches `ErrSecretNotFound` when the secret is absent |
| `sealed.ErrUnsealFailed` (from `pkg/storage/sealed`) | the sealed value cannot be opened in the current state |

The four sentinels are go-qrdb's, re-exported by `pkg/seal/errors.go:202-212`.

**Fail closed:** an unsealable value returns an error. Nothing returns
ciphertext as if it were the secret, and nothing falls back to an unsealed copy.

## Configuration

The only configuration that matters is **which `storage.Backend` the store is
constructed on**:

- `sealed.Backend` over a strategy-specific sealer — production.
- plain file or memory — tests. **Values are not sealed.**

For xkmsd's own (system) platform store, `pkg/server.initializePlatformStore`
is the composition root: `credentials.seal_strategy` (config) selects one
`types.Sealer` (`pkg/server/platform_store.go`'s `buildPlatformSealer`),
composed into a single-strategy `seal.PlatformSealer` and wrapped in
`pkg/storage/sealed.New` over `s.createStorage("platform-store")`
(`compose.BuildPlatformStore`). `manual` and `barrier` skip building it:
`manual` stores nothing at rest, and `barrier` credentials are kept by the
embedded go-qrdb node's credential service, not here.

- **`tpm2`** reuses the node seal's TPM open, or opens the configured TPM
  through `seal.OpenTPM2Strategy`; the general tpm2 backend then reuses that
  open, so the device or simulator is never opened twice. It seals under the
  Platform SRK only, never the Shared SRK. It requires `TPM.PlatformSRKAttributes()` to succeed and
  fails closed with a typed error naming
  `PlatformKeyStore.EnrollPlatformSRK` when the Platform SRK is not yet
  enrolled. `seal.PlatformPolicySealer` binds every seal/unseal to the
  built-in `platform` TPM policy; there is no switch to leave it out. The PCR
  set and bank come from `backends.tpm2` (`tpm2.PlatformPCRSelection`; default
  PCRs 7 and 11, SHA-256).
- **`awskms`/`gcpkms`/`azurekv`** authenticate with the source that
  `backends.<strategy>.credential_source` names (`platformSealerSource`,
  `pkg/server/platform_store_cloud.go`) and refuse the start without one. A
  `preseal` source reads the pre-barrier store over the TPM connection the
  server holds, and opens the TPM only when it holds none
  (`pkg/server/held_tpm.go`). They
  resolve their symmetric wrapping key through `sealKeyAttributesFor`/
  `ensureSealKey` (`seal_strategies.go`, over `seal.EnsureSealKey`, which
  the node seal's cloud-KMS strategy also provisions through), wrapped in `fixedKeyAttrsSealer` since
  `sealed.Backend` cannot carry `opts.KeyAttributes` through to `Unseal`.
- **`pkcs11`/`vault`** fail closed: their secret is only resolvable through
  the credential service this call builds the storage for (go-xkms#677).
- **`passphrase`** fails closed: `CredentialsConfig` has no field for an
  operator passphrase, and the qrdb secret-value contract refuses an inline/literal secret
  in a protected field.

A strategy that cannot build a sealer aborts `Server.New` with a typed error
— never a silent skip.

Per-tenant stores are `pkg/seal/platform_store_tenant.go`; the sealer type is
`pkg/seal/platform_sealer.go`'s `PlatformSealer`, reused by both the system
and the per-tenant composition roots.

## Persistence

Names to sealed byte-blobs, through `pkg/storage`. Values are opaque to the
store. There is no schema, no versioning and no history — a `Put` over an
existing name is the only update path and it discards the previous value.

## Test strategy

- **Unit** — `pkg/seal/platform_store_test.go`,
  `platform_store_tenant_test.go`, `platform_sealer_test.go`.
- **Transport** — `pkg/api/rest/seal_store_handlers_test.go`.
- **Composition root** — `pkg/server/platform_store_test.go` covers the skip
  strategies and each fail-closed strategy's typed error.
  `platform_store_simulator_test.go` (build tag `tpm_simulator`) covers `tpm2`
  with an enrolled Platform SRK: a real Put/Get/Reseal round-trip, the reused
  TPM open, and a `Get` that fails after a PCR extend.
  `platform_store_awskms_test.go`
  / `_gcpkms_test.go` prove the `awskms`/`gcpkms` composition
  (`sealKeyAttributesFor` + `ensureSealKey` + `fixedKeyAttrsSealer`) against
  each backend's own mock KMS client; `platform_store_azurekv_test.go` covers
  only the not-configured refusal of `azurekv`, with no round-trip.
  `platform_store_cloud_request_test.go` starts the store over the production
  Google and Azure clients, against stubs on the loopback interface: each
  request to the key service carries the token of the named source, and a
  source without a credential stops the start.
  `pkg/embeddednode/node_seal_cloud_request_test.go` does the same for the node
  seal.
  `held_tpm_simulator_test.go` (tags `tpm_simulator` and `awskms`) seals
  through the cloud node seal and reads the platform sealer's credential while
  the `tpm2` key backend has the TPM open.
- **Sealed-backend behaviour** — the TPM simulator suites under `pkg/tpm2`
  cover seal-with-PCR-policy, which is what makes `Get` fail after a state
  change.

The case worth an explicit test in any consumer: a `Get` that fails because the
platform state changed must be distinguishable from `ErrSecretNotFound`. A
second case worth remembering: `Reseal` cannot recover a secret whose `Get`
already fails — it reads the current plaintext first, so it fails identically
once the old seal is broken (see the architecture doc's Trust boundaries).

## Tests of the secrets client

- **Client** — `sdk/go/secrets_client_test.go` runs `OpenSecrets` against
  servers that record what arrives: every method on each protocol, the token on
  each call, and every refusal that must come before the dial.
  `TestOpenSecrets_CallMetadataNeedsTLS` finds the methods by reflection, so a
  new one that sends call metadata without TLS fails it.
- **Every transport** — `pkg/server/secrets_transports_e2e_test.go` starts the
  node as xkmsd does. `TestSecretsOnEveryTransport` is one table, `secretsVerbs`,
  over REST, gRPC, Unix, MCP and in process. A new verb is one line there, with
  its permission, and then runs on each transport and in the refusal test.
  `secretsBefore` sets up what a verb needs, such as a migration conflict or a
  version past its grace period, and `secretsAfter` reads the result back.
- **Permissions** — `TestSecretsOnEveryTransport_RefusedWithoutThePermission`
  has one caller per permission. At each line the others are refused, and the
  caller that holds only the documented permission must get the line's result.
- **Session token over REST and MCP** — the Go clients cannot carry a token
  there. `TestSecretsOnEveryTransport_SessionToken` puts a proxy that adds it in
  front of the listener, so the test covers xkmsd's side.

The test makes its certificates at run time. A certificate for these calls must
come from the node's own authority and carry the workload identity; one without
it is answered with `401`.

## Observability

`NewPlatformStore` takes an `*slog.Logger`. Put, get and delete are logged at
debug level, **reseal** at info level — a reseal re-binds a secret to the machine's current
state, which is exactly the kind of change you want a record of afterwards.
Secret values never appear in logs; names do, and names are not secret.
