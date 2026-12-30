# Backend Credentials — Engineering

> **Status: NORMATIVE** · Feature: `backend-credentials` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface — `pkg/server/credentials`

| Symbol | Contract | Source |
|---|---|---|
| `StrategyManual`, `StrategyBarrier` | go-qrdb's strategy IDs, re-used | `service.go:37-43` |
| `Config{Strategy string}` | `""` selects `manual` | `service.go:90-97` |
| `New(cfg, platformStore, barrier, logger)` | Validates the strategy, then picks the store: platform strategies → `platformCredentials`; `manual`/`barrier` → `qrdbsdk.NewVersionedCredentialService` | `service.go:128-175` |
| `NewNodeBacked(ctx, node)` | A `barrier` service over the embedded go-qrdb node's own credential service. A nil node returns `ErrNilBarrier`; a node that does not use the barrier strategy returns `ErrInvalidStrategy` | `service.go:177-197` |
| `InNamespace(name)` | Reports whether a platform-store name falls under `credentials/` | `service.go:54-56` |
| `InternalPrefix`, `Internal(name)` | The prefix `xkms-internal.`, reserved for the server's own records | `service.go:58-70` |
| `(*Service).SetSubmitGuard` | Installs a check `SubmitCredential` runs on each name; `nil` removes it | `service.go:118-126` |
| `(*Service).StoreCredential` | Seals a value; name and value must be non-empty | `service.go:225-231` |
| `(*Service).RetrieveCredentialBuffer` | Unseals a value into a `*secure.Buffer` the caller destroys. Under `manual` it blocks until the value is submitted or `ctx` is cancelled | `service.go:233-241` |
| `(*Service).SubmitCredential` | Operator entry point. Under `manual` a name can be submitted once, and a repeat returns `ErrCredentialAlreadySubmitted`. The other strategies overwrite. A name under `xkms-internal.` returns `ErrReservedCredentialName` | `service.go:243-268` |
| `(*Service).DeleteCredential` | Removes a value | `service.go:270-280` |
| `(*Service).ListCredentials` | Sorted names only | `service.go:282-296` |
| `(*Service).AutoUnsealAvailable` | `true` for every strategy except `manual` | `service.go:298-302` |
| `(*Service).Strategy` | The configured name | `service.go:304-307` |

## Errors

| Sentinel | When | Source |
|---|---|---|
| `ErrInvalidStrategy` | Name not in `validStrategies`, or a node that does not use `barrier` | `errors.go:29`, `service.go:137-139`, `:193-195` |
| `ErrNilPlatformStore` | Platform strategy without a store | `errors.go:23`, `service.go:147-149` |
| `ErrNilBarrier` | `barrier` without a barrier, or a nil node | `errors.go:26`, `service.go:156-158`, `:186-188` |
| `ErrCredentialAlreadySubmitted` | Second `manual` submit of a name | `errors.go:33`, `service.go:263-265` |
| `ErrReservedCredentialName` | Submit of a name under `xkms-internal.` | `errors.go:38`, `service.go:250-252` |
| `ErrCredentialNotFound` | go-qrdb's sentinel; also mapped from `seal.ErrSecretNotFound` for platform strategies | `errors.go:42`, `service.go:330-332`, `:348-350` |
| `ErrEmptyCredentialName`, `ErrEmptyCredentialValue` | go-qrdb's sentinels, from `validateInput` | `errors.go:45-48`, `service.go:381-390` |

The service layer adds `xkms.ErrNotConfigured` (no credential service is
wired) and `xkms.ErrInvalidEncoding` (the submitted value is not standard
base64). It also adds the platform-scope `*TenantBindingError`
(`pkg/xkms/servicer_credentials.go:33-57`).

## Service layer — `pkg/xkms`

The transports never call `pkg/server/credentials` directly. They go through
`XKMSService` (`pkg/xkms/servicer_credentials.go`):

| Method | Behaviour | Source |
|---|---|---|
| `SubmitCredential(ctx, *transport.CredentialSubmitRequest)` | Platform-scope check, base64-decode `Value`, submit, return `{status: "accepted"}` | `:33-57` |
| `GetCredentialStrategy(ctx)` | Platform-scope check, then `{strategy, auto_unseal, backend_pin_strategy}` | `:65-84` |
| `ListCredentials(ctx)` | Platform-scope check, then names | `:95-104` |

The service is installed with `XKMSService.SetCredentialService`
(`pkg/xkms/service.go:745`), and `pkg/compose` calls it
(`compose.go:435-437`).

## Invariants

- One strategy per `Service`. It never changes after `New`.
- Platform-strategy entries are namespaced `credentials/` in the platform
  store. `ListCredentials` skips keys outside that prefix
  (`service.go:358-373`).
- Values never leave the service through `ListCredentials`, and no transport
  exposes `RetrieveCredentialBuffer`. Platform secrets refuse and hide the
  `credentials/` namespace, so the credentials service is its only reader
  ([`architecture.md`](architecture.md) §"Read boundary").

## Configuration

| Key | Values | Default | Source |
|---|---|---|---|
| `credentials.seal_strategy` | `manual`, `barrier`, `tpm2`, `pkcs11`, `awskms`, `gcpkms`, `azurekv`, `vault`, `passphrase` | `manual` | `pkg/config/config.go:61`, `:272-287` |

There is no other key under `credentials:`. For what `xkmsd` does with each
value, see [`architecture.md`](architecture.md) §"What `xkmsd` actually
builds". The PKCS#11 backend PIN has its own section, `backend_pin`: see
[`user.md`](user.md#backend-pin-strategy).

## secrets-backends (planned)

The requirement in full behind the `secrets-backends` row of [SPEC.md](../SPEC.md). It is planned, not built.

- go-xkms provides cloud backends for go-qrdb's credential store, each an
  implementation of go-qrdb's credential backend contract
  (`CredentialBackend`, registered with `RegisterCredentialBackend`) and never
  a second secrets store.
- The backends are AWS Secrets Manager, GCP Secret Manager and Azure Key Vault
  secrets, each behind its own build tag (`awssecrets`, `gcpsecrets`,
  `azuresecrets`); a build without the tag refuses a configuration that names
  the backend with the typed not-compiled-in error.
- Envelope custody: a credential value is encrypted before it leaves the node,
  under a data key wrapped by the provider's KMS key, so the provider's secret
  store holds only ciphertext, and the backend reports the custody class
  `provider-envelope`.
- Version digests: the digest of each stored version is kept in the
  credential's own record, and a read whose stored version does not match its
  digest is refused with a typed error.
- Each tenant's records are kept apart in the provider.
- Each backend takes its provider credential from a credential source
  (`provider-identity`).
- With the custody class `provider-plaintext`, set only explicitly and never
  for a secret released on evidence, the plaintext is stored and the class is
  returned with every read.
- Each backend also serves as a read-only reference scheme through the
  resolver registry.

Acceptance:

- The backend passes go-qrdb's exported conformance suite
  (`pkg/credentials/credtest`).
- A test shows that the bytes sent to the provider do not contain the value.
- A version changed at the provider is refused on read.
- Two tenants that store one name never read each other's value.
- Each backend passes the suite on an emulator or a fake in CI, and on the
  live service on a schedule only on a free-tier account with a configured
  spending ceiling, skipping and saying so otherwise.

Seams: consumes go-qrdb `credential-store-backends`; provides go-quicbaas
`secrets`.

## provider-identity (planned)

The requirement in full behind the `provider-identity` row of [SPEC.md](../SPEC.md). It is planned, not built.

- A credential source exchanges the node's workload identity for a short-lived
  credential of AWS, GCP or Azure by each provider's federation, and refreshes
  it before expiry; a credential held in the credential store is the second
  source.
- Every cloud key backend, secret backend and DNS-01 provider takes its
  credential from a source, and none reads a static key from configuration in
  a production build.
- The source type is exported in `sdk/go` with no provider SDK type in it.
- A federation the provider refuses returns the typed authentication error
  naming the account.
- Builds on `workload-identity`.

Seams: consumes go-qrdb `credential-store-seam`; provides go-quicbaas
`cloud-accounts`, through which go-objstore `provider-identity` and
go-trusted-platform `compute-aws`, `compute-gcp` and `compute-azure` take
their credentials.

## Tests

| What | Where |
|---|---|
| Service, every strategy path, sentinels | `pkg/server/credentials/service_test.go` |
| REST handlers and status mapping | `pkg/api/rest/handlers_credentials_test.go` |
| REST answers for tenant and platform callers through a go-qrdb node's authorizer | `pkg/api/rest/credentials_scope_authz_test.go` |
| Route permission pairs | `pkg/api/rest/server_route_authz_test.go` (`credentials` rows) |
| CLI request paths and output | `cmd/xkmsctl/credential_test.go`, `cmd/xkmsctl/credential_run_test.go` |
| `credential list` against the real REST router, not a stub | `cmd/xkmsctl/credential_router_test.go` |
| Platform secrets refuse and hide the `credentials/` namespace | `pkg/xkms/servicer_seal_store_test.go`, `pkg/api/rest/seal_store_handlers_test.go`, `pkg/api/grpc/service_seal_store_i705_test.go`, `pkg/api/mcp/handlers_seal_store_test.go` |

`make test-server` runs these together with the rest of `./pkg/server/...`
(`Makefile:1516-1518`). There is no target for this package alone.
