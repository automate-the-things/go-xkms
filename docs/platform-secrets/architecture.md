# Platform Secrets — Architecture

> **Status: NORMATIVE** · Feature: `platform-secrets` · Repo: `go-xkms` · Last verified: 2026-12-27

## The problem

A platform has a handful of secrets that are not keys and not user data:
credentials for an upstream service, a bootstrap token, a webhook secret. They
need to be at rest under the same protection everything else has, and they need
to survive the machine changing state — or deliberately not survive it.

## Shape chosen: a named byte-blob store over a sealed backend

```go
type PlatformStore interface {
	Put(ctx, name string, secret []byte) error
	Get(ctx, name string) ([]byte, error)
	Delete(ctx, name string) error
	Exists(ctx, name string) (bool, error)
	List(ctx) ([]string, error)
	Reseal(ctx, name string) error
}

var _ PlatformStore = (*SealedPlatformStore)(nil)
func NewPlatformStore(backend storage.Backend, logger *slog.Logger) (*SealedPlatformStore, error)
```

Six operations, names to bytes. The design decision is that **sealing is the
backend's job, not the store's**. `SealedPlatformStore` sits on a
`storage.Backend`; when that backend is a `sealed.Backend`, `Get` transparently
unseals — including, on TPM, only when the PCR state still matches. When it is a
plain file or memory backend, values are stored as-is.

So the same store code is a hardware-sealed secret store in production and an
ordinary map in a test, with no branching.

`Reseal(name)` exists because sealing to platform state has a lifecycle: after a
firmware or boot change the old sealed copy no longer opens. `Reseal` reads the
current plaintext, deletes the old copy, and writes it back sealed against the
*current* state. It needs a copy that still opens; see Trust boundaries.

Rejected alternatives:

- **Sealing inside the store.** Rejected: that is a second sealer, and the rule
  is that go-qrdb's barrier is the sealer.
- **A general-purpose secret manager.** Rejected — this is deliberately narrow.
  User-facing secrets are the password vault; keys are the keystore.
- **Making `Reseal` implicit on `Get`.** Rejected: resealing silently on read
  would rebind a secret to whatever state the machine happens to be in,
  including a compromised one.

## Component boundaries

| Piece | Where | Owner |
|---|---|---|
| `PlatformStore`, `SealedPlatformStore` | `pkg/seal/platform_store.go` | go-xkms |
| Per-tenant platform store | `pkg/seal/platform_store_tenant.go` | go-xkms |
| Platform sealer | `pkg/seal/platform_sealer.go` | go-xkms |
| Storage backends, including `sealed.Backend` | `pkg/storage` | go-xkms |
| The barrier doing the sealing (per-tenant stores; the `barrier` credential strategy bypasses the platform store entirely) | go-qrdb | **go-qrdb** |
| The daemon's own (system) platform store: composition root, per-strategy sealer resolution, tpm2 platform-policy binding | `pkg/server/platform_store.go` | go-xkms |
| Wire surface | `pkg/api/rest/seal_store_handlers.go`, `transport.SealStoreService` | go-xkms |
| CLI | `cmd/xkmsctl/platform.go` | go-xkms |

xkmsd's own platform store is sealed by the strategy
`credentials.seal_strategy` names. `tpm2`, `awskms`, `gcpkms` and `azurekv`
can build it; `pkcs11`, `vault` and `passphrase` are accepted names that fail
startup (below). The store is a `seal.PlatformSealer` built around a
single-strategy `types.Sealer`, independent of and parallel to the barrier.
`credentials.seal_strategy: barrier` is the one value that does NOT go
through the platform store at all. A `barrier` credential is kept by the
embedded go-qrdb node's own credential service (`credentials.NewNodeBacked`),
and a `manual` one is held in memory only
(`qrdbsdk.NewVersionedCredentialService`). With `manual` (the default) or
`barrier` xkmsd builds no platform store, and every platform-secrets call
answers "not configured".
The platform strategies are the part xkms adds; go-qrdb has no hardware
credential strategy. See
[`platform_store.go`'s `initializePlatformStore`](../../pkg/server/platform_store.go)
for the per-strategy sealer resolution:

- **`tpm2`** seals under the Platform SRK only — go-xkms never seals under
  the TCG Shared SRK. It reuses the TPM the node seal opened, or opens the
  configured one through `seal.OpenTPM2Strategy`; the general tpm2 backend
  then reuses that open. Every sealed value is bound to the built-in
  `platform` TPM policy (`seal.PlatformPolicySealer`): PCRs 7 and 11 in the
  SHA-256 bank unless `backends.tpm2` selects others. It fails closed with a typed error
  naming `PlatformKeyStore.EnrollPlatformSRK` when the Platform SRK is not
  yet enrolled — enrollment is a deliberate, separate operator/ceremony
  step this call never performs implicitly.
- **`awskms`/`gcpkms`/`azurekv`** authenticate with the source that
  `backends.<strategy>.credential_source` names, the machine's own identity
  (`instance`) or a credential in the pre-barrier store (`preseal`), and with
  no other; without that setting the server does not start. They resolve their symmetric wrapping key through
  `seal_strategies.go` (`sealKeyAttributesFor`, `ensureSealKey`), over the
  same `seal.EnsureSealKey` the node seal's cloud-KMS strategy provisions
  through — the same fixed key name, not a second scheme.
- **`pkcs11`/`vault`** fail closed today (go-xkms#677): the PIN/token is
  only resolvable through the credential service this call itself builds
  storage for.
- **`passphrase`** fails closed: no configuration field supplies the operator
  passphrase — see Trust boundaries.

## Data flow

```
put:    xkmsctl platform put NAME --value -
          → PlatformStore.Put(name, secret)
            → storage.Backend write
              → sealed.Backend: seal under the current strategy (TPM PCRs, HSM, cloud KMS…)

get:    PlatformStore.Get(name)
          → backend read → sealed.Backend unseals if it can
            → TPM: only when the PCR state still matches

reseal: PlatformStore.Reseal(name)
          → read current plaintext → delete old sealed copy → write back under current state
```

## Trust boundaries

- **Protection is entirely the backend's.** On a plain file or memory backend
  the secrets are **not sealed**. That is correct for tests and a serious
  misconfiguration in production. Know which backend a deployment has.
- **`Get` on a TPM-sealed backend fails after a state change.** That is the
  mechanism working. `Reseal` cannot undo it (below).
- **`Reseal` re-binds to whatever state the machine is in now.** Running it on a
  machine you have not verified rebinds the secret to that machine's state.
- **`Reseal` refreshes a seal that still opens; it does not restore one that no
  longer does.** `Reseal`'s own implementation reads the current plaintext
  first (`Get`), then deletes and re-writes. If the platform state has already
  drifted far enough that `Get` fails — the exact TPM-PCR-mismatch case this
  feature exists to detect — `Reseal` fails identically: there is no plaintext
  left to re-seal, for any strategy, because the secret's only copy was sealed
  under the state that no longer holds. A `Reseal` ahead of a planned firmware
  or PCR change does not help either: it seals to the state of that moment,
  which is the old one. Read the value out before the change and `Put` it
  back after. Verified against the tpm2 strategy
  (`pkg/server/platform_store_simulator_test.go`,
  `TestInitializePlatformStore_TPM2PlatformPolicy_PCRExtendBreaksGet`).
- **`Reseal` is three steps, not one.** It deletes the old copy before it writes
  the new one. If that write fails, the secret is gone from the store.
- **`Put` overwrites with a fresh seal.** There is no versioning and no
  previous-value recovery.
- **The `passphrase` strategy has no working seal today; it fails closed.**
  `CredentialsConfig` has no field for an operator passphrase, and a
  literal/inline secret in a protected `*types.SecretValue` field is refused
  by the qrdb secret-value contract, so this strategy cannot derive a real
  seal key. An earlier version generated a random secret and persisted it
  **unsealed** next to the data as a stand-in; that is not sealing, and it
  was removed — `credentials.seal_strategy: passphrase` now fails
  `Server.New` with a typed error rather than silently protecting nothing.
- **Secret names are not secret.** `List` returns them.
- **Backend credentials share the store but not the surface.** The
  `credentials/` namespace belongs to the credentials service, whose values are
  write-only; the platform-secrets API refuses it and leaves it out of `List`
  (go-xkms#1465). Rejected alternative: a second platform store for
  credentials — two stores to seal, compose and reseal for one namespace check.
- **`SealedPlatformStore` is concurrency-safe** — all operations take a
  read-write mutex — but concurrency safety is not access control. That is the
  `keys:*` permission on each route and the service's platform-scope check.

## How a program reaches the secrets service

The secrets service of [`api.md`](api.md#connecting-to-the-secrets-service) is
go-qrdb's credential store, which runs inside xkmsd. It is a second store
beside the platform store above: it keeps versions, and each tenant has its
own records.

```
program ── OpenSecrets ── REST, gRPC, Unix or MCP ──┐
                                                    ├─ go-qrdb: authenticate → permission → the tenant's records
host    ── HostNode.Secrets ── in process ──────────┘
```

- **One listener serves both.** xkmsd serves go-qrdb's methods beside its own
  on the same address, so a program needs no second address or certificate.
  HTTP/3 and USB are not among the transports of `OpenSecrets`.
- **The check is in the store, not in the client.** go-qrdb checks the
  `credentials:*` permission before it reads a record, on each transport and in
  process.
- **The tenant comes from the caller's identity.** No request names it. Two
  tenants can use the same name for a secret, and neither sees the other's.
- **A token never leaves in the clear.** `OpenSecrets` presents the token on
  each call, and refuses it before the dial when the connection has no TLS or
  its client cannot carry it. Rejected alternative: to dial without the token.
  The calls would then run as another caller, or as none.

## What this feature deliberately does not do

- **It does not seal anything itself.** The backend does.
- **It is not the password vault.** User-facing credentials are
  `pkg/staticpw` and xkey.
- **It is not a key store.** Keys are [`../key-management/`](../key-management/architecture.md).
- **It does not version secrets or keep history.**
- **It does not reseal automatically.**
