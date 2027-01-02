# Crypto Backends — Engineering Contract

> **Status: NORMATIVE** · Feature: `crypto-backends` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface

### `xkms.Backend` — `pkg/xkms/keystore.go:39`

The full method set is listed in [`architecture.md`](architecture.md). Implement
all of it; a store that cannot do something reports so through its
`Capabilities` and returns a typed error when asked anyway. `CanSeal() bool`
is the one capability that is also a method, because sealing is checked on
every seal call. `Type() types.StoreType` is likewise a method rather than a
derived value: it answers "what kind of backend is this" without unwrapping
to `KeyProvider()`, so a `TenantScopedBackend` can answer it without
discarding its tenant scope (#163). Every implementation in the tree —
`compositeBackend`, `TenantScopedBackend`, and every test fake — has one; a
new `Backend` implementation must too, with a compile-time
`var _ xkms.Backend = (*T)(nil)` check.

`BackendConfig` (`pkg/xkms/keystore.go:217`) is the construction input.
`compositeBackend` (`:289`) is the internal fan-out used by the composite
keystore; its `Type()` maps its composed key provider's `types.BackendType`
through `backendTypeToStoreType` (`pkg/xkms/keyid.go`), so it reports the
same keyword `ID()` and the Key ID parser expect regardless of the name it
was registered under.

`SignerStore() store.SignerStorer` (`pkg/signing/store`, go-xkms#724) is
built once in `New()` from the same `storage.Backend` as `CertStorage`, so
every backend gets it for free from `compositeBackend`. `TenantScopedBackend`
does not pass it through unchanged — it wraps it so signature records are
tenant-scoped too — see [`signing/architecture.md`](../signing/architecture.md).

### `types.KeyAttributes.Backend` and `.StoreType` — `pkg/types/types.go`

`Backend` is the exact registry name a key's operation ran against —
`service.backends[name]`'s key. `StoreType` is the kind of backend that is,
reported by the resolved backend's `Type()`. See
[`architecture.md`](architecture.md#model-backend-name-vs-store-type) for the
full model and the fallback that resolves attributes with no `Backend` set
(#312).

`BackendFor` and `getBackendForKID` (`pkg/xkms/service.go`) both resolve
through the unexported `resolveBackendFromAttrs`, so the two entry points —
attribute-based and Key-ID-string-based — cannot drift on which field wins.

### `types.Capabilities` — `pkg/types/types.go:1664`

Fields: `Keys`, `HardwareBacked`, `Signing`, `Decryption`, `KeyRotation`,
`SymmetricEncryption`, `Sealing`, `Import`, `Export`, `KeyAgreement`, `ECIES`,
`Attestation`, `QuantumSigning`, `KeyEncapsulation`, `SecurityLevel`,
`KeyAlgorithms`.

`KeyAlgorithms` (`pkg/types/types.go:1730`) lists the key shapes the backend
generates and operates: RSA sizes, ECDSA curves, Ed25519, X25519, symmetric
AEAD algorithms, HMAC hashes, and ML-DSA and ML-KEM parameter sets. Its zero
value declares none.

Helpers: `HasKeys()`, `IsHardwareBacked()`, `SupportsSymmetricEncryption()`,
`SupportsImportExport()`, `SupportsKeyAgreement()`, `SupportsECIES()`,
`SupportsQuantumSigning()`, `SupportsKeyEncapsulation()`.

`SecurityLevel` values, from `pkg/types`: `0` Low (software), `1` Medium
(cloud), `2` High (PKCS#11), `3` VeryHigh (TPM2) — `pkg/types/types.go:1607`.
It is a sort key for UIs, not an authorization input. `SecurityLevel.String()`
(`:1632`) and `.Description()` (`:1648`) give the label and one-line
description; `Capabilities.GetSecurityLevel()` (`:1817`) reads it. Beyond
PKCS#11 and TPM2, the phone backend declares High
(`pkg/backend/phone/backend.go:241`) and Vault declares Medium alongside the
cloud KMS backends (`pkg/backend/vault/vault.go:175`).

### Registration

One file per backend, `pkg/xkms/register_<backend>.go`, each guarded by the
build tag in the table below. Server-side construction is
`pkg/server/backend_<backend>.go` (`initXBackend`, called from `server.go`'s
`initializeBackends`), with a `_stub.go` sibling where a build tag gates the
backend. `initializeBackends` builds software and pkcs8 itself. `xkmsd` does
not build the symmetric and quantum providers; they are registered for the SDK
only.

### Registering a backend from another module

go-xkms ships no device backend. The AVR device backend lives in
trusted-firmware as package `xkms/avr` (module tag `xkms/v0.2.0-alpha`,
<https://github.com/jeremyhahn/trusted-firmware>) and registers through this
hook.

A backend that lives in another Go module registers from that module's
`init()` with `xkms.RegisterExternalBackend(xkms.ExternalBackend{Type, Factory}) error`
(`pkg/xkms/registry_external.go:54`; the type is at `:27`). The SDK
re-exports it, `ExternalBackend`, `BackendTypeRegistrationError` and the three
sentinels (`sdk/go/xkms_service.go:61`).

- **Name.** `Type` must match `validation.ValidateBackendName`: a-z, 0-9 and
  `-`, at most 64 characters. The same name is the keys' `StoreType` and the
  backend segment of their Key IDs (`<type>:signing:ecdsa-p256:<name>`). The
  `KeyProvider` the factory returns must report it from `Type()`.
- **Name claim.** `types.RegisterBackendType` (`pkg/types/backend_registry.go:94`)
  publishes the name and its factory together, in one atomic step, so no
  reader sees the name valid without its factory. `IsRegisteredBackendType`
  (`:132`) is consulted by
  `xkms.BackendType.IsValid` (`pkg/xkms/registry.go:91`), `types.StoreType.IsValid`
  (`pkg/types/types.go:334`), `types.ParseStoreType` (`:351`), and Key ID
  parsing: `validateBackend`, `keyIDToBackendType` and `backendTypeToStoreType`
  (`pkg/xkms/keyid.go:260`, `:374`, `:492`). The built-in switches are
  unchanged and checked first.
- **Construction.** `GetBackendFactory`, `IsBackendSupported` and
  `SupportedBackends` read the external factory from that same registry
  (`types.RegisteredBackendFactory`), beside the compiled-in ones. `AutoInitialize` calls it with `AutoConfig.BackendConfigs[Type]`,
  plus a `key_storage` backend prefixed `<type>/` and a `cert_storage` backend
  prefixed `<type>-certs/` when `AutoConfig.Datastore` is set. A value the
  caller puts under either key is kept.
- **Timing.** As with `phone.RegisterPlatform`, registration is accepted at any
  time and lasts for the life of the process. A backend registered after
  `AutoInitialize` is constructed by the next `AutoInitialize`.
- **Concurrency.** The external registry, `backendRegistry` and `backendFactories` are
  copy-on-write maps behind `atomic.Pointer`. Lookups never lock, and
  concurrent registrations never lose an entry.
- **Refusals.** A refused registration registers nothing and returns
  `*types.BackendTypeRegistrationError`, which matches one of three sentinels:
  - `types.ErrInvalidBackendTypeName`: the name is empty or malformed;
  - `types.ErrBackendTypeRegistered`: the name is built in (including
    xkms-only names such as `pkcs8`) or already registered;
  - `xkms.ErrNilBackendFactory`: there is no factory.

  An unregistered name stays invalid everywhere. `RequireBackend` and
  `AutoInitialize` return `ErrFeatureNotCompiled` for it.

## Backend capability matrix

Read from each backend's declared `Capabilities` and its provider semantics.
`Sealing` uses the backend's native mechanism, documented in
`pkg/types/types.go:1690` as: TPM2 → PCR-bound sealing; PKCS#11 → HSM-resident
key encryption; cloud KMS → envelope encryption; PKCS#8 → HKDF + AES-GCM.

| Backend | Tag | Hardware | Export | Attest | Sealing | Notes |
|---|---|---|---|---|---|---|
| software | — | no | yes | no | via PKCS#8 mechanism | default; material under the barrier |
| symmetric | — | no | policy | no | — | AEAD key provider |
| pkcs8 | — | no | no | no | HKDF + AES-GCM | file-backed key provider; the software backend imports and exports for it |
| quantum | — | no | no | no | — | ML-DSA signing, ML-KEM encapsulation |
| tpm2 | — | **yes** | no | **yes** | PCR-bound | highest `SecurityLevel` |
| pkcs11 | `pkcs11` | **yes** | token policy | no | HSM-resident KEK | slots + SO/user PINs |
| awskms | `awskms` | provider HSM | no | no | envelope | import needs wrapping params |
| gcpkms | `gcpkms` | provider HSM | no | no | envelope | |
| azurekv | `azurekv` | provider HSM | **no** | no | envelope | supports `Import`, deliberately not `Export` |
| vault | `vault` | no | policy | no | transit | HashiCorp Vault transit engine |
| frost | `frost` | n/a | no | no | — | threshold signing; see `../frost-threshold/` |
| phone | — | **yes** (TEE/StrongBox) | no | yes | — | xkey-android as HSM; signs whole messages, not digests; RSA, ECDSA, Ed25519 and, where the phone has it, ML-DSA-44/65/87, see [below](#ml-dsa-keys-on-the-phone); see `go-xkey/docs/phone-hsm/` |

The `Sealing` column names the mechanism of the backend's `Sealer`. The
`Capabilities.Sealing` field is set only by software, pkcs8 and tpm2; pkcs11,
awskms, gcpkms, azurekv and vault implement `CanSeal` and `Seal` but leave the
field `false`. Ask `CanSeal()` for those.

### Phone keys sign whole messages (go-xkms#2587)

The phone hashes the `Data` of a `local.sign` request with the hash of the
key's algorithm: xkey-android signs with Android's `SHA256withECDSA`,
`SHA256withRSA` and their SHA-384 and SHA-512 forms. That contract is read from
xkey-android's `docs/hardware-backed-keys/architecture.md`; no test here runs
against a phone. A phone key is therefore a `crypto.MessageSigner` that is sent
the message. Its `Sign`, which is given a digest, is refused with
`phone.ErrDigestNotSupported` before anything is sent. Ed25519 and ML-DSA have no
hash and sign through either; an ML-DSA key refuses a named hash or a context
with `phone.ErrUnsupportedAlgorithm`.

A request the phone would sign as something else is refused with
`backend.ErrInvalidAlgorithm` before anything is sent:

- **A hash named for an Ed25519 key.** The Sign servicer and `xkms.Sign` hand
  the caller's hash to a phone key, which refuses it. An omitted hash, or
  `NONE`, signs. `xkmsctl key sign` names `sha256` unless told otherwise, so an
  Ed25519 phone key needs `--hash none`. For an Ed25519 key of any other
  backend a named hash still does not apply: the signature is pure Ed25519, and
  only `pre_hash` selects Ed25519ph.
- **An RSA-PSS salt length other than the hash's.** `local.sign` has no field
  for it, and the phone's salt is as long as the hash. The hash's own length
  and `rsa.PSSSaltLengthEqualsHash` sign. So does zero: it is both
  `rsa.PSSSaltLengthAuto` and what a request that omits `salt_length` becomes
  on every path, so the two cannot be told apart. For a phone key it means the
  phone's salt, not the largest that fits; a verifier that detects the length,
  or expects the hash's, accepts the signature.

- **PSS options for a key that is no PS key.** An RS, ES or Ed25519 key refuses
  them, whatever salt length they name.

The Sign servicer answers `backend.ErrInvalidAlgorithm`, from this backend or
another, as a validation error with the reason: REST 400, gRPC
`InvalidArgument`, MCP invalid params. The phone's own refusal of an algorithm
is answered the same way. A failure of the phone or of the connection, or a
reply signed with another algorithm, stays an internal error.

The phone's PS256, PS384 and PS512 keys list as RSA. The attributes of a listed
RSA key carry its hash and its signature algorithm, so they say which keys sign
with PSS only; a PKCS#1 v1.5 request for one, the default padding, is refused.

A phone key signs under one name. The Sign servicer gives a request that names
no hash the hash of the key's algorithm (SHA-384 for PS384 and for a P-384
key), and Verify tries it too. The `key-service-signature` policy judges that name: a
policy that forbids it refuses the key, whatever else it allows. A new phone
RSA key is judged as the RS256, RS384 or RS512 key it becomes.

These paths hand the message on, so they sign with a phone key: `crypto/x509`
certificates and requests, `xkms.Sign`, the Sign servicer, the `xkms.Signer`
handles, `SystemKeySigner`, `ca.CA`, PIV slot signing of a payload the caller
did not hash, and SSH keys through `keys.Key.BackendSigner`. An RS256 phone key signs SSH as `rsa-sha2-256` only.

These hold a digest, or hash before they sign, and are refused:

| Caller | What it holds |
|---|---|
| Sign servicer with `data_is_digest` or hash `NONE` (PKCS#11 clients), PIV slot signing with `hashed` | digest |
| `pkg/xkms/release_signing.go`, `pkg/acme/kms/backendkms`, `pkg/signing`, `pkg/factor/piv`, the FIDO2 key backend adapter, opaque keys | digest |
| `pkg/encoding/jwt`, `pkg/ca/tlog`, `pkg/ca/checkpoint`, `pkg/ca/threshold` (whole key), `pkg/ca` attestation and extensions, `pkg/image` DSSE, `pkg/attestation/refvalue`, `pkg/acme` device attestation | message, hashed locally |

A caller of the second row needs a pre-hashed mode in the phone protocol, which
is xkey-android work. One of the third can call `crypto.SignMessage` instead.

Never assume a capability from the backend table at a call site — read
`Capabilities` from the backend, because a deployment's token or provider policy
can be stricter than the backend's ceiling.

### ML-DSA keys on the phone

The phone backend makes, lists and uses ML-DSA-44, ML-DSA-65 and ML-DSA-87
signing keys. `KeyAttributes.AttestLevel` says where a key is held:

- `GenerateKey` asks the phone for a hardware-held key, unless the attributes
  carry `AttestLevel` `software`. When the phone cannot make the key in
  hardware the call fails with `phone.ErrHardwareBackingUnavailable`; the
  backend does not ask for a software key in its place. An answer that does not
  report the backing asked for, or carries another key type or parameter set,
  is an error.
- `Backend.HardwareMLDSA` reads which of the three sets the phone makes in
  hardware. A phone may name an algorithm or give its COSE number (-48, -49,
  -50).
- `ListKeys` sets `AttestLevel` from the security level the phone reports.
- `GetKey`, `Signer` and `Decrypter` refuse an ML-DSA key that is in neither the
  TEE nor StrongBox, unless its attributes say `software`.
- They refuse with `ErrInvalidResponse` a phone's ML-DSA key asked for as another
  algorithm or parameter set. A lookup by name alone compares neither.

`Capabilities.HardwareBacked` describes the backend, not each of its keys: read
`AttestLevel` for a key made in software on request. A phone's ML-DSA key is
judged by the crypto policy like any other ML-DSA key, by the service and by the
package-level `Sign` and `Verify`. A key ID that names a parameter set finds only
a key of that set.

The service's own `GenerateKey` names no ML-DSA algorithm, so these keys are
made through the backend; the service then signs and verifies with them.

### `Exportable`/`Sensitive` round-tripping (go-xkms#932)

`xkms.ExportKey`, `RotateKey` and `CopyKey` resolve a key's *persisted*
policy — not the caller's current request — through `findKeyAttrs`
(`pkg/xkms/servicer_helpers.go:146`) and `loadStoredKeyAttrs`
(`pkg/xkms/service.go:1321`), both of which read `Backend.ListKeys` and use
whatever it reports for `types.KeyAttributes.Exportable` and `.Sensitive`
as-is. A backend whose `ListKeys` does not populate these two fields
truthfully therefore misreports every key it enumerates, independent of what
policy the key was actually created with. The table below is each backend's
source of truth for both fields, as of the fix for #932.

| Backend | `Exportable` source of truth | `Sensitive` source of truth | Citation |
|---|---|---|---|
| software / pkcs8 / symmetric | Per-key metadata record (`keyMetadata.Exportable`/`.Sensitive`), written once at creation and never widened | Same record, `keyMetadata.Sensitive` | `pkg/keyprovider/symmetric/metadata.go:74` (`newKeyMetadata`), `pkg/backend/software/software.go:951` (`SaveKeyMetadata` for the C_UnwrapKey path) |
| pkcs11 | The token's own `CKA_EXTRACTABLE`, read per-key by `ListKeys` — never a parallel copy. A generated key pair is always `CKA_EXTRACTABLE=CK_FALSE` (`generatedKeyExtractable`), regardless of the caller's `Exportable` request; only `ImportKey`'s `buildImportKeyTemplate` honours the caller's policy, writing it straight to `CKA_EXTRACTABLE` | The token's own `CKA_SENSITIVE`, read the same way. Every private key this backend creates, generated or imported, is `CKA_SENSITIVE=CK_TRUE` | `pkg/backend/pkcs11/pkcs11.go` `ListKeys` (reads both via `readBoolAttribute`); `pkg/backend/pkcs11/signer_rsa.go:373` (`generatedKeySensitive`/`generatedKeyExtractable`); `pkg/backend/pkcs11/pkcs11_importexport.go:701` (`buildImportKeyTemplate` doc comment) |
| tpm2 | Unconditionally `false` for every key `ListKeys` enumerates. `KeyTemplateSpec.Template` sets `FixedTPM=true`/`FixedParent=true` on every generated key (TCG TPM 2.0 Library Part 2 §12.2.3.5's "may never leave this TPM/parent"), and `ExportKey` refuses every key — generated or `ImportKey`'s duplicable sealed-keyedhash objects alike — unconditionally with `ErrExportNotSupported` | Unconditionally `true`: `ExportKeyMaterial` refuses every key unconditionally too, so plaintext is never released for any key this backend manages | `pkg/tpm2/template.go:169` (`FixedTPM`/`FixedParent` in `KeyTemplateSpec.Template`); `pkg/backend/tpm2/importexport.go:266` (`ExportKey`); `pkg/backend/tpm2/backend.go` `ListKeys` |
| awskms | Unconditionally `false`. `Capabilities().Export` is `false` unconditionally, and `ExportKey`/`ExportKeyMaterial` refuse every key regardless of policy — AWS KMS never releases key material outside the service boundary | Unconditionally `true`, for the same reason | `pkg/backend/awskms/awskms.go:1295` (`Capabilities`), `:2016` (`ExportKey`), `:2052` (`ExportKeyMaterial`), `ListKeys` |
| gcpkms | Unconditionally `false`. `Capabilities().Export` is `false` unconditionally; GCP KMS exposes no API to release private key material for any protection level or import method | Unconditionally `true`, for the same reason | `pkg/backend/gcpkms/gcpkms.go:278` (`Capabilities`); `pkg/backend/gcpkms/gcpkms_importexport.go:265` (`ExportKey`), `:293` (`ExportKeyMaterial`); `ListKeys` |
| azurekv | Unconditionally `false`. `Capabilities().Export` is `false` unconditionally; Azure Key Vault exposes no API to release private key material | Unconditionally `true`, for the same reason | `pkg/backend/azurekv/azurekv.go:341` (`Capabilities`); `pkg/backend/azurekv/azurekv_importexport.go:467` (`ExportKey`), `:491` (`ExportKeyMaterial`); `ListKeys` |
| vault | Per-key metadata record (`"exportable"`), written by `GenerateKey` (unconditionally `false` — H8, an asymmetric private key's public half is already available through the ordinary read-key endpoint), `GenerateSymmetricKey` and `ImportKey` (both carry the caller's `Exportable`). `ExportKeyMaterial` is genuine for a symmetric key created exportable, via Transit's own `transit/export` endpoint; `ExportKey` (the wrapped-for-a-third-party form) has no Vault-native equivalent and always refuses | Per-key metadata record (`"sensitive"`), mirroring the caller's own `Sensitive`, consulted by the service layer the same way every backend's is | `pkg/backend/vault/vault.go:188` (`GenerateKey`, H8), `ListKeys`; `pkg/backend/vault/vault_symmetric.go:69` (`GenerateSymmetricKey`); `pkg/backend/vault/vault_importexport.go:322` (`ExportKey`), `:347` (`ExportKeyMaterial`) |

Two consequences follow directly from this table:

- On tpm2, awskms, gcpkms and azurekv, `Exportable: true` at key creation is
  accepted but can never be honoured by any code path in that backend —
  `ExportKey`/`ExportKeyMaterial` refuse unconditionally regardless of the
  flag. `ListKeys` reports `Exportable: false` truthfully rather than
  echoing the request, and the refusal error is the backend's own
  capability error (`ErrExportNotSupported`/`ErrNotSupported`), not
  `ErrKeyNotExportable` — the distinction a caller needs to tell "this
  backend never does this" from "this specific key wasn't marked for it".
- On pkcs11 and vault, `Exportable` is a real per-key policy that
  round-trips and is genuinely enforced: pkcs11 via `CKA_EXTRACTABLE` on
  import (never on generate — a generated key pair is always sealed in the
  token, `generatedKeyExtractable`), vault via Transit's `exportable` flag
  on a symmetric key (never on an asymmetric one — H8).

## Invariants

- **Capabilities are declared before use.** A caller that acts without checking
  and gets an error has a bug, not bad luck.
- **`Import` and `Export` are independent.** Azure Key Vault is the standing
  counterexample.
- **A `FixedTPM` key cannot be exported at all**, whatever the request or the
  key's `exportable` attribute says. Hardware wins.
- **A compiled-out backend never degrades to software.** Through
  `AutoInitialize` it fails closed with `*FeatureNotCompiledError`; in
  `xkmsd` `server.New` refuses the configuration with the same error before
  anything starts. See §Configuration.
- **`Close()` releases device state.** PKCS#11 sessions and TPM contexts are
  finite; leaking them exhausts the device, not memory.
- **A local Azure Key Vault URL requires an explicit opt-in.** `azurekv.Config.VaultURL`
  naming `localhost`/`127.0.0.1` fails `Validate` with `ErrLocalVaultURLNotAllowed`
  unless `backends.azurekv.allow_local_vault_url`
  (`XKMS_BACKENDS_AZUREKV_ALLOW_LOCAL_VAULT_URL`, `azurekv.AllowLocalVaultURL`) is
  `true`. Off by default: a production configuration cannot reach a fake vault
  endpoint by accident (#140). The `xkms.AutoInitialize` map-based path
  (`pkg/xkms/register_azurekv.go`) reads the same switch from its
  `BackendConfigs[xkms.BackendAzureKV]` map under the key
  `"allow_local_vault_url"`, parsed as a `bool`; a value present under that
  key that is not a `bool` fails construction with
  `xkms.ErrInvalidBackendConfigValue` rather than being silently ignored.
- **Concurrency.** The composite is concurrency-safe. Individual backends
  serialise where the device requires it; do not assume parallel throughput from
  a single token.
- **The default backend is a function of the backend names alone**, so the same
  configuration resolves to the same store on every start. The rule is
  `xkms.ResolveDefaultBackend` (`pkg/xkms/auto.go`), applied in order: the
  requested backend when it is loaded, then the software backend, then the
  alphabetically first name. It decides where keys generated without an
  explicit backend are stored, so a choice that moved between restarts would
  move them with it (#171).

  Callers reach it differently on purpose. `xkms.Initialize` fails closed when
  `DefaultBackend` names a backend that is not loaded
  (`ErrDefaultBackendNotFound`) and consults the rule only when none was
  configured. The server (`initializeKeyStore` in `pkg/server/server.go`) does
  the same: a configured `default_backend` that is not loaded stops start-up
  with `ErrDefaultBackendNotFound`.

- **A listing never renames a key's algorithm.** `PKCS8Backend.ListKeys`
  reconstructs attributes from the storage identifier: an `x25519` key is
  listed with `X25519Attributes` set and `KeyAlgorithm` unset (the shape
  `GenerateKey` accepts and the software backend's key-type validation
  requires on re-import), and an algorithm the backend does not produce is
  listed with `KeyAlgorithm` unset.
- **Vault asymmetric keys are non-exportable** (H8: the public half is
  already available through the ordinary read-key endpoint); a **symmetric**
  key created with `Exportable: true` is genuinely exportable through
  `ExportKeyMaterial`, Transit's own `transit/export` endpoint (#932). The
  versioned ciphertext envelope is preserved across operations; Vault key
  names use an injective (one-to-one) escape to avoid name collision.
  Wrapped export (`ExportKey`) has no Vault-native equivalent and is not
  supported for any key.
- **Vault binds AAD through Transit's `associated_data`.** It was sent as
  `context`, a key-derivation input Transit ignores for the non-derived keys
  this backend creates, so AAD bound nothing. Encrypt and decrypt now send
  `associated_data` and fail closed with `vault.ErrAssociatedDataIgnored`
  when the server's response warns it ignored the parameter.
- **GCP resolves the live primary key version** at backend initialization, and
  Azure, Vault and GCP signers **pin the resolved version** at construction time
  so version rotations do not cause unexpected signing key changes mid-request.
  A key handle from the composite keystore resolves its signer on every `Sign`
  and compares the signer's public key with its own first: after a rotation the
  old handle returns an error matching `backend.ErrKeyNotFound`, and the caller
  gets the key again for a handle to the new one (`pkg/opaque/key.go`).
- **AWS signers honour per-call hash and padding configuration,** including PKCS#1
  v1.5 (non-OAEP padding), because the calling code may have explicit algorithm
  requirements.
- **PKCS#11 gained CBC, CBC-pad and ECB cipher modes** and discards sessions
  whose authentication state cannot be restored after a PIN-entry failure or
  token reset.
- **Import and export capabilities are split.** A backend can implement `Import`
  independently from `Export`. Vault gained a real BYOK (Bring Your Own Key)
  import ceremony in place of simpler paste operations.
- **An `ImportToken` is an opaque handle, never key material.** The
  unwrapping private key stays inside the backend that minted it
  (`pkg/backend/backend_importexport.go`, `ImportParameters`). The software and
  symmetric backends generate a local RSA wrapping keypair, seal the private
  half in an `importtoken.SealedRSAKey`, and return a random handle naming it.
  Azure Key Vault uses its native BYOK flow instead: `GetImportParameters`
  returns the public half of an RSA-HSM key-encryption key named
  `xkms-byok-kek`, which the backend creates in the vault on first use and
  reuses after that. The private half stays in Azure's HSM, `ImportKey` sends
  the wrapped blob as the JWK `key_hsm` field, and `UnwrapKey` returns
  `backend.ErrNotSupported`. Its handle names a record of the key-encryption
  key's ID and the wrapping algorithm. `ImportKey` takes the handle from a
  single-use `importtoken.Store` and refuses an unknown, expired or replayed
  handle, and a key-encryption key that changed since the handle was issued,
  with `backend.ErrKeyNotFound`
  (`pkg/backend/azurekv/azurekv_importexport.go:105`, `:299`).
- **The RSA-OAEP / RSA-AES-KEY-WRAP unwrap step lives in one place,
  `importtoken.Unwrap`, and every token binds the algorithm it was issued
  for.** `importtoken.Entry{Key, Algorithm}` is the `Store` value type the
  symmetric backend uses (the software backend keeps its own richer per-token
  struct, which also tracks `keySpec`, but calls `importtoken.Unwrap` the same
  way). `Unwrap` refuses a `WrappedKeyMaterial`
  whose `Algorithm` does not match the algorithm `GetImportParameters` issued
  the token for, before the wrapping key's enclave is ever opened, with a
  typed `*importtoken.AlgorithmMismatchError` wrapping
  `backend.ErrInvalidAlgorithm`. Azure Key Vault never unwraps locally, so it
  does not call `Unwrap`; its `ImportKey` makes the same algorithm check and
  returns the same error.
- **`ExportBackend.ExportKeyTo(ctx, attrs, dstParams)` wraps for a
  caller-supplied destination, `ExportKey` for a wrapping key the backend
  mints and tracks for itself.** The two are not interchangeable for a
  cross-backend copy: `ExportKey`'s `ImportToken` names a wrapping key that
  exists only in the exporting backend's own state (an in-memory map, an HSM
  object, a cloud import job), so handing it to a *different* backend
  instance's `ImportKey` names nothing that backend has ever heard of.
  `ExportKeyTo` takes `ImportParameters` obtained from the destination's own
  `GetImportParameters` and wraps under those directly. The software and
  symmetric key-provider backends implement it for real — their `WrapKey` is
  a pure cryptographic operation over whatever `ImportParameters` it is
  given, touching no backend-private state, so wrapping under a
  caller-supplied destination key is exactly as sound as wrapping under the
  backend's own. PKCS#11, TPM2, AWS KMS, GCP KMS, Azure Key Vault, Vault and
  the phone backend return `backend.ErrExportToUnsupported`: their wrap
  primitives (`C_WrapKey` against an HSM-resident wrapping-key handle, TPM
  duplication, each provider's BYOK ceremony) bind to a key object the
  backend itself manages, not an arbitrary public key handed to it by a
  caller, and refuse rather than emulate a wrap that never touches the
  boundary the backend exists to preserve. `xkms.CopyKey` is the only caller:
  it resolves the destination's import parameters first, then calls the
  source's `ExportKeyTo` with them, so a copy across two distinct backend
  registrations — not merely two tenant-scoped views of the same one — only
  succeeds when the material was genuinely wrapped for the destination
  (#154, #567).
- **A backend's registry name is never derived from its `StoreType`, or the
  reverse.** `StoreType` is what `Type()` reports about the backend's kind;
  the registry name is whatever string it was registered under and may be
  anything `validation.ValidateBackendName` accepts, including a name that is
  not a store-type keyword (`token-a` beside `token-b`, two PKCS#11 tokens).
  A producer that builds `types.KeyAttributes` sets `StoreType` from the
  resolved backend's `Type()`, never from `types.ParseStoreType(backendName)`
  — the latter is only correct when the two happen to coincide, and coincided
  for every backend that existed before #312 was fixed (#312, #297, #172).
- **`types.EncryptedData.GCMNonceMode` is self-describing, not
  environment-derived.** The symmetric (`pkg/keyprovider/symmetric`), Azure
  Key Vault and TPM2 (`pkg/tpm2`) AES-GCM `Encrypt` implementations select
  their AEAD construction through `pkg/crypto/aead.NewGCMForFreshEncrypt`:
  outside `GODEBUG=fips140=only` this is the pre-existing caller-nonce
  `cipher.NewGCM` and `GCMNonceMode` stays its zero value
  (`GCMNonceModeExplicit`); under `fips140=only`, when the caller left the
  nonce to be generated at the default full tag, it substitutes
  `cipher.NewGCMWithRandomNonce` and marks the result
  `GCMNonceModeRandom`. `Decrypt` reads the mode back off the ciphertext
  (`aead.NewGCMForDecrypt`) rather than off the current process's FIPS
  posture, so a ciphertext's own recorded framing — not the environment it
  is opened in — decides how `Nonce`, `Ciphertext` and `Tag` recombine; see
  [`docs/fips/engineering.md`](../fips/engineering.md#aead-construction). A caller
  that supplies its own nonce, or asks for a truncated tag, has no
  substitute construction under `fips140=only` and fails closed with
  `aead.ErrArbitraryIVGCMUnavailable` — this applies equally to Vault
  Transit's BYOK wrap (`pkg/backend/vault/vault_importexport.go`), whose
  wire format mandates a fixed all-zero nonce. The on-disk TLV envelope
  (`pkg/keyprovider/symmetric.Marshal`/`Unmarshal`) carries the mode as an
  extra marker byte only when it is not the zero value, so every ciphertext
  written before this mode existed remains byte-identical version-1 output
  and keeps decoding unchanged.

## Error semantics

`pkg/backend/errors.go` holds the backend-layer vocabulary; the keystore
vocabulary is `pkg/xkms/errors.go`. The credential-shaped errors matter most in
practice:

| Error | Meaning |
|---|---|
| `pkcs11.ErrSOPINRequired` | key generation on a YubiKey PIV token needs the security-officer PIN |
| `ErrSOPinRequired`, `ErrUserPinRequired`, `ErrPasswordRequired` | defined in `pkg/xkms/errors.go`; no backend returns them today |
| `ErrUnsupportedKeyAlgorithm` | the algorithm is valid but this backend cannot do it |
| `ErrNoBackendsConfigured`, `ErrNoDefaultBackend`, `ErrDefaultBackendNotFound` | configuration |
| `ErrNilBackendFactory` | `RegisterExternalBackend` was given a nil factory |
| `types.ErrBackendTypeRegistered` | the name is built in or already registered |
| `types.ErrInvalidBackendTypeName` | the name is empty or malformed |

The SDK re-exports the three registration errors under the same names
(`sdk/go/xkms_service.go`). A malformed name also carries the
`pkg/validation` backend-name error as its cause.

**Fail closed:** a missing tag, an unreachable device, an unreadable provider
credential, or an unmet PIN requirement all return an error. No backend falls
back to software.

Unseal on every backend separates sealed data that fails authentication
(`types.ErrSealedDataAuthentication`) from environment failures; the native
signals each backend maps are listed in
[`../sealing-and-barrier/engineering.md`](../sealing-and-barrier/engineering.md)
§"Sealed-data authentication". Two new backend sentinels carry the AES-GCM
refusal on the backends where it is not a provider exception:
`azurekv.ErrCiphertextRejected` and `pkcs11.ErrCiphertextRejected` (the
latter only for `CKR_ENCRYPTED_DATA_INVALID`, `CKR_ENCRYPTED_DATA_LEN_RANGE`,
`CKR_AEAD_DECRYPT_FAILED` and `CKR_SIGNATURE_INVALID` from `C_Decrypt`;
`CKR_GENERAL_ERROR`, which SoftHSM before
2.7.0 also returns for a GCM tag mismatch, is never classified, and a
`C_DecryptInit` failure is `pkcs11.ErrDecryptInit`).

**The not-found contract is exact, not "any error means absent" (#801,
#808).** It binds every backend method that resolves a key by name, not
only `GetKey`: `Get` (the raw-blob path some backends route through KMS),
`Signer`, `Decrypter`, `Encrypt`, `GetSymmetricKey`, `SymmetricEncrypter`,
and `ExportKeyMaterial` all reach the same underlying lookup `GetKey` does —
directly, through a shared helper such as `azurekv`'s `resolveKeyVersion` or
`gcpkms`'s `resolvePrimaryVersionName`, or by delegating to `GetKey` itself
— and every one of them must return an error satisfying
`errors.Is(err, backend.ErrKeyNotFound)` if, and only if, the key genuinely
does not exist: a missing object, a missing TPM handle or blob, a PKCS#11 or
cloud-KMS search that returns zero results, a Key Vault or Vault 404. Every
other failure — a login/auth failure, a transient I/O or network error,
throttling, a corrupt or partially written blob — is a distinct error that
must NOT satisfy that check. `pkg/ca`'s `getOrGenerateCAKey` (and any caller
doing get-or-create) relies on this to decide whether generating a
replacement key is safe; collapsing every failure into "not found" lets a
reachability problem silently regenerate and persist a new key over a
hardware-backed one the caller could not currently reach.

Each backend's local `ErrKeyNotFound` (where one exists — `tpm2`, `awskms`,
`gcpkms`, `azurekv`, `vault`) is an alias of `backend.ErrKeyNotFound`, not a
separate `errors.New`, so `errors.Is` recognizes it with no wrapping
required. `pkcs11`, `pkcs8` and `software` have no local sentinel and return
`backend.ErrKeyNotFound` directly. The classification each backend applies
before returning it, applied consistently across every method listed above:

| Backend | Genuine not-found signal | Everything else |
|---|---|---|
| `software` / `pkcs8` / `quantum` | `storage.ErrNotFound` from the key store | wrapped, does not match |
| `tpm2` | `store.ErrBlobNotFound` (`pkg/tpm2/store`) from the blob store's `Get` (private or public blob), applied by `pkg/backend/tpm2.Backend.GetKey` and, since #816, by `pkg/tpm2.TPM2.GetSymmetricKey` (`SymmetricEncrypter` delegates to it) | `pkg/backend/tpm2.ErrKeyRetrievalFailed` for `GetKey`; `pkg/tpm2.ErrKeyRetrievalFailed` for `GetSymmetricKey`/`SymmetricEncrypter` |
| `pkcs11` | a zero-result PKCS#11 object search (`FindObjectHandle` returns `(0, nil)`) | the search/session error itself (e.g. `ErrSessionPoolClosed`, `ErrSessionPoolFailed`) |
| `awskms` | `*kmstypes.NotFoundException` from `DescribeKey` (`GetKey`, `GetSymmetricKey`) | `awskms.ErrKeyRetrievalFailed` |
| `gcpkms` | `storage.ErrNotFound` from the metadata store, or a `codes.NotFound` gRPC status from `GetCryptoKey`/`GetPublicKey` (`GetKey`, `Get`, `Signer`, `Decrypter`, `GetSymmetricKey`, all through `resolvePrimaryVersionName` where applicable) | `gcpkms.ErrKeyRetrievalFailed` |
| `azurekv` | an HTTP 404 `*azcore.ResponseError` from the Key Vault client's `GetKey` (`GetKey`, and `Signer`/`Decrypter` through `resolveKeyVersion`) | `azurekv.ErrKeyRetrievalFailed` |
| `vault` | `storage.ErrNotFound` from the local metadata store for the metadata-existence check every method makes (`GetKey`, `Signer`, `Decrypter`, `Encrypt`, `ExportKeyMaterial`); for `GetSymmetricKey`'s Transit read, a nil secret with no error — Vault's own convention for a path that does not exist | `vault.ErrKeyRetrievalFailed` |

`resolveKeyVersion` (`azurekv`) and `resolvePrimaryVersionName` (`gcpkms`)
are the shared choke points `Signer`, `Decrypter` and, for `gcpkms`, `Get`
and `Delete` funnel through to resolve a key's current version before an
operation; classifying the lookup once there, rather than per caller, is
what keeps every caller's not-found behavior in agreement (#808).

`getOrGenerateCAKey` (`pkg/ca/ca.go`) is the canonical caller: it generates
only when `errors.Is(err, backend.ErrKeyNotFound)`, and returns
`ca.ErrKeyRetrievalFailed` (fail closed, no generation) for anything else.

**`pkg/tpm2` is a lower layer than `pkg/backend/tpm2`, and both classify
independently (#816).** `pkg/backend/tpm2.Backend.GetKey` reads its blobs
directly and classifies there; `pkg/backend/tpm2.Backend.GetSymmetricKey`
and `.SymmetricEncrypter` instead delegate straight to
`pkg/tpm2.TPM2.GetSymmetricKey`, so the classification for the symmetric
path lives in `pkg/tpm2` itself, not in the `Backend` wrapper. Before #816
that method returned every store failure -- including a genuinely absent
key -- as a generic wrapped error, so `errors.Is(err, backend.ErrKeyNotFound)`
never matched for a missing symmetric key; `pkg/tpm2.ErrKeyRetrievalFailed`
mirrors `pkg/backend/tpm2.ErrKeyRetrievalFailed`'s role for everything that
is not a genuine absence.

**`gcpkms.Backend.ExportKey`'s body was unreachable, not merely
unclassified (#816).** GCP Cloud KMS exposes no API to release private key
material for any protection level or import method -- an HSM-protected key
never leaves the HSM, and a `SOFTWARE` key imported via
`GetImportParameters`/`ImportKey` is write-only through that import job,
with no corresponding export job. `Capabilities().Export` is therefore
`false` unconditionally, so the capability check at the top of `ExportKey`
always refuses first; a `GetCryptoKey` call and a `backend.ErrKeyNotFound`
mapping below it could never run. That dead code is deleted; `ExportKey`
now matches `awskms` and `azurekv`'s shape and returns
`backend.ErrExportNotSupported` directly, consistent with the rest of the
not-found contract never applying to a method that cannot reach a lookup.

## Configuration

### Build toggles

Every optional feature is a `WITH_*` variable in the root `Makefile`
(`Makefile:38-59`), and every one defaults to `1`: a build opts a feature
**out** with `WITH_<FEATURE>=0`. `FEATURE_TOGGLES` (`Makefile:63`) lists them
all. The provider umbrellas `WITH_AWS`, `WITH_GCP` and `WITH_AZURE`
(`Makefile:70-72`) are unset by default and, when set, override their
provider's KMS and object-storage toggles together.

Each toggle appends its build tag to `BUILD_TAGS` (`Makefile:106-146`), which
becomes `TAG_FLAGS := -tags "$(call go_tags,$(BUILD_TAGS))"`
(`Makefile:150-154`). `build-cli`
builds `xkmsctl` with `CLI_TAGS` (`Makefile:158`, `BUILD_TAGS` minus `pkcs11`,
plus `gms_pure_go`). `make build-full` and `make build-minimal`
(`Makefile:588-593`) run the `build-profile` target with every toggle forced
to `1` or `0`.

The toggles that gate a backend are the ones `backendFeatures` maps
(`pkg/xkms/registry.go:222-232`):

| Backend | Toggle | Tag | Registration |
|---|---|---|---|
| `pkcs11` | `WITH_PKCS11` | `pkcs11` | `pkg/xkms/register_pkcs11.go` |
| `awskms` | `WITH_AWS_KMS` | `awskms` | `pkg/xkms/register_awskms.go` |
| `gcpkms` | `WITH_GCP_KMS` | `gcpkms` | `pkg/xkms/register_gcpkms.go` |
| `azurekv` | `WITH_AZURE_KV` | `azurekv` | `pkg/xkms/register_azurekv.go` |
| `vault` | `WITH_VAULT` | `vault` | `pkg/xkms/register_vault.go` |
| `frost` | `WITH_FROST` | `frost` | `pkg/xkms/register_frost.go` |

`tpm2` and `pkcs8` are in that map too, but their registrations
(`register_tpm2.go`, `register_pkcs8.go`) carry no build constraint, so both
backends are always compiled. The `tpm2` tag only gates the TPM 2.0 slot of
the PKCS#11 provider module (`pkg/pkcs11/module/backend_tpm2.go`) and the
SDK's re-export of the TPM2 NV-backed PIV certificate store
(`sdk/go/pivcert_backends_tpm2.go`).

The map also names `imxedgelock` (tag `imx_edgelock`), the NXP EdgeLock
backend. The name is known, but this repository has no implementation and no
`Makefile` toggle for it. `xkmsd` built without the tag refuses a
`default_backend` of `imxedgelock` with `*xkms.FeatureNotCompiledError`
(`refuseBackendsNotCompiledIn` in `pkg/server/backend_notcompiled.go`).

The release targets build with the fixed lists `CLI_BUILD_TAGS` and
`SERVER_BUILD_TAGS` (`Makefile:91-93`), not with
the toggles.

The remaining toggles gate no key backend. `WITH_AWS_S3`,
`WITH_GCP_STORAGE`, `WITH_AZURE_BLOB`, `WITH_GLACIER` and `WITH_AZURE_ARCHIVE`
(`Makefile:49-53`) add the go-objstore tags `awss3`, `gcpstorage`,
`azureblob`, `glacier` and `azurearchive` (`Makefile:131-146`) for the
embedded qrdb datastore's object-store and backup targets; `WITH_AWS` also
sets `WITH_AWS_S3` and `WITH_GLACIER`, `WITH_GCP` sets `WITH_GCP_STORAGE`, and
`WITH_AZURE` sets `WITH_AZURE_BLOB` and `WITH_AZURE_ARCHIVE` (`Makefile:70-86`).
An S3-compatible server has no toggle or tag of its own: it is reached through
go-objstore's `s3` provider (`WITH_AWS_S3`) with the provider's `endpoint`
setting naming the server's URL, and `forcePathStyle` set to `"true"` when the
server needs path-style addressing.

The tags `codec_cbor codec_json codec_msgpack` and `qrdb_vlog` are not
toggles: they seed `BUILD_TAGS` (`Makefile:106`) because the qrdb layer needs
them. The
toggles do not reach `TEST_TAGS` (`Makefile:491`), and a plain `go build`
outside `make` passes no tags at all. `make show-backends` (`Makefile:5903`)
prints the key-backend toggles and the resulting `BUILD_TAGS`.

`go-xkey/Makefile` has its own, smaller set: `WITH_PKCS11` (`go-xkey/Makefile:35`)
and its own object-store toggles (`go-xkey/Makefile:44-49`), listed in its
`FEATURE_TOGGLES` (`go-xkey/Makefile:50`), the same three umbrellas over the
object-store family only (`go-xkey/Makefile:53-57`), and its own `build-full` /
`build-minimal` (`go-xkey/Makefile:237`, `:242`).

### A configured backend that is not compiled in

What happens depends on the entry point:

- **`xkms.AutoInitialize`** (SDK embedders, xkey) fails closed. A
  `BackendConfigs` key or `DefaultBackend` naming an unregistered backend
  returns `*xkms.FeatureNotCompiledError` (`pkg/xkms/auto.go:102-115`), whose
  `Feature`, `Toggle` and `Tag` fields name the backend, its `WITH_*` toggle
  and its build tag (`pkg/xkms/errors_auto.go:35-49`); it matches
  `xkms.ErrFeatureNotCompiled` with `errors.Is`. `xkms.RequireBackend`
  (`pkg/xkms/registry.go:239`) applies the same check to a direct factory
  lookup. The check covers any name with no registered factory: a
  misspelled `BackendConfigs` key, and a name registered with
  `xkms.RegisterBackend` but no factory (its `FeatureNotCompiledError` has
  an empty `Toggle`), and a `DefaultBackend` that is not a valid
  `BackendType` at all. A `DefaultBackend` that has a factory but fails to
  start (its factory or keystore returns an error, as a hardware backend
  does when the device is absent) fails closed too: `AutoInitialize`
  returns an error matching `xkms.ErrDefaultBackendNotFound` that wraps the
  backend's error and closes every provider it opened
  (`pkg/xkms/auto.go:161-194`), and a default that is not among the loaded
  backends is refused the same way (`pkg/xkms/auto.go:213-220`). It never
  falls back to software: `ResolveDefaultBackend` runs only when no default
  is configured. A backend that is not the default and fails is skipped
  with a warning, and its provider closed if its factory succeeded. Tests:
  `pkg/xkms/auto_test.go` `TestAutoInitialize_*FailsClosed`,
  `pkg/xkms/auto_default_unavailable_test.go`
  (`TestAutoInitialize_DefaultBackendFactoryFailureFails`,
  `TestAutoInitialize_DefaultBackendKeystoreFailureFails`,
  `TestAutoInitialize_NonDefaultKeystoreFailureIsSkippedAndClosed`).
- **`xkmsd`** builds backends in `pkg/server` and fails closed too.
  `server.New` calls `refuseBackendsNotCompiledIn`
  (`pkg/server/backend_notcompiled.go`) before node seal resolution and the
  storage: it runs `xkms.RequireBackend` on every enabled `backends.<name>`
  block except `phone` (which no build tag gates), and on the backend named by
  `default_backend`, `backends.frost.secret_backend`, `barrier.strategy`,
  `credentials.seal_strategy` and `cluster.raft_enrollment.key_backend`, and
  returns the
  `*xkms.FeatureNotCompiledError` naming the backend, its toggle and its tag.
  A setting that is not in use stops nothing: a disabled block, the
  `secret_backend` of a disabled `frost` block, `barrier.strategy` with the
  barrier disabled or a remote datastore, or `key_backend` outside a cluster of
  more than one member or with `raft_tls` files. A name no build tag compiles in (a
  misspelled `default_backend`, the `passphrase` strategy) is left to the step
  that reads the setting. The `awskms`, `gcpkms`, `azurekv` and `vault` stubs
  return the same error. `pkcs11` is checked just before, by
  `refusePKCS11NotCompiledIn` (`pkg/server/backend_pkcs11_stub.go`): an
  enabled block, or `rng.mode` or `rng.fallback_mode` `pkcs11` in any case,
  returns `*server.ErrNotCompiledIn`, which matches
  `server.ErrBackendNotCompiled` with `errors.Is`. Either way the daemon exits
  without waiting for an unseal or a backend PIN, and a restart with such a
  configuration leaves it down. `xkmsd init` refuses the same configurations
  before it writes anything (`refuseBackendsNotCompiledIn` in
  `cmd/xkmsd/init_node.go`), always with a `*xkms.FeatureNotCompiledError`; a
  setting added to one of the two checks belongs in the other. Tests:
  `pkg/server/backend_stubs_warn_test.go`
  `TestNew_ConfiguredBackendNotCompiledStopsStart`,
  `TestBackendStubs_EnabledButNotCompiledStopsStart`,
  `pkg/server/backend_notcompiled_test.go` `TestConfiguredBackendNames`,
  `cmd/xkmsd/runinit_test.go` `TestRunInit_BackendNotCompiledIn`. A configured
  `default_backend` that did not load stops startup with an error matching
  `xkms.ErrDefaultBackendNotFound` instead of resolving to software
  (`initializeKeyStore` in `pkg/server/server.go`). Tests:
  `pkg/server/server_extra2_test.go`
  `TestInitializeKeyStore_UnloadedConfiguredDefaultFailsClosed`,
  `pkg/server/server_test.go`
  `TestServer_InitializeKeyStore_UnloadedDefaultFailsClosed`.

Runtime backend configuration is the `backends:` section of the server config
(`pkg/config/config.go`), described per backend in §"Per-backend
configuration" below. Provider credentials come from the server's side —
its config (as `credential://` references) or its process environment —
never from a file in this repo.

**`pkg/backend/tpm2.Config.Keys` has no default** (`config.go:106-114`):
`Validate` returns `*errs.Detail` wrapping `ErrKeysRequired` when it is nil.
The package never opens a key store of its own. `pkg/server` fills `Keys` with
a `store.BlobStore` over the `tpm2` database of the shared datastore
(`pkg/server/backend_tpm2.go:101-108`). When the seal autodetection or the
platform store has already opened the TPM, the backend shares that connection
and its key store instead (`backend_tpm2.go:78-96`). That earlier open keeps
its blobs in the `tpm2-keys` directory under `datastore.path`
(`embeddednode.ResolveTPM2KeyDir`, `pkg/embeddednode/embedded_node.go:117`).
`pkg/xkms.AutoInitialize` derives the key storage from
`AutoConfig.Datastore` (`pkg/xkms/auto.go`, via `register_tpm2.go`'s
`"key_storage"` factory key) the same way it does for every other backend; a
caller that leaves `Datastore` nil and wants the tpm2 backend must set
`key_storage` explicitly in `BackendConfigs`, or the backend factory returns
an error. `AutoInitialize` skips it (logged, not fatal, like every other
backend that fails to initialize at run time, `pkg/xkms/auto.go:167-176`)
unless tpm2 is the configured `DefaultBackend`, in which case startup fails
closed with `xkms.ErrDefaultBackendNotFound` as described above.

`AutoInitialize` does **not** skip a backend whose key storage it cannot
derive: when `storage.NewPrefixBackend` over `Datastore` fails, it returns
`*xkms.BackendStorageError` (`pkg/xkms/auto.go:156-159`), which names the
backend and wraps the cause, and matches `xkms.ErrBackendStorageUnresolved`
as well as the cause with `errors.Is` (`pkg/xkms/errors_auto.go:58-72`).

### Per-backend configuration

Every backend has two configuration surfaces. The first is the `xkmsd` YAML
section `backends.<name>`: `config.BackendsConfig` (`pkg/config/config.go:1167`),
mapped onto the package `Config` by `pkg/server/backend_<name>.go`. The second
is the SDK map `AutoConfig.BackendConfigs[<name>]`, read by the factory in
`pkg/xkms/register_<name>.go`. A factory takes the keys of the `xkmsd` section
under the same names, and some more; see
[Factory settings](#factory-settings). Every
package `Config` has a `Validate` that its constructor calls first.

A field typed `*types.SecretValue` (AWS `secret_key`, Azure `client_secret`,
Vault `token`, PKCS#11 `pin`, phone `noise_static_key`) must be a `credential://<name>` reference. How
those references resolve is described in
[`../backend-credentials/`](../backend-credentials/engineering.md) and
[`../xkmsd-configuration/engineering.md`](../xkmsd-configuration/engineering.md).

**Key and certificate storage.** The awskms, gcpkms, azurekv and vault
`Config.Validate` methods require both `KeyStorage` (key metadata) and
`CertStorage`. The backend only checks that `CertStorage` is there and writes
no certificate to it; the keystore saves certificates elsewhere, see
[Persistence](#persistence). Neither is a configuration key an operator sets:

- `xkmsd` builds both over the server's shared storage, prefixed `<name>/`
  and `<name>-certs/` (`awsKMSBackendConfig` in
  `pkg/server/backend_awskms.go`, and its gcpkms, azurekv and vault siblings).
- The SDK factories (`pkg/xkms/register_<name>.go`) read `key_storage` and
  `cert_storage`, each a `storage.Backend`. `AutoInitialize` derives both from
  `AutoConfig.Datastore` unless the caller gave them. With neither a
  `Datastore` nor a value, the factory uses in-memory storage, so key metadata
  lasts only as long as the process. A value that is `nil` or not a
  `storage.Backend` fails with `ErrInvalidBackendConfigValue` (`cloudStorage`
  in `pkg/xkms/register_cloud.go`).

#### Factory settings

A factory given the keys of an `xkmsd` section builds the package `Config` that
`xkmsd` builds from it (`TestBuiltinFactories_ReadXkmsdBlockKeys`). The rules
are the same for all nine (`pkg/xkms/register_settings.go`):

- A number may have any type a decoded YAML or JSON document gives it. A
  `json.Number` may spell a whole number in any way JSON has (`2`, `2.0`,
  `2e0`) and is read exactly. A value of another type fails with `ErrInvalidBackendConfigValue`, which names the
  setting. A setting that is absent or null has its default.
- A key the factory does not know is ignored. `enabled` is one: a host that
  calls the factory has decided that. `path` (software, pkcs8), and `vtpm` and
  `reference_signer` (tpm2), are the host's to act on.
- **Secrets.** `pin` and `so_pin` (pkcs11), `secret_key` and `session_token`
  (awskms), `client_secret` (azurekv) and `token` (vault) are taken only as a
  `*types.SecretValue`. A plain string is refused, and the error does not show
  it. The host owns the value and clears it. For pkcs11 and azurekv it must
  stay usable until the backend is closed. For awskms and vault the host may
  clear it when the factory has returned, because their `Config` holds a copy
  as a Go string, which cannot be cleared.
- **Host objects** stand beside the keys. An entry that is nil or of another
  type is refused; leave out what the host does not have. Only
  `credential_source`, which is also a key of the `xkmsd` section, may be null
  and then counts as left out; a nil pointer in it is refused.

| Key | Type | Backend | Without it |
|---|---|---|---|
| `leases` | `leaselock.Leases`, which go-qrdb's coordination service implements | awskms | key changes are serialized in one process only |
| `daos` | `*qrdbsdk.DAOFactory` for the backend's database | tpm2, frost | tpm2 uses `key_storage`; frost keeps its state in memory. frost takes it only with `secret_backend_provider`. |
| `tpm` and `tpm_key_backend` | `tpm2.TrustedPlatformModule` and `store.KeyBackend`, always both | tpm2 | the factory opens the TPM. A TPM the host handed in stays open when the backend is closed. |
| `secret_backend_provider` | `types.SealingKeyProvider` that `secret_backend` names; one of another type is refused | frost | a PKCS#8 backend in memory seals the shares |
| `logger` | `*slog.Logger` | tpm2 | `slog.Default()` |

#### software

| Surface | Keys |
|---|---|
| `xkmsd` | `enabled`, `path` (`pkg/config/config.go:1181`; built at `pkg/server/server.go:1497`) |
| SDK | `path` (type checked only), `key_storage` |

`software.Config` needs `KeyStorage`; `Tracker` is optional
(`pkg/backend/software/config.go:38`). The backend is a facade over two
providers:

- asymmetric keys go to a PKCS#8 provider (`pkg/backend/software/software.go:162`);
- symmetric keys go to the symmetric provider (`software.go:179`).

A nil `Tracker` gets `backend.NewMemoryAEADTracker()` (`software.go:171`). That
in-memory tracker is the only implementation in the repository; see
[`../symmetric-aead/`](../symmetric-aead/engineering.md).

RSA sizes are bounded by `types.ValidateRSAKeySize` to 2048–4096 bits
(`pkg/types/algorithms.go:683`). The symmetric algorithms are AES-128/192/256-GCM,
ChaCha20-Poly1305 and XChaCha20-Poly1305
(`pkg/keyprovider/symmetric/encrypted_data.go:273-291`).

#### pkcs8

| Surface | Keys |
|---|---|
| `xkmsd` | `enabled`, `path` (`pkg/config/config.go:1187`; built at `pkg/server/server.go:1515`) |
| SDK | `path` (type checked only), `key_storage`, `allow_plaintext_keys` |

- **Password protection.** When `KeyAttributes.Password` is set, the key is
  stored as an encrypted PKCS#8 blob (`pkg/keyprovider/pkcs8/pkcs8.go:567`,
  `:701`) via `github.com/youmark/pkcs8` (`:1292`, `:1332`).
- **Key agreement.** `DeriveSharedSecret` (`pkcs8.go:1449`) supports X25519 and
  the NIST curves; `Capabilities` reports `KeyAgreement` and
  `Sealing: true`, and `Import`, `Export`, `SymmetricEncryption` and
  `ECIES: false`. A post-quantum `GenerateKey` is refused with
  `backend.ErrOperationNotSupported`.
- **Sealing.** `Seal` derives an AES-256-GCM key from the private key with
  stdlib HKDF-SHA256 (`pkg/keyprovider/pkcs8/sealer.go:305`).
- **Close.** Every operation after `Close` returns `pkcs8.ErrStorageClosed`
  (`pkg/keyprovider/pkcs8/errors.go:39`).

#### tpm2

| Surface | Keys |
|---|---|
| `xkmsd` | `enabled`, `device_path`, `use_simulator`, `simulator_host`, `simulator_port`, `srk_handle` (default `0x81000001`), `platform-pcrs` (sealing PCR set, default `[7, 11]`; PCR 16 and 23 refused) and `platform-pcr-bank` (default `sha256`) from the embedded `tpm2.PlatformPCRSelection` (`pkg/tpm2/config.go:363`), `vtpm` (`pkg/config/config.go:1193`; mapped at `pkg/server/backend_tpm2.go:111-120`) |
| SDK | `device_path`, `use_simulator`, `simulator_host`, `simulator_port`, `srk_handle`, `platform-pcrs`, `platform-pcr-bank`, `key_storage`, `daos`, `tpm`, `tpm_key_backend`, `logger` (`pkg/xkms/register_tpm2.go`) |

When neither a device nor the simulator is configured, `Validate`
(`pkg/backend/tpm2/config.go:101`) defaults the device to `/dev/tpmrm0`. A
missing device returns `ErrTPMNotAvailable`.
Everything about SRK, sessions, PCR policy, PIN enrollment and NV storage is in
[`../tpm2/`](../tpm2/engineering.md).

#### pkcs11

| Surface | Keys |
|---|---|
| `xkmsd` | `enabled`, `library`, `token` (label), `pin` (`pkg/config/config.go:1262`) |
| SDK | `library`, `token`, `pin`, `config`, `so_pin`, `slot`, `key_storage`, `cert_storage`, `key_dir` (`pkg/xkms/register_pkcs11.go`) |

`xkmsd` only logs in (`pkg/server/backend_pkcs11.go:75`). Initializing a token
with its SO PIN is an operator step. A Nitrokey HSM is detected as a
SmartCard-HSM device (`pkg/pkcs11/manager/detect.go:85-97`). Mechanisms,
session pool and PIN handling are in
[`../pkcs11-backend/`](../pkcs11-backend/engineering.md).

#### awskms

| Surface | Keys |
|---|---|
| `xkmsd` | `enabled`, `region`, `access_key`, `secret_key`, `endpoint`, `key_id`, `credential_source` (`pkg/config/config.go:1276`) |
| SDK | `region`, `access_key`, `secret_key`, `session_token`, `credential_source`, `endpoint`, `key_id`, `mldsa_probe_keys`, `leases`, `key_storage`, `cert_storage` (`pkg/xkms/register_awskms.go`) |

In `xkmsd`, `credential_source` of this and of the two sections below is
`instance` or `preseal` and serves only a seal
([`../sealing-and-barrier/engineering.md`](../sealing-and-barrier/engineering.md)
§"Cloud seal credential"). The backend itself does not read it, and a factory
ignores the two names.

`key_id` names an existing CMK for the barrier seal key. It accepts a key ID,
key ARN, alias name or alias ARN. It serves no other key: the key that seals
FROST shares is created beside it.

`Validate` (`pkg/backend/awskms/config.go:131`) requires a well-formed `region`.
Without a source, the access-key pair must be set together or not at all.

**Credentials.** With `Config.Credentials` set (SDK key `credential_source`, a
`cloudidentity.Source`), each request is signed with the key that source
returns. It is then the only credential used: the static keys are ignored (the
factory checks the type of `secret_key` and `session_token` but does not open
them), and a refusal is returned from the operation instead of trying them or the default
chain (`sourceProvider`, `pkg/backend/awskms/credentials.go`). Without a source,
the access keys are used as static credentials when both are set, with
`session_token` optional. Otherwise the AWS SDK default chain is used, through
`awsconfig.LoadDefaultConfig` (`pkg/backend/awskms/awskms.go:186`).

**Generation.** `asymmetricKeySpec` (`awskms.go:1212-1237`) maps the requested
RSA size to `RSA_2048`, `RSA_3072` or `RSA_4096` and the requested curve to
`ECC_NIST_P256`, `ECC_NIST_P384` or `ECC_NIST_P521` (`awskms.go:1179-1191`),
defaulting to RSA-2048 and P-256. Any other size or curve is rejected with
`ErrInvalidKeySpec`. Symmetric and HMAC keys use `SYMMETRIC_DEFAULT`.

**Signing.** Supported schemes are RSASSA-PSS and PKCS#1 v1.5 with
SHA-256/384/512, and ECDSA with SHA-256/384/512 (`awsSigningAlgorithm`,
`awskms.go:1732`). The signer options choose the scheme and are required; any
other hash is refused with `ErrInvalidAlgorithm`.

**Decryption** (`awskms.go:1784`) is RSA-OAEP with SHA-256 by default, or with
SHA-1 when the OAEP options ask for it. AWS KMS has no PKCS#1 v1.5 decryption.

**Import.** The wrapping key spec is RSA-2048 (`awskms.go:1851`).

#### gcpkms

| Surface | Keys |
|---|---|
| `xkmsd` | `enabled`, `project_id`, `location`, `key_ring`, `credentials_file`, `credential_source` (`pkg/config/config.go:1303`) |
| SDK | `project_id`, `location`, `key_ring`, `credentials_file`, `credential_source`, `mldsa_probe_keys`, `endpoint`, `insecure`, `key_storage`, `cert_storage` (`pkg/xkms/register_gcpkms.go`) |

`Validate` (`pkg/backend/gcpkms/config.go:98`) checks the following:

- project, location and key ring are all required;
- `insecure` requires an `endpoint`;
- a configured `credentials_file` must exist, unless a source replaces it.

**Credentials** (`pkg/backend/gcpkms/gcpkms.go:197-232`):

- With `Config.Credentials` set (SDK key `credential_source`, a
  `cloudidentity.Source`), each request carries the token that source returns
  for the scope `https://www.googleapis.com/auth/cloudkms`, and no other
  credential is used (`tokenSource`, `pkg/backend/gcpkms/credentials.go`).
- Without a source, `CredentialsJSON` takes precedence over `CredentialsFile`.
- With none of them set, Application Default Credentials are used.
- `insecure` disables authentication and uses plaintext gRPC. The source is not
  asked for a token.

`xkmsd` cannot set `endpoint`, `insecure` or `CredentialsJSON`.

**Generation.** RSA keys are PKCS#1 SHA-256 at the requested 2048, 3072 or
4096 bits (`gcpkms.go:1867-1871`). EC keys are P-256 with SHA-256 or P-384
with SHA-384 on the requested curve (`gcpkms.go:1876-1879`). Both default to
RSA-2048 and P-256. Cloud KMS defines no EC_SIGN algorithm on P-521, so P-521
and any other curve are rejected with `ErrUnsupportedCurve`; other RSA sizes are
rejected with `ErrUnsupportedKeySize`. Import (`mapKeyAttributesToAlgorithm`)
uses the same mapping. Symmetric keys use `GOOGLE_SYMMETRIC_ENCRYPTION`
(`gcpkms.go:720`).

**Import.** Import jobs use the `HSM` protection level
(`gcpkms_importexport.go:66`).

**Decryption** needs a key whose Cloud KMS purpose is `ASYMMETRIC_DECRYPT`
(`gcpkms.go:1399`). Asymmetric keys this backend generates have the purpose
`ASYMMETRIC_SIGN`. The padding and hash come from the key's algorithm, not from
the decrypter options.

#### azurekv

| Surface | Keys |
|---|---|
| `xkmsd` | `enabled`, `vault_url`, `tenant_id`, `client_id`, `client_secret`, `allow_local_vault_url`, `credential_source` (`pkg/config/config.go:1319`) |
| SDK | `vault_url`, `tenant_id`, `client_id`, `client_secret`, `credential_source`, `allow_local_vault_url`, `key_storage`, `cert_storage` (`pkg/xkms/register_azurekv.go`) |

`Validate` (`pkg/backend/azurekv/config.go:90`) requires a well-formed
`vault_url`. Without a source, tenant, client ID and client secret must be set
together or not at all.

**Credentials.** With `Config.Credentials` set (SDK key `credential_source`, a
`cloudidentity.Source`), the requests for keys and for secrets carry the token
that source returns for the scope the vault names, and no other credential is
used (`tokenCredential`, `pkg/backend/azurekv/credentials.go`). The service
principal is ignored, and the SDK factory seals no `client_secret`. Without a source,
a complete service principal uses `ClientSecretCredential`
(`pkg/backend/azurekv/azurekv.go:261`). Otherwise `DefaultAzureCredential` is
used (`azurekv.go:320`).

**Generation** (`getKeyParameters`, `azurekv.go:666`). Keys are
software-protected: RSA at the requested 2048, 3072 or 4096 bits, or EC on the
requested P-256, P-384 or P-521 curve. The defaults are RSA-2048 and P-256. Any
other size is refused with `ErrInvalidKeySize`, any other curve with
`ErrInvalidCurve`.
Generated RSA and EC keys allow sign and verify only.

A symmetric key is not a Key Vault key: `GenerateSymmetricKey`
(`pkg/backend/azurekv/azurekv_symmetric.go:43`) makes an AES-128, AES-192 or
AES-256 key in the process and stores it as a Key Vault secret.

**Import.** Imported keys are `RSA-HSM` or `EC-HSM`
(`azurekv_importexport.go:393`, `:398`), EC keys on P-256, P-384 or P-521
(`:450-454`). The wrapping algorithm must be RSA-AES-KEY-WRAP with SHA-1 or
SHA-256; plain RSA-OAEP is refused with `backend.ErrNotSupported`.

**Signing** (`azurekv.go:1217`):

- PS256/384/512 when the signer opts are PSS;
- otherwise RS256/384/512 by hash;
- ES256, ES384 or ES512 for EC keys, fixed by the key's curve. A hash that
  does not belong to the curve is refused with `ErrInvalidAlgorithm`. The
  signature is returned as ASN.1 DER.

**Decryption** (`azurekv.go:1339`) is RSA only:

- RSA-OAEP-256 by default;
- RSA-OAEP for OAEP with SHA-1;
- RSA1_5 when the opts are nil.

#### vault

| Surface | Keys |
|---|---|
| `xkmsd` | `enabled`, `address`, `token`, `namespace`, `mount_path` (default `transit`) (`pkg/config/config.go:1325`) |
| SDK | `address`, `token`, `mount_path` (default `transit`), `namespace`, `tls_ca_file`, `tls_ca_path`, `tls_cert_file`, `tls_key_file`, `key_storage`, `cert_storage` (`pkg/xkms/register_vault.go`) |

`Validate` (`pkg/backend/vault/config.go:70`) requires `address` and `token`.
A TLS client certificate and its key must be set together.

**Authentication.** A Vault token is the only auth method; client
construction is `NewBackend` (`pkg/backend/vault/vault.go:74-120`). The TLS fields
verify the server and present a client certificate at the transport layer.
`namespace` is applied with `SetNamespace` (`pkg/backend/vault/vault.go:104`).
`xkmsd` passes no TLS options.

**Key types** (`vault.go:671`): rsa-2048/3072/4096, ecdsa-p256/p384/p521
and ed25519. Symmetric and BYOK keys are `aes256-gcm96`
(`vault_symmetric.go:112`, `vault_importexport.go:57`).

#### frost

| Surface | Keys |
|---|---|
| `xkmsd` | `enabled`, `secret_backend` (required), `algorithm`, `default_threshold` (default 2), `default_total` (default 3) (`pkg/config/frost.go:49`) |
| SDK | `secret_backend`, `algorithm`, `default_threshold` (default 2), `default_total` (default 3), `participant_id` (default 1, or none with `secret_backend_provider`), `allow_plaintext_keys`, `secret_backend_provider`, `daos` (`pkg/xkms/register_frost.go`) |

In `xkmsd`, `secret_backend` names another enabled backend, which seals the
secret shares. The SDK factory takes that backend as `secret_backend_provider`
and creates the seal key in it as `xkmsd` does, after it has checked that the
provider is of the type `secret_backend` names. Without a provider it holds
everything in memory, so its keys end with the process; `daos` is then refused.
Without a provider it also fails with `pkcs8.ErrPlaintextKeyNotAllowed` unless `allow_plaintext_keys` is
true. See [`../frost-threshold-signing/`](../frost-threshold-signing/).

#### phone

| Surface | Keys |
|---|---|
| `xkmsd` | `enabled`, `transport` (`ble` or `tcp`), `device_address`, `noise_static_key`, `phone_static_key`, `tenant`, `device_id`, `request_timeout` (default 30s), `config_path` (`pkg/config/config.go:1340`) |
| SDK | none: `pkg/xkms` registers no phone factory |

At start-up `xkmsd` only logs that the backend is configured. The backend is
registered when a caller passes a connected sender to
`Server.RegisterPhoneBackend` (`pkg/server/backend_phone.go:82`). The phone is
accepted only while the device-registry record named by `tenant` and
`device_id` is active and bound to the session's peer key.

## Persistence

Backends persist through their own store: a device, a provider, or — for
software and PKCS#8 — files under the configured key directory, held under the
barrier. Certificate blobs go through
`certstore.CertificateStorageAdapter` (`Backend.CertStorage()`), backed by a
go-qrdb `storage.Backend` (`pkg/storage/certadapter.go:35`). All keystores
share that one store, whichever backend holds the key: `xkmsd` uses `certs/` in
its shared storage (`initializeKeyStore` in `pkg/server/server.go`), and
`AutoInitialize` uses a `certs/` view of `AutoConfig.Datastore`
(`createCertStorage` in `pkg/xkms/auto.go`). Without a `Datastore`,
`AutoInitialize` keeps certificates in memory, even when the caller gave a
backend a durable `cert_storage`.

## Test strategy

- **Unit** — `pkg/backend/*_test.go` including `capabilities_test.go`,
  `backend_importexport_test.go`, `backend_symmetric_test.go`; per-backend
  suites in each backend package. `pkg/backend/mocks` provides substitutes.
- **External registration** — `pkg/xkms/extbackend` is a test-only package
  that stands in for an outside module: it registers a backend from `init()`,
  builds it through `AutoInitialize`, addresses it by Key ID, covers every
  refusal, and races registration against lookup under `-race`.
- **Integration** — one directory per backend under `test/integration/`:
  `awskms`, `gcpkms`, `azurekv`, `vault`, `pkcs11`, `pkcs8`, `tpm2`, `quantum`,
  `backend`, `signing`, `crypto`, `frost`. Nearly every file needs the
  `integration` tag. The awskms, gcpkms, azurekv, vault and frost suites and most
  of the pkcs11 files need a tag for the backend or its module as well; the
  awskms, gcpkms and azurekv suites have one file each for the live service,
  under `cloud_integration`.
- **Hardware** — TPM2 suites run against a simulator by default
  (`simulator_host`/`simulator_port` in the config; note that the TPM simulator
  serves exactly one client at a time, so suites must not share it).
- **Fault injection** — `pkg/tpm2` ships simulator fault tests
  (`pkg/tpm2/auth_session_leak_transport_fault_simulator_test.go` is the pattern).

## Observability

Backend selection and resolution are logged with the correlation ID.
`pkg/backend/aead_tracker.go` tracks AEAD invocation counts, which is what
enforces nonce-reuse limits on symmetric backends. Metrics: `pkg/metrics`.

## backend-conformance (planned)

The requirement in full behind the `backend-conformance` row of [SPEC.md](../SPEC.md). It is not complete.

Built today: the exported package `pkg/backend/conformance`. `conformance.Run(t,
conformance.Target{New: ...})` runs a provider through the contract, and the
`pkcs8`, `symmetric` and `quantum` key providers run it in their unit tests. A
backend from another module can call it the same way.

The full requirement:

- One exported package runs a key backend through the `KeyProvider` contract
  and one section per field of its `Capabilities`: a claimed capability that
  fails is a failure, and a denied one must return the typed unsupported
  error.
- Every shipped backend runs it, and a backend registered from another module
  runs it unchanged.
- CI runs it against the software backend, the TPM and PKCS#11 simulators and
  the cloud emulators inside the CI time budget; a scheduled job runs it
  against live AWS, GCP and Azure key services with federated credentials
  (`provider-identity`) only on a free-tier account with a configured spending
  ceiling, and otherwise skips and says so; it uses no paid instance and
  deletes what it created.
- No exported client seam carries a provider SDK type (`awskms.KMSClient`,
  `gcpkms.KMSClient`, `azurekv.KeyVaultClient`, `vault.VaultClient` leave the
  exported surface).
- Builds on `crypto-backends`.

Seams: `backend-registry`, `pq-capability-matrix` and `key-custody-claims`
build on it; go-quicbaas `provider-registry` consumes the registry it proves.

## backend-registry

The detail behind the `backend-registry` row of [SPEC.md](../SPEC.md).

go-quicbaas composes trusted-firmware's xkms adapter by blank import, and go-trusted-platform reaches it only through go-quicbaas.
