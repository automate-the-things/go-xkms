# PKCS#11 Backend — Engineering Contract

> **Status: NORMATIVE** · Feature: `pkcs11-backend` · Repo: `go-xkms` · Last verified: 2026-10-12

All symbols below require `-tags pkcs11` and cgo. See
[`architecture.md`](architecture.md) for the package's place in the stack.

## Configuration — two layers

| Type | Where | Purpose |
|---|---|---|
| `config.PKCS11Config` | `pkg/config/config.go:1262` | The fields exposed in `xkmsd.yaml` |
| `pkcs11.Config` | `pkg/backend/pkcs11/config.go:33` | Full library-level configuration |

`pkg/server/backend_pkcs11.go` maps the first onto the second. Anything not
in the YAML is reachable only by constructing `pkcs11.Config` directly
(library embedding, `xkey`, tests).

### Daemon YAML (`configs/xkmsd.yaml`, commented out by default)

```yaml
# backends:
#   pkcs11:
#     enabled: true
#     library: "/usr/lib/softhsm/libsofthsm2.so"
#     token: "xkms"
#     pin: ""
```

```go
type PKCS11Config struct {
	Enabled bool   `yaml:"enabled"`
	Library string `yaml:"library"`
	Token   string `yaml:"token"`
	Pin     *types.SecretValue `yaml:"pin"`
}
```

`Enabled: true` with an empty `Library` fails config validation
(`"PKCS11 library is required when enabled"`, `pkg/config/config.go:1846`).
`ListEnabledBackends()` reports `pkcs11`. Environment override:
`backends.pkcs11.library` resolves under `XKMS_BACKENDS_PKCS11_LIBRARY`
(the generic `XKMS_<SECTION>_<KEY>` rule — no field-specific override code,
`pkg/config/load.go:283-340`).

### PIN resolution — `*types.SecretValue`, not a plain string

`PKCS11Config.Pin` (and `pkcs11.Config.PIN`/`.SOPIN`,
`pkg/backend/pkcs11/config.go:54,59`) are `*types.SecretValue` — one of the
protected-target fields go-qrdb's `secret.ConfigProcessor` resolves
(`docs/xkmsd-configuration/engineering.md` §"secret-bearing config field"
lists `backends.pkcs11.pin` explicitly). Practically:

- The YAML value must be a `credential://<name>` reference. A literal PIN or
  an empty value fails start-up — `stringToSecretValueHookFunc` decodes it into
  the field's unresolved `Raw` form (`pkg/config/load.go:371`), and
  `resolveConfigSecrets` walks the config resolving every such field before
  the backend sees it.
- `*types.SecretValue` is walked as a single leaf key by
  `registerEnvKeys`/`walkYAMLKeys` (`pkg/config/load.go:294-340`), the same
  as any other config leaf — `backends.pkcs11.pin` resolves under
  `XKMS_BACKENDS_PKCS11_PIN` by the generic rule.
- `nil` is the only way to spell "PIN not configured"; a present-but-empty
  `SecretValue` fails config resolution outright (`pkg/config/load.go:342-348`).
- The resolved plaintext lives in the `SecretValue`'s own go-enclave sealed enclave,
  never a plain Go string, until `types.SecretValueBytes(ctx, c.PIN)`
  (`pkg/backend/pkcs11/config.go:118`) extracts it for the Cryptoki call.

`config.PKCS11Config` still has **no `so-pin` field** — the daemon YAML
cannot configure the SO PIN; it is reachable only via `pkcs11.Config.SOPIN`
when embedding the package directly. `SoftHSMConfig(tokenDir)`
(`pkg/backend/pkcs11/config.go:178`) renders a `softhsm2.conf` whose tokens
live under `tokenDir`.

## `pkcs11.Config` fields (`pkg/backend/pkcs11/config.go:33`)

| Field | YAML | Required | Meaning |
|---|---|---|---|
| `CN` | `cn` | no | Identifier for logs; the daemon sets `"pkcs11-backend"`. |
| `Library` | `library` | **yes** | Path to the Cryptoki `.so`. `Validate()` stats it; missing is `ErrLibraryNotFound`. |
| `LibraryConfig` | `config` | no | Vendor config file path (e.g. SoftHSM's `softhsm2.conf`). |
| `PIN` | `pin` | for use | `*types.SecretValue`, user PIN (`CKU_USER`). Minimum 4 characters once resolved. |
| `SOPIN` | `so-pin` | PIV / init | `*types.SecretValue`, Security Officer PIN or YubiKey management key. Same custody rules as `PIN`. |
| `Slot` | `slot` | no | `*int`. Standard tokens: physical slot number. YubiKey PIV: the PIV slot (`0x9a`/`0x9c`/`0x9d`/`0x9e`). |
| `TokenLabel` | `label` | **yes** | Preferred over `Slot` — slot numbers are not stable across reboots. `Validate()` rejects an empty label. |
| `KeyStorage` | — | **yes** | `storage.Backend` for key **metadata only** — key material stays in the HSM. |
| `CertStorage` | — | **yes** | `storage.Backend` for certificate material. |
| `Tracker` | — | no | `types.AEADSafetyTracker`; defaults to `backend.NewMemoryAEADTracker()`. Production should inject a persistent one. |
| `SessionPoolSize` | `session-pool-size` | no | `<= 0` falls back to `DefaultSessionPoolSize` (8). |

`Validate()` enforces: library path set and present, token label set, PIN/SO
PIN length once resolved, both storage backends non-nil. Convenience
predicates: `IsSoftHSM()` (path contains `libsofthsm`), `IsYubiKeyPIV()`
(path contains `ykcs11`). `String()` masks both PINs.

## Storage wiring (`pkg/server/backend_pkcs11.go`)

```go
pkcs11Backend, err := pkcs11.NewBackend(&pkcs11.Config{
	CN:          "pkcs11-backend",
	Library:     s.config.Backends.PKCS11.Library,
	TokenLabel:  s.config.Backends.PKCS11.Token,
	PIN:         pin,
	KeyStorage:  keyStorage,
	CertStorage: certStorage,
})
```

`pin` is `s.config.Backends.PKCS11.Pin`, or the PIN the `backend_pin` strategy
releases. `keyStorage` and `certStorage` are the prefixes `pkcs11/keys/` and
`pkcs11/certs/` of the shared datastore (`openPKCS11Backend`,
`pkg/server/backend_pkcs11.go:75`). `KeyStorage` receives only JSON metadata — the
only writer is `ImportKey`, recording handle, CN, key type, algorithm, store
type, and an `imported: true` marker. `openPKCS11Backend` calls `Login()`,
not `Initialize()` — token SO-initialization is an operator action, not a
boot action; without `Login()` every operation fails with
`ErrNotInitialized`.

Certificates can additionally live inside the token: `CertStorageConfig`
(`cert_config.go`) has modes `External` (default), `Hardware`, `Hybrid`.
`External`/`Hybrid` both require `ExternalStorage`; `Hardware`/`Hybrid` both
require `EnableHardwareStorage`.

## Mechanism map

| Operation | Mechanism | Source |
|---|---|---|
| RSA key pair generation | `CKM_RSA_PKCS_KEY_PAIR_GEN` | `signer_rsa.go:454` |
| RSA PKCS#1 v1.5 sign | `CKM_RSA_PKCS` (DigestInfo prefix built in software) | `signer_rsa.go:146` |
| RSA-PSS sign | `CKM_RSA_PKCS_PSS` | `signer_rsa.go:192` |
| RSA PKCS#1 v1.5 decrypt | `CKM_RSA_PKCS` | `signer_rsa.go:227` |
| RSA-OAEP decrypt | `CKM_RSA_PKCS_OAEP` | `signer_rsa.go:277` |
| EC key pair generation | `CKM_EC_KEY_PAIR_GEN` | `signer_ecdsa.go:319` |
| ECDSA sign | `CKM_ECDSA` (raw R‖S, re-encoded to ASN.1 DER) | `signer_ecdsa.go:105` |
| Ed25519 key pair generation | `CKM_EC_EDWARDS_KEY_PAIR_GEN` (0x1055), `CKA_EC_PARAMS` = OID 1.3.101.112 | `pkcs11.go:1847` |
| Ed25519 sign | `CKM_EDDSA` (0x1057) over the full message | `pkcs11.go:2680` |
| ML-DSA key pair generation | `CKM_ML_DSA_KEY_PAIR_GEN` | `pkcs11.go:1563` |
| AES key generation | `CKM_AES_KEY_GEN` | `pkcs11.go:1925` |
| AES-GCM encrypt/decrypt | `CKM_AES_GCM` | `pkcs11_symmetric.go:438,568` |
| ECDH key agreement | `CKM_ECDH1_DERIVE` with `CKD_NULL` | `pkcs11_ecdh.go:365` |
| Hybrid key import, in one step | `CKM_RSA_AES_KEY_WRAP`, where the token lists it with `CKF_UNWRAP` | `rsa_aes_params.go` |
| Hybrid key import, second of two steps | `CKM_AES_KEY_WRAP_PAD` | `pkcs11_importexport.go:638` |
| Random | `C_GenerateRandom` | `pkcs11.go:1117` |

## Key generation and algorithm limits

`GenerateKey(ctx, attrs)` dispatches on `attrs.QuantumAttributes` first, then
`attrs.KeyAlgorithm`. RSA defaults key size to 2048; `GenerateRSAWithSize`
refuses a size below 2048 or above 4096 (`types.ValidateRSAKeySize`). ECDSA defaults to P-256; an unrecognized
curve OID is `ErrUnsupportedKeyAlgorithm`. Ed25519 requires PKCS#11 v3.0
Edwards support (SoftHSM ≥ 2.6) and is rejected on YubiKey PIV. ML-DSA is
refused unless `probeQuantumMechanisms` saw both the key-pair-gen and the
signing mechanism, the token's key size range covers the requested parameter
set, and the token gives the public key (`CKA_VALUE`) of an ML-DSA key. No
mechanism query tells the last one, so `givesMLDSAPublicKeys` reads it from an
ML-DSA key on the token, or else from a session key pair (`CKA_TOKEN=false`) it
generates for this and destroys at once. A token that refuses the session pair
and holds no ML-DSA key leaves it open: the sets stay declared, as the token
lists them, and the first `GenerateKey` whose pair has no public key destroys
the pair, returns `ErrUnsupportedKeyAlgorithm` with `backend.ErrNotSupported`
and withdraws the sets. ML-KEM keys are always refused (`generateQuantumKey`).
`Capabilities().QuantumSigning` follows the same probe; `.KeyEncapsulation` is
always false. AES accepts 128/192/256 bits only. Generated key pairs are
`CKA_TOKEN=true`, `CKA_PRIVATE=true`, `CKA_SENSITIVE=true`.

An RSA key has one role: it works on data or on keys, never on both, and a
token such as OP-TEE's refuses a template that mixes the two. A caller's key
signs, verifies, encrypts and decrypts, and is made with `CKA_WRAP` and
`CKA_UNWRAP` false. The backend's own wrapping key is described below. A key
made by an earlier release keeps the attributes it has and goes on working.

## Signing, decryption, symmetric, ECDH — see the mechanism map above for the wire mechanism; behavioral notes:

- `Verify(attrs, digest, signature)` (`pkcs11.go:2060`) verifies RSA,
  ECDSA and Ed25519 **in software** from the public key read back off the
  token, and ML-DSA on the token with `C_Verify` (`verifyPublicKey`,
  `:2090-2109`). RSA-PSS and OAEP map SHA-1/224/256/384/512 to their
  `CKM_`/`CKG_MGF1_` pair (`signer_rsa.go:40-46`).
- ML-DSA `Sign` finds the private key by `CKA_ID` in the signing session,
  requires that the public key beside it is the signer's, and checks the
  signature in software (`mldsaVerifier`) before it returns it. The two halves
  under one `CKA_ID` can be from different pairs, and the token need not say
  whose a private key is: `CKA_PUBLIC_KEY_INFO` is optional, and empty on
  SoftHSM. A mismatch is `backend.ErrKeyNotFound`.
- AES-GCM: nonce fixed at 12 bytes; tag length defaults to 16 bytes,
  accepts 12–16 (`resolveGCMTagSize`); every encrypt consults
  `types.AEADSafetyTracker` (byte budget, then nonce uniqueness) before the
  operation reaches the token. `aesGCMAlgorithms` (`pkcs11_symmetric.go:842-846`)
  lists the AEAD algorithms; the cipher path also admits CBC, CBC-PAD and ECB
  (`requireCipherMechanism`, `:162-189`).
- ECDH (`DeriveKeyECDH`): rejects a cross-curve peer with `ErrCurveMismatch`;
  the KDF from `kdfParams` runs **in software** after `C_DeriveKey`
  produces the raw shared secret. The derived object is created
  non-sensitive so its value can be read (`pkcs11_ecdh.go:374-375`);
  `SupportedCurves` is at `:66-125`. Generated EC private keys carry
  `CKA_DERIVE=true` (`signer_ecdsa.go:308`), so they are usable as ECDH base
  keys on a conforming token.
- `GenerateRandom` (`pkcs11.go:1102-1127`) draws from `C_GenerateRandom`.
  `Get`/`Save` return `backend.ErrNotSupported` (`pkcs11.go:578-605`): key
  material stays in the token. The provider's `RotateKey` (replacement in place)
  is `ErrOperationNotSupported`; the service rotates to a new version under a
  new name (`XKMSService.RotateKey`) and does not call it.
- `DeleteKey` destroys the objects and then confirms they are gone
  (`verifyKeyRemoved`, `pkcs11.go:756-768`). `ListKeys` (`:833`) pages
  `C_FindObjects` in batches with no upper bound on the count
  (`findAllObjects`, `:629-653`).

## Import/export ceremony

`GetImportParameters -> WrapKey (host) -> ImportKey (C_UnwrapKey, in HSM)`;
`ExportKey (C_WrapKey, in HSM)`. `GetImportParameters` finds or creates a
persistent RSA-4096 wrapping key pair labeled `go-xkms-wrapping-key`
(no expiry — the key lives in the token). Accepted import algorithms:
`RSAES_OAEP_SHA_1`, `RSAES_OAEP_SHA_256`, `RSA_AES_KEY_WRAP_SHA_1`,
`RSA_AES_KEY_WRAP_SHA_256`. `ExportKey` accepts only the two `RSAES_OAEP`
algorithms. The hybrid blob is
`[4-byte length][wrapped AES key][wrapped key material]`
(`pkcs11_importexport.go:529`), whatever the token does with it.

At login the backend reads, beside the mechanism list, the flags of the
mechanisms that move keys (`probeKeyTransport`, `rsa_aes_params.go`).
`importKeyHybrid` follows what the token lists:

| The token lists | The two `RSA_AES_KEY_WRAP` algorithms |
|---|---|
| `CKM_RSA_AES_KEY_WRAP` with `CKF_UNWRAP` | One `C_UnwrapKey` with that mechanism, on the blob without its length. The import never brings the AES key to host memory. |
| Not that, but OAEP decryption and `CKM_AES_KEY_WRAP_PAD` with `CKF_UNWRAP` | Two steps: the token decrypts the AES KEK to host memory, takes it back as a session object, unwraps the target with it and destroys it. The host copy is wiped after use (`unwrapWithEphemeralKEK`, `:614-646`). |
| Neither | `GetImportParameters` and `ImportKey` return `backend.ErrOperationNotSupported`. |

The mechanism list does not say which types of key a token unwraps. OP-TEE's
token takes in secret keys and RSA private keys, and answers
`CKR_GENERAL_ERROR` for every other private key. A failing token returns that
code too, so the backend does not interpret it. It knows the token by the
manufacturer `Linaro` and the model `OP-TEE TA` in `C_GetTokenInfo`
(`unwrapsRSAPrivateOnly`), and `checkImport` refuses an EC key, or any other
private key that is not RSA, with `backend.ErrOperationNotSupported` under
every algorithm: `GetImportParameters` before it makes the wrapping key,
`ImportKey` before it opens a session. An EC key is made in the token instead.
`Capabilities().Import` stays true there.

`Capabilities().Import` is false when the token has no way to import, and
`Capabilities().Export` when it does not wrap with `CKM_RSA_PKCS_OAEP`;
`ExportKey` then returns `backend.ErrOperationNotSupported`. Before the first
login the token has not been asked, and both are true. SoftHSM 2.7.0 lists the
one step and 2.6.1 does not; OP-TEE lists the one step, and no export.

The wrapping key follows the same answer. Where the token unwraps in one step
the key is made to unwrap and for nothing else. Where it does not, the key
also decrypts, which the two steps need. An existing wrapping key is kept as
it is. The wrapping key is
`wrappingKeyLabel`/`wrappingKeySize` (`:47-50`). An imported key that cannot
be given its `CKA_LABEL`/`CKA_ID` is destroyed and reported as
`ErrImportedKeyUnaddressable` (`:57`). `UnwrapKey` deliberately
returns `backend.ErrNotSupported` — unwrapping only happens inside the HSM
during `ImportKey`. `ExportKeyMaterial` is restricted to `CKO_SECRET_KEY`;
`GenerateSecretKey` hard-codes `CKA_EXTRACTABLE=false`, so generated AES
keys can never be exported this way.

## Security: `CKA_SENSITIVE` vs `CKA_EXTRACTABLE`

Per PKCS#11 §4.9 Table 30: `CKA_SENSITIVE=CK_TRUE` means the value is never
revealed in plaintext (`C_GetAttributeValue(CKA_VALUE)` fails; the key can
still be wrapped). `CKA_EXTRACTABLE=CK_TRUE` means the key **may be
wrapped** (`C_WrapKey` permitted — not plaintext export).
`CKA_EXTRACTABLE=CK_FALSE` means the key can never leave the token in any
form. The import template writes both explicitly rather than trusting token
defaults, because `C_UnwrapKey`'s §5.18.4 default `CKA_EXTRACTABLE` is
`CK_TRUE` and the secret-key table's `CKA_SENSITIVE` default is `CK_FALSE`
— SoftHSM2 is stricter than the spec requires, so a template relying on
defaults would pass CI and silently import a plaintext-readable key on a
conforming HSM. `attrs.Exportable=false` at import time is permanent.
`GenerateSecretKey` sets `CKA_SENSITIVE=true` and `CKA_EXTRACTABLE=false`
(`pkcs11.go:1921-1922`); `generateRSAKeyPair`/`generateECDSAKeyPair` set both
explicitly too (`generatedKeySensitive`/`generatedKeyExtractable`,
`signer_rsa.go:439-440`). YubiKey PIV templates omit them because the slot
sets them (`signer_rsa.go:377-381`).

## Sealing

The backend is a `types.Sealer` (`sealer.go:30`): `CanSeal` (`:34`) is true once
initialized, `Seal` (`:75`) encrypts with AES-GCM under a token-resident key
named by `opts.KeyAttributes`, and `Unseal` (`:164`) reports a tampered
ciphertext as `types.ErrSealedDataAuthentication` only for a return code that
names the ciphertext (see the SoftHSM section below).

## Errors (representative, not exhaustive)

`ErrLibraryNotFound`, `ErrNotInitialized`, `ErrAlreadyInitialized`,
`ErrSOPINRequired`, `ErrUnsupportedKeyAlgorithm`, `ErrCurveMismatch`,
`ErrInvalidKeyAttributes`, `ErrInvalidNonceLength`, `ErrInvalidTagSize`,
`ErrInvalidTagLength`, `ErrAttestationUnsupported`,
`ErrNoDeviceAttestationKey`, `ErrDeviceCertificateNotFound`,
`ErrSessionPoolNilContext`, `ErrSessionPoolOpen` (`errors.go:88`, `:91`),
`ErrImportedKeyUnaddressable`,
`backend.ErrNotSupported`, `backend.ErrKeyNotExportable`,
`backend.ErrAsymmetricKeyExportNotAllowed`,
`backend.ErrOperationNotSupported` (`RotateKey`; `Capabilities().KeyRotation
== false`; import and export on a token without the mechanisms; import of a
private key other than RSA on OP-TEE's token).

## SoftHSM version — 2.7.0, built from a pinned release

Every image and workflow in this repository that runs PKCS#11 tests or ships
SoftHSM — `Dockerfile.ci`, the devcontainer (and its `Dockerfile.virt-piv`),
the integration-test image `Dockerfile`, the SoftHSM sidecar
(`test/docker/softhsm`), the `test/integration/{pkcs11,pkcs11/module,
acmeadmin,storage}` images, the published runtime images
(`Dockerfile.{server,rest,grpc,mcp,quic,cli}` and the one `release.yml`
generates), and the `ci.yml` jobs that initialize a token — builds SoftHSM
**2.7.0** with `scripts/build-softhsm.sh` instead of installing the
distribution package (2.6.1 on Debian bookworm and Ubuntu 24.04). Images
that only compile (`Dockerfile.builder`, the build stages, `release.yml`'s
binary legs) carry no SoftHSM at all: the xkms binaries `dlopen()` a PKCS#11
module at run time and link nothing from SoftHSM.

The script is the one pin: `SOFTHSM_VERSION` and the SHA-256 of the upstream
release archive
(`https://github.com/softhsm/SoftHSMv2/archive/refs/tags/2.7.0.tar.gz`), checked
before anything is extracted. It installs at Debian's paths
(`/usr/lib/softhsm/libsofthsm2.so`, `/usr/bin/softhsm2-util`,
`/etc/softhsm/softhsm2.conf`, tokens under `/var/lib/softhsm/tokens`) — the
Alpine sidecar passes `/usr/local` as its prefix, as before — so no test,
config or path changed. Builds whose context cannot reach `scripts/`
(`build/docker/devcontainer/`, `test/docker/softhsm/`) receive it as the named build
context `softhsm-pin` from their compose file. The module is stripped and
built with the file object store only, the one every token here uses.

The images built from the repository root compile it in a stage named
`softhsm` and copy `/build/softhsm-install/` from it. The stage is the same in
each of those Dockerfiles, instruction for instruction, so BuildKit compiles
SoftHSM once per builder and reuses the layer for the next image
(`internal/buildgates/softhsm_stage_test.go` fails when one differs). The
toolchain image (`build/docker/devcontainer/Dockerfile`), the sidecars on
another base image and `release.yml`'s generated Dockerfile build it in a stage
of their own.

**Why 2.7.0 is the minimum.** On an AES-GCM tag mismatch SoftHSM 2.6.1's
`C_Decrypt` returns `CKR_GENERAL_ERROR`, the code PKCS#11 reserves for an
unrecoverable token error; 2.7.0 returns `CKR_ENCRYPTED_DATA_INVALID`. This
backend reports a ciphertext refusal as sealed-data authentication only for
a code that names the ciphertext, never for `CKR_GENERAL_ERROR`, so PKCS#11
tamper is classified only on SoftHSM ≥ 2.7.0 (or a token that answers with
`CKR_ENCRYPTED_DATA_INVALID`, `CKR_ENCRYPTED_DATA_LEN_RANGE`,
`CKR_AEAD_DECRYPT_FAILED` or, from `C_Decrypt`, `CKR_SIGNATURE_INVALID`; the
table is `ckr.NamesCiphertext` in `pkg/pkcs11/ckr`). Unchanged between the two releases: RSA-OAEP is
still SHA-1 only (see `docs/password-vault/engineering.md`).

`TestSupportedSoftHSM_ReportsTamperAsSealedDataAuthentication`
(`pkg/backend/pkcs11/softhsm_tamper_test.go`, `pkcs11` tag) is the proof on
the images: it requires the token to be SoftHSM 2.7.0 or later — failing,
with the script's name, on an image that regressed to 2.6.x — and then that
a flipped ciphertext, tag or nonce, a truncated or extended ciphertext, a
mismatched or omitted AAD and a foreign key each fail `Unseal` with
`types.ErrSealedDataAuthentication` and the token's own
`CKR_ENCRYPTED_DATA_INVALID`.

`test/scripts/softhsm-pin.test.sh` (run by `make test-scripts`) fails if any
Dockerfile, compose file, workflow or script installs a `softhsm2` /
`libsofthsm2` package, if a Dockerfile that uses SoftHSM does not build it
with the script, if a workflow runs `softhsm2-util` without it, or if the
script would accept an archive that does not hash to the pin. To bump:
change `SOFTHSM_VERSION` and `SOFTHSM_SHA256` in the script (the header
says how to take the hash) and confirm the release still answers a GCM tag
mismatch with a code `ciphertextRejections` lists.

## Testing (Makefile targets, verified current)

| Target | Layer |
|---|---|
| `make integration-test-pkcs11-backend` (alias `integration-test-pkcs11`) | This backend, against SoftHSM2 in Docker (`test/integration/pkcs11`) |
| `make integration-test-pkcs11-barrier` | The barrier PIN sealed to a TPM, across a restart (SoftHSM2 and a TPM simulator in Docker) |
| `make integration-test-pkcs11-optee` | This backend, against OP-TEE's token on an emulated Armv8-A machine (`test/integration/pkcs11/optee`); see [OP-TEE's token](#op-tees-token) |
| `make integration-test-pkcs11-module-all` | The provider module — a different layer, see architecture.md |
| `make integration-test-pkcs11-android-signing` | The provider module: signs an App Bundle and an APK with a key held in xkmsd, through Java's SunPKCS11 provider. It starts its own xkmsd and is not part of `integration-test-pkcs11-module-all` |
| `make coverage-pkcs11` | `./test/integration/pkcs11/...` + `./pkg/backend/pkcs11/...`, requires SoftHSM |
| `make test-quantum-pkcs11` | ML-DSA/ML-KEM capability detection and ML-DSA key generation |
| `make test-pkcs11-tagged` | The `pkcs11`-tag-gated unit suites against SoftHSM2 |

The client suite's Docker environment
(`test/integration/pkcs11/docker-compose.yml`) sets
`PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so`,
`PKCS11_TOKEN_LABEL=test-token`, `PKCS11_PIN=1234`, and initializes the
token before running
`go test -tags='integration pkcs11 codec_cbor codec_json codec_msgpack' ./test/integration/pkcs11`.

### OP-TEE's token

`make integration-test-pkcs11-optee` runs this backend against the PKCS#11
trusted application of OP-TEE, through OP-TEE's client library `libckteec`.
OP-TEE needs an Arm secure world, so the target boots an emulated one: QEMU's
Armv8-A machine, from the fixture image that go-enclave builds and publishes.
Docker is all the host has to have besides Go and an arm64 cross compiler; it
needs no KVM and no Arm hardware.

- **The image** is `OPTEE_FIXTURE_IMAGE` in `scripts/tool-pins.sh`, by digest.
  It holds the built machine, so a run builds no firmware. The container has
  no network.
- **The test program** is `test/integration/pkcs11/optee`, built on the host
  for arm64 with cgo. `PKCS11_OPTEE_CC` names the compiler, by default
  `aarch64-linux-gnu-gcc` (Debian and Ubuntu: `gcc-aarch64-linux-gnu` and
  `libc6-dev-arm64-cross`). The program must not ask for a newer C library
  than the guest's, 2.40.
- **`scripts/pkcs11-optee.sh`** runs in the container. It shares a directory
  with the guest, boots the machine and runs the program in it. A run passes
  only when the guest reports status 0, `PASS` and at least one passed test,
  and no `FAIL`.
- **The token's storage** is `/var/lib/tee` in the guest, whose file system is
  in memory. So each run finds tokens that no one has initialized, and nothing
  of a token remains after it.
- **`import_test.go`** imports an RSA and an AES key in one step, with SHA-256
  and with SHA-1, uses each in the token, and checks that the import of an
  ECDSA key and an export are refused.
- **`testdata/mechanisms.golden`** records every mechanism the token lists,
  with its key sizes and flags. When a new OP-TEE release changes the list,
  `TestMechanismList_OnOPTEE` prints each line that differs, in the form the
  file has.
- **An altered ciphertext.** By its source, the token answers
  `CKR_SIGNATURE_INVALID` from `C_Decrypt` when an AES-GCM ciphertext, its tag
  or its additional data was altered, and `CKR_ENCRYPTED_DATA_LEN_RANGE` when
  the input is shorter than the tag. Both are `ErrCiphertextRejected`, and
  `types.ErrSealedDataAuthentication` through `Unseal`. The backend refuses a
  tag of the wrong length itself, so the second value is not expected through
  it. From `C_Verify`, `CKR_SIGNATURE_INVALID` remains
  `backend.ErrSignatureInvalid`. `TestDecrypt_AlteredOnOPTEE` and
  `TestUnseal_AlteredOnOPTEE` make each alteration in the machine and log the
  value the token gave.

The boot and the tests take two to four minutes on a busy host without KVM.
The first run also downloads the image, which is several GB.

The CI job `pkcs11-optee` runs the target on every push to main, every night,
and for a pull request that changes the backend, the suite, the target or the
job (`scripts/pkcs11-optee-selected.sh`). A merge group does not boot the
machine. CI Gate accepts a skipped job only when the script answered `false`.
