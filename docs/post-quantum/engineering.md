# Post-Quantum Cryptography — Engineering Contract

> **Status: NORMATIVE** · Feature: `post-quantum` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface

### `pkg/keyprovider/quantum` — the key-provider backend

- `New(store storage.Backend) (*QuantumBackend, error)` and
  `NewWithConfig(store storage.Backend, config *Config) (*QuantumBackend,
  error)` (`backend.go:149-170`). `Config.Tracker types.AEADSafetyTracker`
  is optional; nil selects `backend.NewMemoryAEADTracker()`.
- `QuantumBackend` methods: `Type() types.BackendType` (returns
  `types.BackendTypeQuantum`), `Capabilities()`, `GenerateKey`, `GetKey`,
  `DeleteKey`, `ListKeys`, `Signer`, `Decrypter` (always
  an error matching both `ErrKeyNotDecrypter` and
  `backend.ErrOperationNotSupported`), `RotateKey`, `Close` (`backend.go`).
  `Capabilities()` reports `Keys: true, Signing: true, KeyRotation: true,
  QuantumSigning: true, KeyEncapsulation: true`, and `Import: false,
  Export: false, KeyAgreement: false, Decryption: false,
  SymmetricEncryption: false, ECIES: false, HardwareBacked: false`: the
  backend implements neither `backend.ImportBackend` nor
  `backend.ExportBackend`. `conformance_test.go` holds it to these claims.
- `GenerateKey` requires `attrs.QuantumAttributes != nil`
  (`ErrInvalidQuantumAttributes` otherwise) and dispatches on
  `attrs.QuantumAttributes.Algorithm.IsSignature()` /
  `.IsKEM()` (`backend.go:213-281`). It generates ML-DSA-44/65/87 and
  ML-KEM-768/1024; ML-KEM-512 gives `ErrUnsupportedAlgorithm`.
- `MLDSAPrivateKey` (`signer.go:71-160`): implements `crypto.Signer`
  (`Public() crypto.PublicKey`, `Sign(io.Reader, []byte,
  crypto.SignerOpts) ([]byte, error)`), plus `Verify(message, signature
  []byte) (bool, error)`, `Clean()`, `ExportSecretKey() []byte` (the
  32-byte seed). `Sign` takes the message, not a digest: options that name a
  hash give `ErrSigningFailed`. The caller wipes what `ExportSecretKey`
  returns.
- `MLKEMPrivateKey` (`signer.go:179-401`): `Public()`,
  `Encapsulate(recipientPublicKey []byte) (ciphertext, sharedSecret
  []byte, error)`, `Decapsulate(ciphertext []byte) (sharedSecret []byte,
  error)`, `Encrypt`/`Decrypt`/`EncryptWithAAD`/`DecryptWithAAD` (ML-KEM
  encapsulation + AES-256-GCM over the shared secret), `Clean()`,
  `ExportSecretKey() []byte` (the 64-byte seed). Does **not** implement
  `crypto.Decrypter`.

### `pkg/quantum/*` — per-algorithm primitives

Six ML-KEM and ML-DSA packages, one per (algorithm, parameter set) pair, each exporting `New()
(*T, error)`, `Create(seed []byte) (*T, error)`, `Clean()`,
`ExportSecretKey() []byte`, and the operation methods for its family
(`GenerateKeyPair`/`Encapsulate`/`Decapsulate` for KEM;
`GenerateKeyPair`/`Sign`/`Verify` for signature — see each package's
`*_test.go` for the exact signature methods, which mirror
`crypto.Signer`-shaped calls without importing `crypto`):

| Package | `AlgorithmName` | `SeedSize` | Backing |
|---|---|---|---|
| `pkg/quantum/mlkem512` | `"ML-KEM-512"` | `mlkem512.KeySeedSize` (64) | `cloudflare/circl` |
| `pkg/quantum/kyber768` | `"ML-KEM-768"` | `mlkem.SeedSize` (64) | stdlib `crypto/mlkem` |
| `pkg/quantum/mlkem1024` | `"ML-KEM-1024"` | `mlkem.SeedSize` (64) | stdlib `crypto/mlkem` |
| `pkg/quantum/dilithium2` | `"ML-DSA-44"` | `mldsa.PrivateKeySize` (32) | stdlib `crypto/mldsa` |
| `pkg/quantum/mldsa65` | `"ML-DSA-65"` | `mldsa.PrivateKeySize` (32) | stdlib `crypto/mldsa` |
| `pkg/quantum/mldsa87` | `"ML-DSA-87"` | `mldsa.PrivateKeySize` (32) | stdlib `crypto/mldsa` |

Of these six, only `mlkem512.New`/`Create` gate on `crypto/fips140.Enabled()`
and return `ErrFIPSMode`; the other five packages carry no FIPS check of their
own because their stdlib callee refuses unsupported algorithms itself.

`pkg/quantum/slhdsa` is one package for all twelve parameter sets of FIPS 205,
over `cloudflare/circl`. Every constructor takes a `ParameterSet`, whose value
is the standard name (`slhdsa.SHA2_128s` is `"SLH-DSA-SHA2-128s"`); there is no
default, and any other name is refused with `ErrInvalidParameterSet`.

- `New(set) (*SLHDSA, error)`, then `GenerateKeyPair() ([]byte, error)`,
  creates a key; `Create(set, secretKey) (*SLHDSA, error)` restores one from
  `ExportSecretKey()`. The exported form is the whole FIPS 205 private key
  (64, 96 or 128 bytes), not a seed. `Create` computes the public root again,
  at the cost of one key generation, and refuses a key whose public half is not
  its own with `ErrInvalidSecretKey`.
- `ExportSecretKey() ([]byte, error)` returns a copy the caller must wipe. It
  returns `ErrNotInitialized` when the instance holds no key, and the cause
  when the sealed key cannot be read. The six packages above return only a
  slice.
- `Sign(message, contextString) ([]byte, error)` makes a hedged signature of
  the message itself (pure SLH-DSA; there is no pre-hash form). Each call opens
  the sealed private key and builds a CIRCL key for that call alone; when the
  sealed key cannot be opened it returns `ErrSignatureFailed` with the cause.
- `ParsePublicKey(set, publicKey) (*PublicKey, error)` and `PublicKey()` return
  the type that verifies: `Verify(message, signature, contextString) (bool,
  error)`. A context string above 255 bytes is refused with
  `ErrContextTooLong`.
- `New`, `Create` and `ParsePublicKey` return `ErrFIPSMode` in FIPS mode, so
  verification is refused there too.

Every package's `Clean()` is safe to call more than once, on a zero value,
and on a nil receiver — callers do not need to guard it. Every seed is held
in an `sdk/go/secure.Secret` mlocked enclave, opened only for the instant
`ExportSecretKey` needs it, and wiped by `Clean`.

An SLH-DSA private key is held in such a `Secret` too, and an `SLHDSA` keeps it
nowhere else: once the secret is destroyed, the instance can neither sign nor
export. `Sign` and `ExportSecretKey` open it and destroy the opened buffer
before they return. CIRCL has no way to wipe a key, so the copies it makes on
the heap while it generates, restores (`Create`) or signs are only dropped:
they stay in memory until the garbage collector reuses it. `Clean` does not
reach them.

`pkg/quantum/hsslms` (`AlgorithmName` `"HSS-LMS"`) verifies HSS/LMS signatures
and does nothing else: no key generation, no signing, no seed.

- `ParsePublicKey(data []byte) (*PublicKey, error)` reads the RFC 8554
  encoding and keeps no reference to `data`. `PublicKey` has no exported field
  or method: it is made here and given to `Verify`.
- `Verify(pk *PublicKey, message, signature []byte) error` returns nil only for
  a valid signature.
- Both return `ErrFIPSMode` in FIPS mode.

`quantum.HSSPublicKey` (`pkg/keyprovider/quantum/hss.go`) carries the algorithm
name and the encoded key, and its `HSS()` returns the `hsslms.PublicKey`.
`QuantumBackend` generates, stores and returns no HSS/LMS key.

## Invariants

- **Seed reconstruction is exact.** `GetKey`/`Create` given the same seed
  bytes produce byte-identical key pairs. Nothing in this codebase re-derives
  a quantum key from anything other than its stored seed.
- **A generated key that is never handed to the caller is cleaned.**
  `QuantumBackend.GenerateKey` defers `cleanPrivateKey` and only skips it
  once the key is about to be returned (`backend.go:244-249`, `:279`);
  `RotateKey` cleans the intermediate key it generates unconditionally,
  because it is never returned to any caller (`backend.go:690-694`).
- **`Decrypter` never succeeds.** Calling code must not assume every
  `types.KeyProvider` backend answers `Decrypter`; the quantum backend
  documents ML-KEM's KEM/decryption split by refusing outright rather than
  approximating it.
- **The byte count of `MLKEMPrivateKey.Encrypt` is best-effort
  in-memory.** See "What is absent" below before relying on it across a
  restart.

## Errors

Both `pkg/quantum/*` (per-package, e.g. `mlkem512.ErrInvalidSeed`) and
`pkg/keyprovider/quantum` (`errors.go`) declare typed sentinel `error`
values, never inline `fmt.Errorf`. The backend-level sentinels:

| Sentinel | Meaning |
|---|---|
| `ErrStorageClosed` | operation attempted after `Close()` |
| `ErrKeyNotSigner` | non-ML-DSA key asked to sign |
| `ErrKeyNotDecrypter` | `Decrypter()` called at all |
| `ErrUnsupportedAlgorithm` | the backend does not generate or load this algorithm (ML-KEM-512 included); from `HSSPublicKey.HSS`, a name other than `HSS-LMS` or an encoding `hsslms` refuses |
| `ErrInvalidQuantumAttributes` | `attrs.QuantumAttributes == nil` |
| `ErrSigningFailed` | ML-DSA signing failure |
| `ErrVerificationFailed` | declared; nothing in the package returns it |
| `ErrEncapsulationFailed`, `ErrDecapsulationFailed` | ML-KEM operation failure |
| `ErrNotInitialized` | operation on a `Clean()`-ed or zero-value key |

`ErrFIPSMode` exists only in `pkg/quantum/mlkem512`, `pkg/quantum/slhdsa` and
`pkg/quantum/hsslms`; the sibling packages have no equivalent because they never
refuse independently of their stdlib callee.

`pkg/quantum/hsslms` tells its refusals apart: `ErrInvalidPublicKey` and
`ErrMalformedSignature` (encoding, and a signature with an approved type code
other than its key's), `ErrUnsupportedParameterSet` (a type code that is not
approved, in a key or a signature, or a mix of hash functions),
`ErrInvalidSignature` (well formed, but not a signature over this message by
this key) and `ErrFIPSMode`.

## Configuration

There is no YAML/config-file surface: `Config{Tracker
types.AEADSafetyTracker}` is a Go struct literal passed to
`NewWithConfig`, not a parsed file. The backend registers into the server's
`xkms.BackendType` registry under the constant `xkms.BackendQuantum =
"quantum"` (`pkg/xkms/registry.go:67-69`) via `pkg/xkms/register_quantum.go`,
whose factory `newQuantumKeyProvider` takes a `map[string]interface{}`
config and ignores it — "Configuration keys are reserved for future use"
(`register_quantum.go:33-39`). It builds the backend on in-memory storage, so
the keys of a server's `quantum` backend do not survive a restart.

**Documentation-vs-code mismatch worth flagging precisely**: both
`register_quantum.go`'s package comment ("This file is only compiled when
the 'quantum' build tag is specified") and `registry.go`'s comment on
`BackendQuantum` ("Requires build tag: quantum") describe a build
constraint that does not exist in this file. `register_quantum.go` carries
no `//go:build` line, and `go list -f '{{.GoFiles}}' ./pkg/xkms/` includes
it unconditionally — the quantum backend is always compiled into `pkg/xkms`
and always registered, contrary to what both comments say. This mirrors the
identical, already-acknowledged situation in
`pkg/pkcs11/module/mechanism_v32.go:39-50` ("No such tag exists — every
`*_quantum.go` file in this package compiles unconditionally").

## What is absent, half-built, or misdescribed

- **SLH-DSA is a Go package only.** `pkg/quantum/slhdsa` generates keys, signs
  and verifies, but `pkg/keyprovider/quantum` has no SLH-DSA key and the
  PKCS#11 module still refuses its SLH-DSA mechanisms.
- **HSS/LMS: verification only, and only for a Go caller.**
  `pkg/quantum/hsslms` verifies; nothing in this repository signs, and no
  server, CLI or PKCS#11 path calls the package. `CKM_HSS` stays refused.
- **XMSS: mechanism constants only, no implementation,
  anywhere in this repository** — not in `pkg/quantum`, not in
  `pkg/keyprovider/quantum`, not behind the PKCS#11 module's advertised
  mechanisms. See [`architecture.md`](architecture.md) for the exact
  refusal path.
- **AEAD safety tracking has no persistent implementation.**
  `types.AEADSafetyTracker` (`pkg/types/types.go:3059`) is implemented
  exactly once in this repository, by `backend.NewMemoryAEADTracker`
  (`pkg/backend/aead_tracker.go`), which is explicitly documented as
  test/short-lived-process-only. A `QuantumBackend` (or the symmetric
  backend — see [`../symmetric-aead/engineering.md`](../symmetric-aead/engineering.md))
  constructed without an explicit persistent tracker loses its
  bytes-encrypted count across a restart; nothing in this codebase
  ships a file- or database-backed tracker to substitute. The tracker does not
  see nonces: they are claimed through `backend.ClaimGeneratedAEADNonce`
  (`pkg/backend/aead_nonce.go:112`).
- **No REST, gRPC, QUIC, MCP, or `xkmsctl` surface reaches
  `QuantumBackend.GenerateKey`.** `types.QuantumAttributes` is re-exported
  by the SDK type-alias file (`sdk/go/types.go:85-86`) but is never
  constructed by `pkg/api`, `pkg/xkms`, or `cmd/xkmsctl`. The generic
  `xkmsctl key generate --key-algorithm` flag's help text lists only `rsa,
  ecdsa, ed25519`, and `buildKeyAttributes`
  (`pkg/xkms/servicer_key.go:2034-2140`), which every transport's request
  reaches, reads `req.Algorithm` only as a symmetric algorithm or a classical
  asymmetric one. Sign and verify do accept an ML-DSA key a backend already
  holds. See
  [`api.md`](api.md) and [`cli.md`](cli.md).
- **`xkmsctl algorithms` reports PQC discovery, not generation.** The
  command surfaces a `[post-quantum]` marker per algorithm
  (`cmd/xkmsctl/algorithms.go:86-88`) sourced from the server's compiled-in
  backend inventory; it answers "can this deployment do X", not "generate me
  an X key". See [`cli.md`](cli.md).
- **The PKCS#11 module is the one production path that both implements a
  full PQC algorithm set (ML-DSA-44/65/87, ML-KEM-512/768/1024) and exposes
  it over a standard wire protocol** (PKCS#11 v3.2), documented in
  [`../pkcs11-provider-module/`](../pkcs11-provider-module/). It is a
  separate consumer of `pkg/quantum/*`, not a caller of
  `pkg/keyprovider/quantum.QuantumBackend`.
- **The PKCS#11 *backend* generates ML-DSA keys only.** `pkg/backend/pkcs11`
  does so when the token reports the parameter set, and refuses ML-KEM
  (`pkg/backend/pkcs11/pkcs11.go:1341-1394`).

## Tests

`make test-quantum` runs `test-quantum-backend` (`pkg/keyprovider/quantum/...`
— ML-DSA keygen/sign, ML-KEM encap/decap, encryption),
`test-quantum-software`, `test-quantum-pkcs11`, `test-quantum-pkcs11-module`,
`test-quantum-ca`, and `test-quantum-primitives` (Makefile:1728-1767). Each
`pkg/quantum/<algo>` package carries its own `*_test.go`, and `mlkem512`,
`mldsa65` and `slhdsa` additionally carry `fips_test.go`: the first and the last
test that ML-KEM-512 and SLH-DSA are refused in FIPS mode, the second that
ML-DSA-65 works there. `slhdsa` checks its verdicts and keys against NIST ACVP
vectors (`pkg/quantum/slhdsa/testdata/README.md`). `hsslms` carries a
`fips_test.go` as well, which tests that both its entry points refuse in FIPS
mode, and its `hsslms_test.go` runs the vectors of RFC 8554 Appendix F and
RFC 9858 Appendix A.
`pkg/keyprovider/quantum/kat_test.go` runs a known-answer test of the AES-GCM
ciphertext; `aead_tracking_test.go` and `encryption_test.go` exercise
the `MLKEMPrivateKey.Encrypt`/`Decrypt` + tracker integration.
