# FIPS 140 Strategy — Engineering

> **Status: REFERENCE** · Feature: `fips` · Repo: `go-xkms` · Last verified: 2026-12-27
> Cross-cutting reference: how go-xkms defers FIPS 140 enforcement to the Go standard library, and the gaps that remain.

## Overview

go-xkms provides FIPS 140 default-algorithm selection for the choices this
repository owns (the KDF selectors below), and reports FIPS build provenance
for artifact labels. Whether FIPS 140 mode is *active* in a process is
answered by the Go standard library alone — this repository keeps no copy of
that signal.

**Packages**:
- `github.com/jeremyhahn/go-xkms/pkg/crypto/fips` -- build-provenance reporting (`Built`, `BuildSetting`) and KDF selection
- `github.com/jeremyhahn/go-xkms/pkg/crypto/kdf` -- `PasswordHasher` with versioned algorithms

## FIPS Mode Detection

```go
import "crypto/fips140"

if fips140.Enabled() {
    // the Go Cryptographic Module is active in this process
}
```

`crypto/fips140.Enabled()` is true under two conditions, and only these two:

- **Runtime**: `GODEBUG=fips140=on` or `GODEBUG=fips140=only` is set when the
  process starts. `=only` additionally refuses non-approved algorithms inside
  the stdlib crypto packages themselves; `=on` activates the module without
  that refusal.
- **Build time**: the binary was built with `GOFIPS140` set to an enabling
  value (`latest`, `inprocess`, `certified`, or `vX.Y.Z`), which activates the
  module by default without requiring `GODEBUG` at runtime.

**`GOFIPS140` set as a plain runtime environment variable does nothing.** It
is exclusively a `go build` / `go test -c` selector recorded into the binary
at link time; the Go runtime never reads it as a process environment variable
the way it reads `GODEBUG`. Earlier revisions of this package (`fips.Enabled`)
read `os.Getenv("GOFIPS140")` as if it were a runtime policy switch, and
`fips.Compiled` was `crypto/fips140.Enabled()` under another name; callers
combined them with `fips.Compiled() || fips.Enabled()`. Both functions are
deleted: `fips.Compiled()` was a redundant alias, and `fips.Enabled()` was a
runtime signal this repository invented that the toolchain does not honour.
Every caller now calls `crypto/fips140.Enabled()` directly.

```bash
# Enable FIPS mode at runtime (module active, non-approved algorithms still permitted)
GODEBUG=fips140=on ./xkmsd

# Enable FIPS mode at runtime with strict enforcement (non-approved algorithms refused)
GODEBUG=fips140=only ./xkmsd

# Enable FIPS mode at build time (module active by default, no GODEBUG needed)
GOFIPS140=v1.26.0 go build -tags fips ./cmd/xkmsd
```

## Build provenance

`fips.BuildSetting()` returns the `GOFIPS140` value the toolchain stamped into
the binary at link time — the `build GOFIPS140=<value>` line of
`go version -m` — and `fips.Built()` reports whether that value enables the
module. The stamp is fixed at link time, no environment variable alters it, and
it survives into a c-shared library a foreign process `dlopen()`s.

| Predicate | Answers | Moves with `GODEBUG=fips140` |
|-----------|---------|------------------------------|
| `crypto/fips140.Enabled()` | is the Go Cryptographic Module active in this process | **yes** |
| `fips.Built()` | was this artifact compiled with an enabling `GOFIPS140` | no |

The toolchain records the setting only when it enables the module, so a build
with no `GOFIPS140` and one with an explicit `GOFIPS140=off` both read back as
`""`. `BuildSetting()` reports the selector the build ran with (`latest`,
`inprocess`, `certified`, `v1.Y.Z`), so a compliance manifest can name the
module version rather than only the fact of a FIPS build.

Anything that **labels an artifact** — a token model string, a library banner, a
compliance manifest — uses `Built()`. The PKCS#11 module's
`CK_INFO.libraryDescription` and `CK_TOKEN_INFO.model` derive from it, so the
shipped `libxkms_pkcs11_fips.so` identifies itself as FIPS even when the loading
process sets `GODEBUG=fips140=off`, and a stock build never claims to be one
under `GODEBUG=fips140=on`.

`crypto/fips140.Enabled()` remains the one signal other packages in this
repository call directly to decide whether FIPS mode is active for their own
purposes (KDF selection below, the AEAD selector, PKCS#11 mechanism
advertisement — see [FIPS Mode Detection](#fips-mode-detection)
above). It does not decide whether a given *algorithm* may run. That decision
belongs to the Go standard library — see "Algorithm enforcement" below.

## FIPS release artifacts

The release binaries whose names end in `-fips` (`xkmsctl`, `xkmsd` and
`xkms-kubernetes-kms`, linux/amd64 and linux/arm64) are described by one
sentence, and by no other:

> Built on the Go Cryptographic Module v1.26.0, NIST certificate 5581, run in its approved mode.

`release.yml` builds them with `GOFIPS140=v1.26.0`, `CGO_ENABLED=0` and the
`fips` build tag, which compiles go-truststrap's X25519 handshake out. The pin
is an exact version because `latest`, `inprocess` and `certified` move with the
toolchain. `GOFIPS140_FIPS` in the Makefile has the same default, so
`make build-pkcs11-module-fips` builds on the same module.

Before the upload, `scripts/check-fips-artifacts.sh` reads each binary's build
information (`go version -m`) and fails the release unless every `-fips` binary
records `GOFIPS140=v1.26.0` (the toolchain appends the start of the module's
checksum) and every other binary records no module. A standard artifact claims
nothing; it can still be started with `GODEBUG=fips140=only`.

The certificate's tested configurations are the systems in Table 3 of its
[security policy](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf).
For Linux on amd64 and arm64 they are named distributions on named hardware,
among them Red Hat Enterprise Linux 9 and 10, SUSE Linux Enterprise Server 16.0,
Oracle Linux 9, Amazon Linux 2023 and an Alpine Linux 3.22 image. A `-fips`
binary also runs on Linux systems outside that table, and the release notes say
that the tested configurations do not include them.

`make test-fips` runs the packages in `FIPS_TEST_PKGS` built as the FIPS
artifacts are, with `GODEBUG=fips140=only`, on the pinned module. Run it again
with `GOFIPS140_FIPS=latest` for the module in the toolchain's source tree. A
test of an algorithm the module refuses re-runs itself with `fips140=off`
(`pkg/testing/fipstest`).

## Algorithm enforcement

go-xkms keeps no approved-algorithm allowlist of its own. Earlier revisions
of this package held one (`approvedAlgorithms`, `fips.ApprovedAlgorithm`,
`fips.AlgorithmPermitted`) that `pkg/validation` and `pkg/xkms`'s key-ID
parser consulted to reject a key ID naming a non-approved algorithm. It was deleted:
a hand-maintained list that has to be kept in sync with what the Go toolchain
actually enforces is a list that drifts, and the toolchain already enforces
its own answer correctly.

Under `GODEBUG=fips140=only`, the standard library crypto package that implements an algorithm refuses it
on its own:

| Algorithm | Enforced by | Behavior under `fips140=only` |
|-----------|-------------|--------------------------------|
| RSA, ECDSA P-256/384/521, Ed25519 | `crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519` | Approved; unaffected |
| AES-128/192/256-GCM | `crypto/aes`, `crypto/cipher` | Approved; unaffected (arbitrary-IV GCM has its own restriction — see [AEAD construction](#aead-construction)) |
| HMAC-SHA-256/384/512 | `crypto/hmac` | Approved; unaffected |
| ML-DSA-44/65/87 | `crypto/mldsa` (Go 1.26+) | Approved; refuses only under a build selecting the FIPS 140-3 Go Cryptographic Module v1.0.0, which predates ML-DSA support (`mldsa: unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0`) |
| ML-KEM-768/1024 | `crypto/mlkem` | Approved; unaffected |
| X25519 | `crypto/ecdh` | Refused: `"use of X25519 is not allowed in FIPS 140-only mode"` |

`pkg/validation.isValidAlgorithm` (`pkg/validation/validation.go:258`) and
`pkg/xkms.validateAlgorithm` (`pkg/xkms/keyid.go:295`) are now grammar checks
only — is `algo` a spelling either package recognizes —
never a FIPS policy decision. An algorithm this repository's grammar accepts
but the stdlib does not implement (`chacha20-poly1305`, `xchacha20-poly1305`,
`x448`, the `frost-*` ciphersuites) is unaffected by that grammar check
either way; nothing in this repository currently wires x448 or FROST to a key
generation backend, and ChaCha20-Poly1305's own FIPS posture is handled where
it is actually selected — see `pkg/crypto/aead.SelectOptimal`, which always
returns AES-256-GCM under `crypto/fips140.Enabled()` because
`golang.org/x/crypto/chacha20poly1305` is not part of the Go Cryptographic
Module and the toolchain cannot refuse it for us.

### Crypto the standard library cannot see

Four algorithms have no Go standard library implementation and use
`github.com/cloudflare/circl`, a library outside the module boundary that the
standard library therefore cannot refuse on its own:

| Algorithm | Package | Why CIRCL |
|-----------|---------|-----------|
| ML-KEM-512 | `pkg/quantum/mlkem512` | `crypto/mlkem` implements only the 768 and 1024 parameter sets |
| SLH-DSA (all twelve FIPS 205 parameter sets) | `pkg/quantum/slhdsa` | the standard library has no SLH-DSA |
| Blind RSA (issuing and requesting anonymous tokens) | `pkg/anontoken` | `crypto/rsa` has no blind signature protocol |
| Ed448 (checking DNSSEC signatures) | `pkg/dnssec` | the standard library has no Ed448 |

`pkg/quantum/mlkem512.New` and `.Create` are this algorithm's one shared
seam: both refuse with `ErrFIPSMode` when `crypto/fips140.Enabled()` is true,
before any CIRCL call runs. Every other exported method operates on an
already-constructed `*MLKEM512`, so gating construction is sufficient.
`pkg/quantum/slhdsa` refuses the same way in `New`, `Create` and
`ParsePublicKey`, so SLH-DSA verification is refused in FIPS mode as well.

HSS/LMS signature verification (`pkg/quantum/hsslms`) is outside the module
boundary too, without CIRCL: it is code of this repository over stdlib hashes.
`hsslms.ParsePublicKey` and `hsslms.Verify` both refuse with `ErrFIPSMode` when
`crypto/fips140.Enabled()` is true.

`pkg/anontoken` refuses issuance and token requests with its own `ErrFIPSMode`
when `crypto/fips140.Enabled()` is true. Verifying a token is RSASSA-PSS from the
standard library and runs in either mode. `pkg/dnssec` treats Ed448 as an
algorithm it does not check when `crypto/fips140.Enforced()` is true.

ML-DSA-44/65/87 and ML-KEM-768/1024 use `crypto/mldsa` and `crypto/mlkem`
(see the table above); `pkg/quantum/dilithium2`, `pkg/quantum/mldsa65`,
`pkg/quantum/mldsa87`, `pkg/quantum/kyber768` and `pkg/quantum/mlkem1024`
wrap the standard library, not CIRCL. No production code path in this
repository signs with Ed448: apart from the DNSSEC check above it appears only as
a FROST ciphersuite curve, gated as described above, and as PKCS#11 curve/OID
metadata.

## KDF Selection

The `fips` package provides default KDF selectors. No production code in this
repository calls them yet; they are exported for consumers that pick a
password-based KDF by name:

```go
kdf := fips.DefaultKDF()      // "argon2id" or "pbkdf2"
luksKDF := fips.DefaultLUKSKDF() // "argon2id" or "pbkdf2"
```

| Mode | `DefaultKDF()` | `DefaultLUKSKDF()` |
|------|----------------|--------------------|
| Standard | `argon2id` | `argon2id` |
| FIPS | `pbkdf2` | `pbkdf2` |

Argon2id is the default because it provides superior resistance to GPU/ASIC attacks. PBKDF2 is selected in FIPS mode because it is the only password-based KDF approved under NIST SP 800-132.

## PasswordHasher

`PasswordHasher` in `pkg/crypto/kdf` provides FIPS-aware password hashing with versioned algorithms. Outside FIPS mode a hasher derives a record of either version. In FIPS mode a record that names Argon2id is refused with `kdf.ErrUnsupportedAlgorithm`: no Argon2 code runs, and the record is neither changed nor converted.

```mermaid
graph TD
    A[NewFIPSAwareHasher] -->|fips140.Enabled false| B[HashV1: Argon2id]
    A -->|fips140.Enabled true| C[HashV2: PBKDF2-SHA256]
    B --> D[PasswordHasher]
    C --> D
    D -->|Hash| E[key + salt + version]
    D -->|DeriveKey| F{FIPS mode and an Argon2id record?}
    F -->|no| G[Derived key]
    F -->|yes| H[ErrUnsupportedAlgorithm]
```

### Versions

| Version | Algorithm | Parameters |
|---------|-----------|------------|
| `HashV1` | Argon2id | time=3, memory=64 MiB, threads=4, keyLen=32 |
| `HashV2` | PBKDF2-SHA256 | iterations=600,000, keyLen=32 |

Salt length is 32 bytes for both versions (minimum accepted: 16 bytes).

### Usage

```go
import "github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"

// Auto-selects version based on FIPS mode.
hasher := kdf.NewFIPSAwareHasher()

// Hash a password (generates random salt).
key, salt, version, err := hasher.Hash([]byte("my-password"))

// Store key, salt, and version alongside the account record.

// Later: verify by re-deriving with the stored salt and version.
derived, err := hasher.DeriveKey([]byte("my-password"), salt, version)
// Compare derived == key using constant-time comparison.
```

### Explicit Version Selection

```go
// Argon2id. In FIPS mode its derivations return kdf.ErrUnsupportedAlgorithm.
hasher, err := kdf.NewPasswordHasher(kdf.HashV1)

// Force PBKDF2 regardless of FIPS mode.
hasher, err := kdf.NewPasswordHasher(kdf.HashV2)

// Check current mode.
if hasher.IsFIPS() {
    // Using PBKDF2
}
```

### Cross-Version Verification

The stored version selects the derivation, not the hasher's own version. A hash made in FIPS mode therefore verifies after the process leaves FIPS mode:

```go
// Hash was created in FIPS mode (V2/PBKDF2).
key, salt, version, _ := fipsHasher.Hash(password)

// Verified later by a process outside FIPS mode.
derived, err := kdf.NewFIPSAwareHasher().DeriveKey(password, salt, version)
```

The other direction is refused. A process in FIPS mode does not verify a hash made with Argon2id:

```go
// Hash was created in standard mode (V1/Argon2id); this process is in FIPS mode.
_, err := kdf.NewFIPSAwareHasher().DeriveKey(password, salt, kdf.HashV1)
errors.Is(err, kdf.ErrUnsupportedAlgorithm) // true
```

`DeriveKeyFromParams` answers the same for a stored `PasswordKeyParams` record, and answers it before it looks at the password. To use such a password in FIPS mode, set it again there: the new record names PBKDF2.

## Integration Points

The FIPS strategy is consumed by several subsystems:

| Subsystem | Usage |
|-----------|-------|
| xkey backup encryption | `go-xkey/pkg/backup/key.go` derives the backup key through the SDK's `NewFIPSAwareHasher` (`sdk/go/kdf.go:51`), so the version follows the process's FIPS state |
| FIDO2 authenticator PINs | `pkg/fido2/authenticator` derives the keys of the Security Officer PIN and the user PIN through `NewFIPSAwareHasher`. The stored state holds a record of each derivation; `NewAuthenticator` returns `kdf.ErrUnsupportedAlgorithm` in FIPS mode for a state with a record that names Argon2id, and leaves the state as it is. Remove the stored authenticator state and set the PINs again |
| Raw PKCS#1 v1.5 signatures | `Sign` / `Verify` with hash `NONE` on an in-process RSA key refuse with `types.ErrRawPKCS1v15Enforced` under `GODEBUG=fips140=only` (see [Hash selection](#hash-selection)) |
| AEAD auto-selection | Forces AES-256-GCM over ChaCha20-Poly1305 ([AEAD Auto-Selection](../symmetric-aead/engineering.md#algorithm-auto-selection--pkgcryptoaeadautogo)) |
| Key-ID grammar | `pkg/validation` and `pkg/xkms` (`keyid.go`) validate spelling only; algorithm approval is enforced by the stdlib crypto package a caller reaches for, not here |
| ML-KEM-512 | `pkg/quantum/mlkem512.New`/`.Create` refuse with `ErrFIPSMode` under `crypto/fips140.Enabled()`, since CIRCL is outside the module boundary the stdlib polices (see [Crypto the standard library cannot see](#crypto-the-standard-library-cannot-see)) |
| SLH-DSA | `pkg/quantum/slhdsa.New`/`.Create`/`.ParsePublicKey` refuse with `ErrFIPSMode` for the same reason; the PKCS#11 module neither lists nor accepts its SLH-DSA mechanisms |
| PKCS#11 authenticated wrapping | When the runtime withholds arbitrary-IV GCM, `C_WrapKeyAuthenticated` seals only under a token-generated IV and the full 128-bit tag, and `C_UnwrapKeyAuthenticated` opens only the full tag; anything else is `CKR_MECHANISM_PARAM_INVALID` (see [AEAD construction](#aead-construction)) |

Under `fips140=only`, `pkg/pkcs11/module` seals `CKM_AES_GCM` only under an IV
the token generates. `CK_GCM_PARAMS` (PKCS#11 v3.2 §6.13.2) hands the token a
caller-chosen IV, and the stdlib seals GCM under an arbitrary IV only outside
FIPS mode (`cipher.NewGCMWithRandomNonce` is the approved construction). The
backend refuses with `aead.ErrArbitraryIVGCMUnavailable`, which the module
reports as `CKR_MECHANISM_PARAM_INVALID`: at `C_Encrypt`, at `C_EncryptFinal`
(also when it completes the encryption half of `C_DigestEncryptUpdate` or
`C_SignEncryptUpdate`), and at `C_EncryptMessage` / `C_EncryptMessageNext` with
`ivGenerator` `CKG_NO_GENERATE` or with no parameters after a caller IV on
`C_MessageEncryptInit`. Nothing falls back to another construction.

The approved form is the message-based API with `ivGenerator` `CKG_GENERATE` or
`CKG_GENERATE_RANDOM` in `CK_GCM_MESSAGE_PARAMS` (§6.13.7), on
`C_EncryptMessage`, `C_EncryptMessageBegin` or `C_EncryptMessageNext`. The
generator overrides the IV `C_MessageEncryptInit` was given, and the token hands
the IV it generated back in `pIv` with the tag (`applyGCMMessageIV`,
`finishGCMMessage` in `module.go`). Decryption is unaffected: the module opens a
12-byte IV with the full 128-bit tag through the random-nonce construction,
whoever chose the IV. `C_WrapKey` / `C_UnwrapKey` of a backend key are
unaffected too: the service seals the wrapped key under a nonce it generates
(`pkg/xkms/servicer_wrapkey.go`).

The conformance suite in `pkg/testing/pkcs11test` asserts the refusal for every
caller-IV encryption under `fips140=only` and reruns that test with
`fips140=off`, where it checks the ciphertext against the AES-GCM oracle
(`outsideFIPSAfterRefusal`). Its decryption fixtures are sealed under generated
IVs (`aesGCMSealGeneratedIV`, `sealTestData`), so they run in both modes.

## Error Handling

```go
var (
    ErrHasherInvalidVersion  // unsupported hash version
    ErrHasherInvalidPassword // empty password
    ErrHasherInvalidSalt     // salt is nil or shorter than 16 bytes
    ErrHasherParamsMismatch  // stored parameters differ from what their version pins
    ErrUnsupportedAlgorithm  // the algorithm is not available in this process
)
```

## Hash selection

Digest strength is enforced separately from `GOFIPS140`, and it is
purpose-scoped the way SP 800-131A Rev. 2 is:

- **Signing, certificates, TPM attestation** -- MD4, MD5, SHA-1, MD5+SHA1 and
  RIPEMD-160 are refused by default. `crypto.allow_weak_hashes` re-admits them
  outside FIPS mode, applied by `server.New` and warned about on every start;
  under `GOFIPS140` / `GODEBUG=fips140` the setting is ignored. See
  [Weak hash policy](../crypto/engineering.md#weak-hash-policy).
- **Certificate display thumbprints** -- `certstore.ToString` (exported through
  the SDK as `CertToString`) prints a **SHA-256** fingerprint and no SHA-1 one.
  `crypto/sha1.Sum` *panics* under `GODEBUG=fips140=only` rather than returning
  an error, and no predicate tells `fips140=only` from `fips140=on`
  (`crypto/fips140.Enabled()` is true under both; `fips.Built()` is
  provenance and says nothing about how the process was started). A guard
  would therefore fail open precisely for FIPS artifacts, so the package does
  not import `crypto/sha1` and prints no SHA-1 line. Consumers comparing against
  `openssl x509 -fingerprint` must pass `-sha256`.
- **Raw PKCS#1 v1.5 signatures (hash `NONE`)** -- `Sign` and `Verify` accept
  the hash name `NONE` to sign or check caller-built bytes verbatim, which is
  what PKCS#11's `CKM_RSA_PKCS` sends. Under `GODEBUG=fips140=only`,
  `crypto/rsa` admits a PKCS#1 v1.5 signature only under a digest it can
  classify as approved, and it *panics* on `crypto.Hash(0)` rather than
  returning an error. `types.CheckRawPKCS1v15` refuses first with
  `types.ErrRawPKCS1v15Enforced`; `pkg/xkms` wraps it in `ErrSigningFailed` /
  `ErrVerificationFailed`, and the `pkcs11test` mock backend returns it
  directly. The gate is `crypto/fips140.Enforced` -- the very variable
  `crypto/rsa` reads at that site, so it cannot disagree with the runtime --
  not `fips140.Enabled`, which is also true under `fips140=on`, where the raw
  form works and is left alone. Only in-process `*rsa.PrivateKey` /
  `*rsa.PublicKey` values are governed: a PKCS#11 or TPM signer builds its own
  `DigestInfo` and never reaches `crypto/rsa`.
- **TPM PCR banks and event-log replay** -- `pkg/tpm2.GetHashFunction` asks the
  module itself: under `crypto/fips140.Enforced` it writes nothing to the new
  hasher, and a hash the module refuses (SHA-1) fails that write. The refusal
  comes back as `*tpm2.HashRefusedError`, wrapping the stdlib's error, so
  `ExtendPCR`, `TPM2.ExtendPCR`, `PCRCompositeDigest`,
  `ComputePolicyPCRDigest` and `CalculateName` return it on a SHA-1 bank
  instead of reaching `crypto/sha1.Sum`. `CalculatePCRs` leaves a refused bank empty, as
  it already does for SM3_256. Parsing a log still reads its SHA-1 digests,
  because parsing hashes nothing. There is no allowlist: the module decides.
- **Key derivation** -- the approved set is per construction. The ANSI X9.63 /
  SP 800-56A concatenation KDFs accept SHA-1, SHA-224 and SHA3-224 in a fully
  compliant deployment, because SP 800-56A Rev. 3 approves them for KDF use and
  SP 800-131A Rev. 2 bars SHA-1 only from signature generation. See
  [Key Derivation Functions](../crypto/engineering.md#key-derivation-functions).

## AEAD construction

`GODEBUG=fips140=only` refuses `cipher.NewGCM` and `cipher.NewGCMWithTagSize`
outright -- "use of GCM with arbitrary IVs is not allowed in FIPS 140-only
mode" -- while `fips140=on` permits the identical construction. AES-GCM itself
is approved (SP 800-38D); what the only mode forbids is an IV that arrives
from outside the FIPS module boundary.

`aead.ArbitraryIVGCMUsable` reports whether *this process* can perform
arbitrary-IV GCM. It is a runtime probe -- one throwaway seal, cached for the
life of the process -- for the same reason `types.HashUsable` is: `Available()`
reports linkage, `fips140.Enabled()` is true under both `on` and `only`, and
the standard library exports no predicate for the only mode. The PKCS#11
authenticated wrap verbs gate on it (`authWrapFIPSRefusal`): a wrap with a
caller-supplied IV, and a wrap or unwrap with a truncated tag, answer
`CKR_MECHANISM_PARAM_INVALID`. A wrap under a token-generated IV with the full
tag works, and an unwrap opens any 12-byte IV under the full tag.

### Random-nonce GCM for the default Encrypt path

`cipher.NewGCMWithRandomNonce` cannot honour a caller-chosen IV -- its
`NonceSize` is zero, and it generates the nonce internally -- so it is not a
substitute for `cipher.NewGCM` wherever a caller supplies its own nonce
(an interop wire format, or a nonce derived through a KDF) or asks for a
truncated tag, which `NewGCMWithRandomNonce` cannot produce. Those calls
still fail closed under `fips140=only` with
`aead.ErrArbitraryIVGCMUnavailable`: Vault Transit's BYOK wrap
(`pkg/backend/vault/vault_importexport.go`), whose wire format mandates a
fixed all-zero nonce, is one such caller.

It *is* the substitute for the one combination every symmetric backend's
default `Encrypt` call uses when neither of those applies: no caller-supplied
nonce, and the default full 128-bit tag. `pkg/crypto/aead.NewGCMForFreshEncrypt`
makes that substitution under `fips140=only` and reports it back as
`randomNonce`; `pkg/crypto/aead.NewGCMForDecrypt` takes the same boolean (read
off the ciphertext's own recorded `types.GCMNonceMode`, never off the
decrypting process's FIPS posture) and rebuilds the matching construction. The
symmetric (`pkg/keyprovider/symmetric`), Azure Key Vault
(`pkg/backend/azurekv`) and TPM2 (`pkg/tpm2`) AES-GCM implementations all
route through this pair rather than calling `NewGCM` directly.

This changes the ciphertext framing -- `NewGCMWithRandomNonce`'s `Seal`
generates a 96-bit nonce, prepends it to its output, and reports `Overhead()`
as nonce+tag combined -- so `GCMNonceMode` is `GCMNonceModeExplicit`, the
zero value, unless a `fips140=only` process actually produced the ciphertext
with the random-nonce construction. The on-disk TLV envelope
(`pkg/keyprovider/symmetric.Marshal`/`Unmarshal`) records the mode in one
marker byte that always follows the version byte. Only wire version 2 is
accepted. `Unmarshal` refuses version 1, which has no marker byte, with an
`*errs.Message` that asks to re-encrypt; there is no sentinel for it.

A `fips140=only` process cannot open a `GCMNonceModeExplicit` (legacy,
caller-nonce) ciphertext either, for the identical reason `NewGCM` itself is
refused: arbitrary-IV GCM is what the mode forbids, on `Open` exactly as on
`Seal`. That is expected, not a regression introduced by this capability --
the ciphertext was never rewritten, and a process that can construct
arbitrary-IV GCM (the default, and `fips140=on`) still opens it.

`GCMNonceMode` has to survive every hop between the backend that produced it
and the backend that has to reconstruct the matching AEAD, not only the
on-disk envelope above. `pkg/xkms.Encrypt`/`Decrypt` is one such hop for the
service layer's symmetric path, and each wire transport is another: gRPC
(`EncryptResponse.gcm_nonce_mode` / `DecryptRequest.gcm_nonce_mode` in
`xkms.proto`), REST (`pkg/api/rest/types.go`), and the MCP JSON-RPC surface
(`pkg/api/mcp/types.go`) all carry the field end to end, and their SDK client
implementations (`pkg/api/transport/{grpc,rest,unix,quic}`) thread it through
their own request/response construction. Before this was wired, every default
(no-explicit-nonce) symmetric `Encrypt` under `fips140=only` produced a
random-nonce ciphertext whose mode never reached the matching `Decrypt` call
over any of those transports, so the round trip failed even though both
endpoints individually behaved correctly. The `embedded` and
in-process `mcp` transports need no such change: they forward the same
`transport.EncryptResponse`/`DecryptRequest` values directly, so the field
already survives the hop.

`pkg/xkms`'s own AES-GCM key-wrap blob (`wrapAESGCM`/`unwrapAESGCM` in
`servicer_wrapkey.go`) carries the identical information a different way: a
one-byte mode marker (`aesGCMWrapModeExplicit` / `aesGCMWrapModeRandom`)
prepended to `nonce || ciphertext || tag`, mirroring the on-disk TLV
envelope's marker byte above. This is a breaking wire-format change with no
migration path for existing wrapped blobs, consistent with this repository's
pre-release, no-backward-compatibility posture; there is no prior release to
carry forward.

### xkey AES-GCM call sites

Two `xkey` call sites generated their own nonce with `crypto/rand` and
handed it to a caller-chosen-IV `cipher.NewGCM`/`cipher.NewGCMWithTagSize` —
refused under `fips140=only` regardless of the nonce actually being random,
because the module requires generating it internally. Both now build
their AEAD with `cipher.NewGCMWithRandomNonce` instead:

- **`go-xkey/pkg/gui/services/staticpw_backup.go`** (the password-vault backup
  envelope). The on-disk JSON format moves to version 2: version 1 carried a
  separate `nonce` field alongside a caller-IV-sealed `ciphertext`; version 2
  folds the nonce into `ciphertext` and drops the field. A version 1 file is
  refused with `ErrRestoreUnsupportedVersion`, not migrated.
- **`pkg/fido2/authenticator/key_wrapper.go`** (`AESGCMKeyWrapper`, the
  in-process key-wrap format `nonce (12) || ciphertext || tag (16)`). The
  wire format is byte-for-byte unchanged — `cipher.NewGCMWithRandomNonce`'s
  own framing already matches it — only the nonce's source moved from
  `crypto/rand` in this package to the module's internal generator. A key
  wrapped under one that a PIN derives also authenticates the record of that
  derivation as additional data.

`go-xkey/pkg/nativemsg/crypto.go` (the browser-extension session cipher) is
deliberately NOT converted. Its handshake is X25519, which `fips140=only`
refuses before any AES-GCM call, so the channel cannot run in FIPS mode until
the X25519 question at the end of this document is decided. Its GCM nonce is also the replay
counter, authenticated by the tag, and its TypeScript peer
(`go-xkey/extension/src/crypto.ts`) builds the same nonce. Converting it means
changing both sides together, with the counter carried as additional
authenticated data, alongside the handshake change.

`pkg/testing/pkcs11test`'s mock PKCS#11 transport behaves as the service does.
`CryptoMockClient.Encrypt` builds its AEAD through
`pkg/crypto/aead.NewGCMForFreshEncrypt`: an empty `CK_GCM_PARAMS.pIv` (the token
generates the IV) seals under `fips140=only`, and a caller-supplied `pIv` fails
closed with `aead.ErrArbitraryIVGCMUnavailable`
(`TestCryptoMockClient_Encrypt_FIPS140Only`). `CryptoMockClient.Decrypt` opens
the construction the request's `GCMNonceMode` names, and the mock's wrap and
unwrap use the random-nonce AEAD, as `pkg/xkms/servicer_wrapkey.go` does.

The single-part path has one remaining gap: `pkg/pkcs11/module`'s public
`Module` API cannot hand back a token-generated AES-GCM IV after
`C_EncryptInit` / `C_Encrypt`. `EncryptOperation.IV()` holds it (v3.2 §6.13.7)
but is internal to the package. The message-based API has no such gap:
`*AESGCMMessageParams` is in/out, and the module writes the generated IV into
it, matching `CK_GCM_MESSAGE_PARAMS.pIv`. An application that needs AES-GCM
under `fips140=only` therefore uses the message-based API.

`pkg/pkcs11/module/mechanism.go`'s per-mechanism `FIPSApproved` table was
evaluated for removal in favour of relying on `crypto/fips140.Enabled`
outright, per this file's "Algorithm enforcement" section, and kept: it is not
a duplicate of stdlib enforcement, because the stdlib gives no signal for
most of what it decides. `CKM_SHA1_RSA_PKCS`, for example, is
`FIPSApproved: false` under SP 800-131A Rev. 2's bar on SHA-1 signature
*generation* — but `crypto/rsa` does not refuse a SHA-1-digested PKCS#1 v1.5
signature under `fips140=only` at all (RSA itself is approved regardless of
digest; see "Algorithm enforcement" above), so there is no stdlib refusal to
substitute. Removing the table would silently
re-admit every mechanism it currently withholds to a FIPS-mode PKCS#11
client. `fipsModeEnabled` (the table's one activation signal) already is
`crypto/fips140.Enabled` and duplicates nothing.

## Root-module sweep under `fips140=only`

With the Makefile test tags and
`GOFIPS140=latest GODEBUG=fips140=only go test -count=1`, over every root
package except `pkg/pkcs11/...` and `pkg/ssh/console`:

| Package | Failing | Reason |
|---|---|---|
| `pkg/acme/client` | 5 (`TestDeviceAttestDICE*`) | Need the tfwsim simulator, which runs only in CI; not a FIPS failure |
| `pkg/acme/linter` | 8 (each test that lints a certificate) | `github.com/zmap/zcrypto` panics on MD5, see [the blockers below](#known-blockers-outside-this-repositorys-control) |
| `pkg/acme/issuance` | 2 (`TestIssueWithZlint*`) | The same panic, through the pre-signing lint |
| `pkg/acme/server/handlers` | 10 (the finalize tests that reach the lint) | The same panic; attested device issuance is among them |
| `cmd/xkmsd` | 2 (`TestStartACMEServer_IssuesCertificateOverHTTP01`, `TestACME_SVIDOrderUnderTenantCA`) | The same panic: both finalize an ACME order |

The last four rows count the tests that reach the panic, each run in a process
of its own, because the first panic ends a whole package run. They were measured after the sweep, so
this table does not show that every package it leaves out passes.

## Panics the stdlib raises instead of returning an error

Most FIPS 140-only refusals in the Go standard library return an `error` a
caller can handle. A few APIs predate that convention, or have no error
return to give the refusal in the first place, and **panic** instead:

| API | Panics when |
|-----|-------------|
| `golang.org/x/crypto/hkdf.New`/`.Extract` (wraps `crypto/hkdf.Extract`) | HKDF input keying material is under 112 bits, or the hash is not SHA-2/SHA-3 |
| `crypto/sha1.Sum`, `(*digest).Sum` | Always, under `fips140=only` |
| `golang.org/x/crypto/pbkdf2.Key` (wraps `crypto/pbkdf2.Key`) | PBKDF2 salt is under 128 bits |
| `crypto/hmac.New` | HMAC key is under 112 bits, or the hash is not SHA-2/SHA-3 (no error return exists to use instead) |
| `crypto/cipher.NewCFBEncrypter`/`NewCFBDecrypter` | Always, under `fips140=only` |

A production call site reaching one of these with attacker- or
operator-supplied input crashes the whole process on one bad request, not
just that request -- measured against `pkg/ca`'s OCSP responder (an
ordinary, RFC 6960-default SHA-1 request) and `pkg/acme/server/handlers`'s
EAB verifier (a merely-short operator-provisioned HMAC key), both reachable
without authentication. Two dispositions apply, and no third one does — this
repository does not maintain a pre-flight length/algorithm check as a
substitute for either:

- **The stdlib has a modern, error-returning equivalent.** `crypto/hkdf.Key`
  (Go 1.24+) replaces `golang.org/x/crypto/hkdf.New`; every production HKDF
  call site in this repository (among them `pkg/crypto/kdf`, `pkg/crypto/ecdh`,
  `pkg/crypto/x25519`, `pkg/seal` and `pkg/keyprovider/pkcs8`) uses it, except
  the CTAP2 PIN protocol 2 derivations in `pkg/fido2/authenticator`, whose input
  is a 32-byte ECDH coordinate. `github.com/youmark/pkcs8`'s default
  8-byte PBKDF2 salt is replaced with an explicit 16-byte
  `pkcs8.PBKDF2Opts` (`encoding.PKCS8EncryptOpts`, which `pkg/keyprovider/pkcs8`
  uses too) instead --
  the salt size is a caller-supplied option, not a construction with no
  error-returning alternative.
- **No such equivalent exists** (`crypto/sha1.Sum`, `crypto/hmac.New`,
  `crypto/cipher` CFB). The call is wrapped in a function-local
  `recover`/typed-error boundary at the point that calls it --
  `pkg/ca.tbsCertificateDigest` (X.509 signature verification, SHA-1 or
  MD5), `pkg/acme/server/handlers.extendPCR` (TPM event-log PCR replay,
  SHA-1 bank) and `.computeHMAC` (EAB MAC verification) -- converting the
  panic into the same typed error the function already returns for an
  ordinary verification failure, per Effective Go's guidance that `recover`
  belongs at a boundary that turns a panic into an error return. This is not
  a blanket recover: each one sits immediately around the single call that
  can panic, in a function whose contract is already "verify and return
  ok/error," so a genuinely unexpected panic elsewhere in the same package
  still crashes the process as it should.

## go-tpm under `fips140=only`

Upstream `github.com/google/go-tpm` v0.9.8 panics under `fips140=only` in its
session parameter encryption (AES-CFB) and in HMAC sessions with a short key.
Every module of this repository that requires it therefore replaces it with
the `github.com/jeremyhahn/go-tpm` fork; `internal/buildgates`
(`TestGoTPMForkPinned`) fails when a `go.mod` drops the `replace`, adds
another `replace` of go-tpm, or names a different fork version than the other
module. The gate compares the two modules' versions with each other; it does
not know which version is the right one, so moving both to the same wrong
version passes it.

`make test-tpm2-simulator-fips` runs, under `GODEBUG=fips140=only`, the
simulator suites of `pkg/tpm2` and `pkg/backend/tpm2`, all of `pkg/ca` (EK, AK,
IDevID, LAK and device enrollment issuance included), all of `pkg/xkms` (the
service on a TPM backend) and the `pkg/acme/server/handlers` tests named for
TCG issuance, endorse-01, enrollment, device attestation, or the compliance
hooks over PCRs, quotes, event logs and device profiles
(`TPM2_FIPS_HANDLER_TESTS` in the Makefile). CI runs it in the coverage job's
lanes part (`make coverage-lanes`), and `internal/buildgates`
(`TestTPM2FIPSSuiteIsWired`) checks that wiring, the `tpm_simulator` tag and
the handler tests selected included.

The target does not cover attested device issuance through ACME: finalizing
such an order reaches the pre-signing lint, which panics in this mode (see
[the blockers below](#known-blockers-outside-this-repositorys-control)), so
`TestFinalizeIssuesAnAttestedDeviceIdentityUnderThePrivatePKILint` is not among
the tests it selects.

## Known blockers outside this repository's control

The dispositions above (error-returning replacement, or a local
`recover`/typed-error boundary) require a call site this repository owns.
Two upstream dependencies panic on FIPS-refused input from *inside* their own code,
with no call site of ours to wrap:

- **`github.com/zmap/zcrypto`** computes MD5 and SHA-1 fingerprints of every
  certificate it parses (`x509.parseCertificate`), so ACME's pre-signing lint
  (`pkg/acme/linter`) panics under `fips140=only` before a certificate is
  signed. ACME order finalization that runs the lint, a device identity
  certificate included, does not work in that mode yet. The CA's own TCG
  issuance and endorse-01's EK certificate do not run it.
- A third, **`github.com/google/go-tpm` v0.9.8**, is replaced here (see
  [go-tpm under `fips140=only`](#go-tpm-under-fips140only)): upstream panics
  rather than returning an error when its session encryption (`crypto/cipher`
  CFB) or a session HMAC key under 112 bits hits the FIPS refusal.
  `go.mod` therefore replaces it with the fork `github.com/jeremyhahn/go-tpm`.
  The fork uses its own CFB code for parameter encryption, and a session
  whose HMAC key is under 112 bits (neither salted nor bound, with a short or
  empty authorization value) returns
  `tpm2.ErrHMACKeyTooShort` under `fips140=only`. A `replace` directive counts
  only in the main module: a module that imports go-xkms needs the same line to
  get the fork.
- **`github.com/gorilla/websocket`** computes the RFC 6455 §4.2.2
  `Sec-WebSocket-Accept` key with SHA-1 (`computeAcceptKey`) after it has
  hijacked the connection, so the `crypto/sha1` `Sum` panic can be neither
  wrapped nor answered with an HTTP status. `pkg/ssh/console`'s `upgradeWS`
  asks the standard library first instead: `crypto/sha1`'s `Write` returns
  the same refusal as an error, so a WebSocket handshake under
  `fips140=only` gets `501 Not Implemented` and a typed
  `*console.UpgradeRefusedError` before gorilla is called. The answer is the
  module's, read through its error-returning API, not a list of our own;
  outside `fips140=only` the upgrade is unchanged.

Three more findings from this work are architecture questions for the owner,
not something a test fix can resolve, because the "correct" answer changes
the wire protocol or reopens an already-settled design decision:

- `pkg/ssh/session` deliberately defers to `golang.org/x/crypto/ssh`'s default
  key-exchange list, whose preferred algorithm is `curve25519-sha256`, and
  pins no FIPS-approved alternative; restricting it
  under FIPS would contradict that existing decision rather than extend it.
  Under `fips140=only` the key exchange negotiates and then fails when
  `crypto/ecdh` refuses X25519; `pkg/ssh/session`'s `DialClient` returns that
  refusal in a typed `*session.HandshakeError` and nothing else (the
  `net.ErrClosed` of re-closing the connection `golang.org/x/crypto/ssh` has
  already closed is dropped), and `pkg/ssh/console`'s `Dial` wraps it in a
  typed `*console.DialError`, reachable through `errors.Is`/`errors.As`.
- `pkg/api/transport/usb`'s Noise Protocol handshake is hard-wired to
  Curve25519 (`Noise_XX_25519_...`), and the Noise specification defines no
  FIPS-approved substitute DH function for that pattern.
- `go-xkey/pkg/nativemsg`'s browser-extension handshake is X25519 ECDH
  (`crypto/ecdh`), refused under `fips140=only`, with no approved curve
  pinned; see "xkey AES-GCM call sites" above for why its GCM nonce
  changes with it. `NewSessionCrypto` returns `ErrHandshakeFailed` wrapping
  that refusal; see [The xkey module under `fips140=only`](#the-xkey-module-under-fips140only).

## AES-GCM sites under `fips140=only`

> Merged from the former `docs/fips/gcm-sites.md` (no Last verified date in its source).

Under `GODEBUG=fips140=only` the Go Cryptographic Module refuses
`cipher.NewGCM` because it seals with a caller-chosen IV. It allows only GCM
whose nonce is generated inside the module. go-xkms refuses exactly what the
stdlib refuses and keeps no allowlist of its own. This page
lists every GCM site and how each one behaves in that mode (#23).

### Shared helpers

| Helper | What it does |
|---|---|
| `aead.NewGCMForFreshEncrypt` ([random_nonce.go:71](../../pkg/crypto/aead/random_nonce.go#L71)) | Builds a GCM whose nonce comes from the module when the caller supplies none. A caller-supplied nonce under FIPS fails with `aead.ErrArbitraryIVGCMUnavailable` ([random_nonce.go:44](../../pkg/crypto/aead/random_nonce.go#L44)). |
| `aead.SplitGCMWithRandomNonce` / `JoinGCMWithRandomNonce` ([random_nonce.go:142](../../pkg/crypto/aead/random_nonce.go#L142), [:159](../../pkg/crypto/aead/random_nonce.go#L159)) | Split the module's `nonce‖ciphertext‖tag` output into the wire fields, and join them back. |
| `fipstest.OutsideFIPSAfterRefusal` ([fipstest.go:62](../../pkg/testing/fipstest/fipstest.go#L62)) | In the FIPS run, a test asserts the refusal: `errors.Is(err, want)`, or the stdlib's "not allowed in FIPS 140-only mode" text when `want` is nil. It then re-runs itself with `fips140=off` to prove the round trip. |

### Production sites

| Site | Behaviour under `fips140=only` |
|---|---|
| Azure Key Vault symmetric encrypt ([azurekv_symmetric.go:382](../../pkg/backend/azurekv/azurekv_symmetric.go#L382)) | Module nonce. A caller nonce is refused with `ErrArbitraryIVGCMUnavailable`. |
| TPM symmetric encrypt ([symmetric.go:416](../../pkg/tpm2/symmetric.go#L416)) | Same. |
| Symmetric key provider ([backend.go:899](../../pkg/keyprovider/symmetric/backend.go#L899)) | Same. |
| Vault BYOK import ([vault_importexport.go:183](../../pkg/backend/vault/vault_importexport.go#L183)) | Vault's BYOK wrap fixes a zero nonce, so the import is refused with `ErrArbitraryIVGCMUnavailable` before `cipher.NewGCM` runs. |
| `pkcs11test` mock decrypt ([crypto_mock_client.go:483](../../pkg/testing/pkcs11test/crypto_mock_client.go#L483)) | Opens the construction the request's `GCMNonceMode` names, as the service does. A random-nonce ciphertext opens; an explicit-IV one is refused with `ErrArbitraryIVGCMUnavailable`, after the nonce length is checked. |

Over the API the refusal is a request fault the caller corrects by omitting the
nonce or the tag length: `apierrors.AEADSentinelClasses`
([tables.go:110](../../pkg/api/apierrors/tables.go#L110)) classes it, and an
unapproved tag size, as `ClassInvalidArgument`, so gRPC returns
`InvalidArgument`, REST `400` and MCP Invalid params, never `Internal`.

JWE `A*GCM` content encryption with ECDH-ES key management (`ECDH-ES`,
`ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW`) is sealed in
`pkg/encoding/jwe` with `cipher.NewGCMWithRandomNonce` and works under FIPS
(#2939). Every other JWE `A*GCM` content encryption goes through go-jose and is
refused under FIPS; `pkg/encoding/jwe` callers on those algorithms that need
FIPS use `A256CBC-HS512`.

### Related refusals

These are not GCM, but they come up in the same suite.

- **X25519 (Noise NK).** Refused by the module. go-truststrap reports it as
  `bootstrap.ErrNoiseFIPSUnsupported`. The Noise tests in
  `pkg/trust/bootstrap`, `pkg/pairingproto`, `pkg/trust/clusterca` and
  `cmd/xkmsctl` assert that refusal, then the round trip outside FIPS.
- **HKDF secrets under 112 bits.** The personal vault derives keys with stdlib
  `crypto/hkdf` ([vault.go:589](../../pkg/staticpw/vault.go#L589)). That
  returns the refusal as a `*VaultCryptoError`, where `x/crypto/hkdf`
  panicked. Real factor secrets are 160 bits or more.

### Not covered here

- The `pkg/testing/pkcs11test` oracle, its other mock mechanisms, and `pkg/pkcs11`: see
  [AEAD construction](#aead-construction) and [Integration Points](#integration-points) above.
- The xkey module, including `go-xkey/pkg/nativemsg/crypto.go`: see [The xkey module under `fips140=only`](#the-xkey-module-under-fips140only).
- `pkg/acme`.
- SHA-1 refusals inside go-qrdb.

## The xkey module under `fips140=only`

> Merged from the former `docs/fips/xkey.md` (no Last verified date in its source).

Under `GODEBUG=fips140=only` the Go Cryptographic Module refuses X25519, SHA-1
HMAC, HMAC keys under 112 bits and GCM over a caller-chosen IV. xkey refuses
exactly what the stdlib refuses and keeps no allowlist of its
own. This page lists each xkey site that meets one of these refusals and how it
behaves in that mode (#23). The root-module GCM sites are in
[AES-GCM sites under `fips140=only`](#aes-gcm-sites-under-fips140only).

### Production sites

| Site | Behaviour under `fips140=only` |
|---|---|
| OATH SHA-1 and short-key gate ([fips.go:23](https://github.com/automate-the-things/go-xkey/blob/main/pkg/oath/fips.go#L23)) | Keys on `crypto/fips140.Enforced`, the flag `crypto/hmac` checks. SHA-1 HOTP/TOTP and secrets under 112 bits are refused with a typed error; under `fips140=on` they still work, as they do in the stdlib. |
| Browser-extension session keys ([crypto.go:75](https://github.com/automate-the-things/go-xkey/blob/main/pkg/nativemsg/crypto.go#L75)) | X25519 is refused. `NewSessionCrypto` returns `ErrHandshakeFailed` wrapping the stdlib's refusal, so the handshake failure says why. |
| Phone TCP pairing server ([tcp_server.go:252](https://github.com/automate-the-things/go-xkey/blob/main/pkg/phone/tcp_server.go#L252)) | A generated Noise static key is X25519 and is refused. `NewTCPPairingServer` returns `ErrTCPServerStartFailed` wrapping the stdlib's refusal. |
| Phone backend, pairing, attestation and e2eprobe Noise sessions | The Noise static key is X25519. Session setup fails with `bootstrap.ErrNoiseFIPSUnsupported`. |
| GUI phone service pairing and connect ([phone_service.go:687](https://github.com/automate-the-things/go-xkey/blob/main/pkg/gui/services/phone_service.go#L687)) | `Pair` and `Connect` join their typed error (`ErrPhonePairFailed`, `ErrPhoneMissingKeys`, `ErrPhoneConnectFailed`) with the cause, so `bootstrap.ErrNoiseFIPSUnsupported` reaches the caller. |
| GUI certificate fingerprints ([tpm_service.go:3162](https://github.com/automate-the-things/go-xkey/blob/main/pkg/gui/services/tpm_service.go#L3162)) | `ParseCertificate` leaves the SHA-1 and MD5 fingerprints empty, since the module refuses both digests. The SHA-256 fingerprint is unchanged. |

### Tests

Each test that runs one of these primitives asserts the refusal under
`fips140=only` with `fipstest.OutsideFIPSAfterRefusal`
([fipstest.go:62](../../pkg/testing/fipstest/fipstest.go#L62)), then re-runs
itself under `fips140=off` to prove the round trip. The per-package helper is a
`fips_test.go`: `noiseOutsideFIPS` in `go-xkey/pkg/phone`, `go-xkey/pkg/pairing` and
`go-xkey/pkg/attestation/attesttest`, `x25519OutsideFIPS` in
`go-xkey/pkg/nativemsg`, and `noiseOutsideFIPS`, `serviceNoiseOutsideFIPS`,
`nssdbOutsideFIPS` and `nativeMessagingOutsideFIPS` in
`go-xkey/pkg/gui/services`.

- **`go-xkey/test/e2esupport/sshechod`.** x/crypto/ssh's default key exchange is
  curve25519, so `sshClient` asserts the refusal of the handshake. The test
  pins no algorithm list.
- **`go-xkey/pkg/pkcs11` embedded transport.** A ciphertext sealed under FIPS
  carries `GCMNonceMode: "random"`. The round-trip test echoes it back on the
  `DecryptRequest`, as every caller must, and passes in both modes.
- **`go-xkey/pkg/gui/services`.** The PKCS#11 IPC round trip echoes
  `GCMNonceMode` the same way; the caller-nonce and tag-size tests assert
  `pkcs11svc.ErrEncryptionFailed`, the error that crosses the socket. The
  secure-browser tests assert `nssdb.ErrFIPSUnsupported`, since cert9.db and
  key4.db mandate SHA-1. Certificate tests check the legacy fingerprints with
  `assertLegacyFingerprints`. The password-backup header test expects the KDF
  of `xkms.NewFIPSAwareHasher`: PBKDF2-SHA256 under FIPS, Argon2id otherwise.
  OATH fixtures use HMAC-SHA-256.
- **`go-xkey/pkg/gui`.** The inventory tests seed an HMAC-SHA-256 OATH credential.
- **`go-xkey/cmd/xkey/cmd` device relay.** `xkey device relay` loads the paired
  device's local Noise static key, which is X25519, so `runDeviceRelay`
  returns its `WrappedError` around `bootstrap.ErrNoiseFIPSUnsupported`. The
  relay tests assert that refusal with `relayOutsideFIPS`. The device-resolution
  tests run no X25519: their paired-device keys are random 32-byte fixtures,
  since `resolveListenTargetDevice` only decodes them.
- **`go-xkey/cmd/xkey/cmd` OATH multi-backend tests.** They add their credentials
  with SHA-256 instead of the SHA-1 default, because they test backend routing,
  not the hash. The SHA-1 refusal itself is tested in `go-xkey/pkg/oath`.

### Not covered here

- `TestPKCS11V3Suite` in `go-xkey/pkg/pkcs11` runs the shared root suite
  (`sdk/go/xkmstest`, the root `pkg/pkcs11/module` and its mock client). It
  fails the same way as `pkg/pkcs11/module`'s own copy, so the fix belongs to
  the root module.
- The five `TestSSHConsoleE2E_*` tests in `go-xkey/pkg/gui/services` fail in the
  root `pkg/ssh/console`: the RFC 6455 accept key is SHA-1.
- `go-xkey/pkg/serverid/serveridtest`.

## See Also

- [Weak hash policy](../crypto/engineering.md#weak-hash-policy) -- signature-side digest policy
- [Key Derivation Functions](../crypto/engineering.md#key-derivation-functions) -- per-construction hash sets
- [Symmetric Encryption & AEAD](../symmetric-aead/architecture.md) -- symmetric key architecture, AEAD modes and FIPS GCM nonces
