# Post-Quantum Cryptography — Architecture

> **Status: NORMATIVE** · Feature: `post-quantum` · Repo: `go-xkms` · Last verified: 2026-12-27

## The problem

NIST standardized three post-quantum families in 2024: ML-KEM (FIPS 203, key
encapsulation), ML-DSA (FIPS 204, signatures), and SLH-DSA (FIPS 205,
hash-based signatures). go-xkms needs these reachable the same way every other
algorithm is — as a `crypto.PrivateKey` a backend generates, stores and
retrieves — without inventing a parallel key model for "quantum" keys.

## Shape chosen: a dedicated key-provider backend over the same seams

`pkg/keyprovider/quantum.QuantumBackend` (`pkg/keyprovider/quantum/backend.go:140`)
implements the same `types.KeyProvider`-shaped surface (`GenerateKey`,
`GetKey`, `DeleteKey`, `ListKeys`, `RotateKey`, `Signer`, `Close`) every other
backend implements, storing a versioned JSON `keyMetadata{Algorithm,
PublicKey, Seed}` record through the generic `storage.Backend` rather than a
quantum-specific store. `Decrypter` always returns `ErrKeyNotDecrypter`
(`pkg/keyprovider/quantum/backend.go:648`) — ML-KEM is a KEM, not RSA-style
decryption, so the `crypto.Decrypter` shape does not fit; callers use the
`MLKEMPrivateKey.Encapsulate`/`Decapsulate`/`Encrypt`/`Decrypt` methods
directly (`pkg/keyprovider/quantum/signer.go`).

Keys are reconstructed from a deterministic seed (32 bytes for ML-DSA, 64
bytes for ML-KEM) rather than a stored expanded private key: `GenerateKey`
draws the seed, derives the key pair from it, seals a copy of the seed in an
mlocked `secure.Secret` enclave for the live key, and persists a second copy
in the metadata record so `GetKey` can rebuild the identical key pair later
(`pkg/keyprovider/quantum/backend.go:300-411`, `:485-553`). Every code path
that touches the plaintext seed — the generator's stack array, the metadata
struct before it is marshaled, the JSON bytes after `GetKey` decodes them —
is wiped with `secure.Wipe` on return, including error paths
(`backend.go:314-365`, `:425-438`, `:441-481`).

## Algorithm sourcing: three different provenances, not one

This is the fact every other document in this folder depends on, so it is
stated once here:

| Family | Parameter sets this repo implements | Source | Package(s) |
|---|---|---|---|
| ML-KEM (FIPS 203) | ML-KEM-768, ML-KEM-1024 | Go stdlib `crypto/mlkem` (Go 1.24+) | `pkg/quantum/mlkem1024`, `pkg/quantum/kyber768` (=ML-KEM-768), `pkg/keyprovider/quantum` |
| ML-KEM (FIPS 203) | ML-KEM-512 | `github.com/cloudflare/circl/kem/mlkem/mlkem512` — **not** in the Go Cryptographic Module | `pkg/quantum/mlkem512` |
| ML-DSA (FIPS 204) | ML-DSA-44, ML-DSA-65, ML-DSA-87 | Go stdlib `crypto/mldsa` (available with Go Cryptographic Module v1.26.0+; **unavailable** under module v1.0.0) | `pkg/quantum/dilithium2` (=ML-DSA-44), `pkg/quantum/mldsa65`, `pkg/quantum/mldsa87`, `pkg/keyprovider/quantum` |
| SLH-DSA (FIPS 205) | all twelve, in pure form | `github.com/cloudflare/circl/sign/slhdsa` — **not** in the Go Cryptographic Module | `pkg/quantum/slhdsa`, `pkg/pkcs11/module` (no key-provider backend uses it yet) |
| HSS/LMS (RFC 8554, RFC 9858, SP 800-208) | **verification only**: LMS and LM-OTS with SHA-256 or SHAKE256 at 32 or 24 bytes, one to eight levels | this repository, over stdlib `crypto/sha256` and `crypto/sha3` — **not** in the Go Cryptographic Module | `pkg/quantum/hsslms`; public key type `HSSPublicKey` in `pkg/keyprovider/quantum` |
| XMSS (RFC 8391) | none | not implemented anywhere in this repository | — |

`crypto/mlkem` implements only the 768 and 1024 parameter sets — there is no
stdlib ML-KEM-512 — so `pkg/quantum/mlkem512` depends on a third-party
cryptographic library (`pkg/quantum/mlkem512/mlkem512.go:14-39`). So does
`pkg/quantum/slhdsa`, because the standard library has no SLH-DSA. They are the
only two PQC primitives in this repository that do. CIRCL also ships a `kyber512`
package implementing the NIST round-3 Kyber submission; that is a materially
different algorithm from standardized ML-KEM-512 (different key derivation
and encoding, mutually incompatible ciphertexts) and this repository imports
only `kem/mlkem/mlkem512`, never `kem/kyber`.

The naming is legacy-compatible on purpose: `pkg/quantum/kyber768` and
`pkg/quantum/dilithium2` are not the pre-standardization Kyber/Dilithium
algorithms — both wrap the same stdlib ML-KEM-768 / ML-DSA-44 the
correctly-named sibling packages wrap, kept under their pre-FIPS names for
existing callers (`pkg/quantum/kyber768/kyber768.go:14-16`,
`pkg/quantum/dilithium2/dilithium2.go:14-21`).

## Why FIPS mode splits by parameter set, not by algorithm

`crypto/fips140.Enabled()` reports whether the process is running under the
Go Cryptographic Module, but it cannot see CIRCL: CIRCL is an ordinary Go
module, not part of the certified module boundary
(`pkg/quantum/mlkem512/mlkem512.go:33-39`). ML-KEM-512 therefore has no
stdlib implementation to defer its own refusal to, so `mlkem512.New` and
`mlkem512.Create` check `fips140.Enabled()` themselves and return
`ErrFIPSMode` before touching CIRCL
(`pkg/quantum/mlkem512/mlkem512.go:130-154`) — the package's own allowlist
entry. SLH-DSA is in the same position, so `slhdsa.New`, `slhdsa.Create` and
`slhdsa.ParsePublicKey` refuse with their own `ErrFIPSMode`: in FIPS mode
SLH-DSA neither signs nor verifies. `pkg/quantum/hsslms` keeps an entry too: its
hashes are the stdlib's, but the HSS/LMS verification over them is code of this
repository, outside the module boundary, so `hsslms.ParsePublicKey` and
`hsslms.Verify` return `hsslms.ErrFIPSMode` in FIPS mode. These three packages
are the only places in `pkg/quantum` where this project keeps such an entry.
ML-KEM-768/1024 and every ML-DSA level need no such check: they call straight
into `crypto/mlkem` / `crypto/mldsa`, and those stdlib functions refuse on
their own when the linked Go Cryptographic Module version does not yet
certify the algorithm (`pkg/keyprovider/quantum/backend.go:14-20`,
`pkg/quantum/mldsa65/mldsa65.go:18-21`). `go doc crypto/mldsa` states the
module-version boundary explicitly: ML-DSA is unavailable under Go
Cryptographic Module v1.0.0 and available from v1.26.0.

The `MLKEMPrivateKey.Encrypt`/`Decrypt` helpers that wrap ML-KEM's shared
secret in AES-256-GCM use `cipher.NewGCMWithRandomNonce`, not `cipher.NewGCM`
— the module-generated-IV construction SP 800-38D / CMVP IG C.H requires
under `GODEBUG=fips140=only`
(`pkg/keyprovider/quantum/signer.go:424-432`). This is the same construction
and the same reasoning documented in full in
[`../symmetric-aead/architecture.md`](../symmetric-aead/architecture.md)
§"GCM nonce modes and FIPS"; the quantum backend does not re-derive it, it
reuses the stdlib primitive directly rather than importing `pkg/crypto/aead`.

## The PKCS#11 module: ML-DSA, ML-KEM and pure SLH-DSA implemented, the rest declared and refused

`pkg/pkcs11/module` implements the OASIS PKCS#11 v3.2 CSD01 standard
mechanism range for PQC (`pkg/pkcs11/module/mechanism_v32.go:14-37`), backed
by the same `pkg/quantum/*` primitives: `dilithium2`, `mldsa65`, `mldsa87`,
`mlkem512`, `kyber768`, `mlkem1024`
(`pkg/pkcs11/module/crypto_quantum.go:14-34`) and `slhdsa`
(`pkg/pkcs11/module/module_slhdsa.go`).

`CKM_SLH_DSA_KEY_PAIR_GEN` and `CKM_SLH_DSA` work with all twelve FIPS 205
parameter sets in pure form. `CKA_PARAMETER_SET` on the key is the only thing
that names the set, since several sets share each key length. FIPS mode
withholds both mechanisms, from the list and from use.

`CKM_HASH_SLH_DSA` (and its ten per-hash variants), `CKM_HSS` and `CKM_XMSS`
/ `CKM_XMSSMT` mechanism type constants and their PKCS#11 v3.2 names are all
declared (`mechanism_v32.go:110-184`), but every one of them carries `Flags:
0` — no `CKF_GENERATE_KEY_PAIR`, `CKF_SIGN` or `CKF_VERIFY`. `C_SignInit` and
`C_VerifyInit` check the key first: a key of another type gives
`CKR_KEY_TYPE_INCONSISTENT`. With a key of the matching type the missing flag
gives `CKR_MECHANISM_INVALID`, as it does for `C_GenerateKeyPair`. The
descriptors exist only so the mechanism-type constant resolves. They are not
advertised, so `C_GetMechanismList` leaves them out and `C_GetMechanismInfo`
answers `CKR_MECHANISM_INVALID` (`pkg/pkcs11/module/token.go:1096-1124`). There
is no implementation behind any of them — `pkg/quantum/slhdsa` has no pre-hash
form, and the module does not call `pkg/quantum/hsslms`. The pre-hash
`CKM_HASH_ML_DSA*` mechanisms are declared and refused in the same way
(`mechanism_v32.go:343-439`). This is a deliberate fix, not an oversight left
in place: an earlier version advertised `CKF_SIGN` for mechanisms without an
implementation, which made `C_SignInit` answer `CKR_OK` and the operation then
fail from the backend — the caller learned the token could not do it only
after committing to it.

## HSS/LMS: verification in software, no signing

An LMS signature uses up a one-time key. A signer that uses one twice, for
example after its state is restored from a backup, gives away what a forger
needs. SP 800-208 section 8.1 therefore requires that key generation and
signing happen in a hardware module that never exports the private key.
`pkg/quantum/hsslms` has no private key type and no signing function.
Verification needs no state, so it runs in software.

`hsslms.ParsePublicKey` and `hsslms.Verify` read the encodings of RFC 8554
sections 5.3, 5.4 and 6. They check the whole signature against the parameter
sets the public keys name before they compute a hash. As SP 800-208 section 4
requires, every tree and every one-time key of one HSS key uses the same hash
function; a key that mixes them is refused with `ErrUnsupportedParameterSet`,
as is a type code SP 800-208 does not approve, in a key or in a signature.

## Two independent gaps between "implemented" and "reachable"

Both gaps are documented in full, with the exact symptom and the exact fix
needed, in [`engineering.md`](engineering.md) §"What is absent, half-built,
or misdescribed" and in [`api.md`](api.md) / [`cli.md`](cli.md); they are
named here because they shape every other document in this folder:

1. **No persistent byte count.** `pkg/keyprovider/quantum.QuantumBackend`
   counts the bytes ML-KEM's internal AES-GCM encrypts through
   `types.AEADSafetyTracker`, but the only implementation in this repository,
   `backend.NewMemoryAEADTracker` (`pkg/backend/aead_tracker.go:26-56`), is
   in-memory and does not survive a process restart. Its own doc comment says
   production systems should use a persistent tracker; none exists. Nonces are
   not the tracker's job: `Encrypt` claims each one through
   `backend.ClaimGeneratedAEADNonce` (`pkg/backend/aead_nonce.go:112`).
2. **No network or CLI surface for quantum key generation.** `types.
   QuantumAttributes` is re-exported by the SDK (`sdk/go/types.go:85-86`),
   but nothing in `pkg/api`, `pkg/xkms` or `cmd/xkmsctl` constructs
   one. `QuantumBackend.GenerateKey` is reached by embedding go-xkms as a
   library: directly, or through the software backend, which routes a key with
   `QuantumAttributes` to a `QuantumBackend` of its own
   (`pkg/backend/software/software.go:257`). The PKCS#11 module generates
   post-quantum keys without `QuantumBackend`.

## Rejected alternatives

- **A single "quantum" algorithm enum spanning KEM and signature.** Rejected:
  `types.QuantumAlgorithm` already splits by `IsSignature()`/`IsKEM()`
  (`pkg/types/types.go:713-720`), and a KEM key and a
  signature key have disjoint operations (`Signer` vs.
  `Encapsulate`/`Decapsulate`) — collapsing them would force one of the two
  to expose methods that panic or error unconditionally.
- **Storing the expanded private key instead of the seed.** Rejected: the
  seed is smaller, is the representation FIPS 203/204 define for key
  transport and storage, and lets `GetKey` re-derive byte-identical key
  material without a second serialization format per algorithm.
- **A shared allowlist of "FIPS-approved" PQC algorithms maintained by this
  project.** Rejected per the project-wide rule
  (see [`../fips/engineering.md`](../fips/engineering.md)): FIPS enforcement for
  the algorithms the Go Cryptographic Module implements is the stdlib's job.
  The three exceptions — the `fips140.Enabled()` checks of
  `pkg/quantum/mlkem512`, `pkg/quantum/slhdsa` and `pkg/quantum/hsslms` — exist
  only because CIRCL and this repository's own HSS/LMS code are invisible to the
  module boundary, not because this project second-guesses the module's own
  decisions.
