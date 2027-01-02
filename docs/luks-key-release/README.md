# LUKS key release

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

A volume on a node is opened as LUKS2 with a keyslot credential that go-xkms releases on the node's evidence. The credential is a keyslot passphrase, not the volume key, so revoking or rotating it is a keyslot operation and the LUKS2 header names the key and the release policy that open it. The header sits on the device and is readable by whoever holds the device; it carries no key material. go-luks2 holds no key-service code: the provider lives in `pkg/luks`.

## Acceptance

`pkg/luks` opens a volume with a credential obtained from `attested-key-release`: a go-luks2 `KeyProvider` whose passphrase is a `ReleaseKey` call and whose LUKS2 token records the key identifier and the release policy. Enrolling writes a keyslot for it, rotating the credential is a keyslot change with no data re-encryption, and the credential goes from the release response into a go-enclave handle only; dm-crypt takes the volume key through the kernel keyring. A node whose evidence is refused opens nothing. The cipher, key-derivation function and integrity mode are parameters recorded in the LUKS2 header. The integrity mode is any mode go-luks2 `integrity` offers in the running build, narrowed by the volume policy as the cipher is; the token records it, and a header whose mode differs from the token's is refused. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: `aes-xts-plain64`. The volume is confidential to the storage it sits on; a change of the volume key and block integrity are go-luks2's `online-key-rotation` and `integrity`, and this row claims neither; no integrity mode detects a block or a volume put back to an older state. Seams: consumes go-luks2 (`KeyProvider`, `Enroll`, `UnlockWithProvider`); provides go-quicbaas and go-trusted-platform `volume`.

## Implementation

`pkg/luks/keyrelease.go`:

- `ReleaseProvider` is the go-luks2 `KeyProvider`. `Passphrase` calls the node's `ReleaseFunc` (the `ReleaseKey` call that presents the node's evidence) and opens the release with a `Recipient` into a go-enclave handle. `HPKERecipient` opens it with the P-256 key the evidence binds. It refuses a release for another key, under another suite, with no attestation result or with other HPKE info. `Token` writes a `go-xkms-key-release` token with the members `key_id`, `release_policy` and `integrity`, the integrity mode of the volume. `ProviderFromToken` refuses a token with a mode the build does not know (`ErrInvalidReleaseToken`).
- `FormatWithRelease` formats the container with a one-use random credential. It then enrolls the released credential and removes the one-use keyslot. A refused release erases the container.
- `Enroll` adds the keyslot and token to a volume under a volume key the caller has already recovered. The new token records the integrity mode of the header. If the provider comes from a token of another mode, or a key-release token on the volume records another mode, `Enroll` returns `ErrInvalidReleaseToken` before it calls the release or writes a keyslot. It then checks that mode, `none` included, and the KDF against the policies the caller passes. A value outside a policy, or one a policy retired, is `ErrNoAllowedAlgorithm`, also before the release is called or a keyslot is written.
- `RotateRelease` enrolls the next credential and then removes the old keyslot and token. The volume key and the data are not touched. If it fails before the removal, the old credential still opens the volume. The new token records the integrity mode as `Enroll`'s does. The mode and the KDF of the new keyslot are checked as `Enroll` checks them, before the release of the old or the new credential is called.
- `UnlockWithRelease` returns the volume key. `ActivateWithRelease` maps the volume, and dm-crypt takes the volume key through the kernel keyring. Both refuse a node whose evidence is refused (`ErrReleaseRefused`, which wraps the `*keyrelease.RefusalError`). Both compare the integrity mode of the header with the one in every key-release token before the first release is called. A difference in one token, in either direction and `none` against a mode included, refuses the volume with `ErrInvalidReleaseToken`, whatever the order of the tokens. A token whose mode cannot be read opens nothing and does not refuse the others.
- `VolumeParams.Negotiate` fills in the defaults: cipher `aes-xts-plain64`, go-luks2's KDF for the running mode, and integrity mode `none`. It refuses a cipher, KDF or integrity mode that is outside a `VolumePolicy` or that the build lacks, and an integrity mode that does not go with the cipher. An integrity mode left open is `none` even when a policy refuses `none`: the volume is then refused, not given another mode. The mode chooses the cipher only when the caller names no cipher.
- The crypto policy governs the cipher, key size, KDF and integrity mode of a volume when the caller passes it. A new volume takes all four only from the allowed set, and a new keyslot its KDF and the integrity mode of its volume (`ErrNoAllowedAlgorithm`). `Enroll` and `RotateRelease` do not check the cipher and key size of the volume as a new use. An existing volume with a retired value opens until the policy's `VerifyUntil`; after that it is refused with `ErrAlgorithmRetired` before the release is called. A volume whose integrity mode is retired opens in that time but takes no new keyslot, so its credential is not rotated under that policy. Where the policy limits a parameter, a header value it does not know (another KDF or integrity mode) is refused before the release too. The key size it judges is the cipher's, without the key of an HMAC integrity mode. A default the policy permits stays the default of go-luks2, and an Argon2 cost with no KDF named is judged as `argon2id`. With no policy nothing changes.

An SDK user imports `github.com/jeremyhahn/go-xkms/sdk/go/luks`, which re-exports these types, functions and errors, and the `Release` and `RefusalError` that a `ReleaseFunc` returns. The volume itself is a go-luks2 `*luks2.Volume`, opened with `luks2.Open`.

### Integrity modes

| Mode | Cipher | FIPS 140-3 mode |
|---|---|---|
| `none` (default) | any cipher go-luks2 offers without a mode; default `aes-xts-plain64` | accepted |
| `hmac(sha256)`, `hmac(sha512)` | `aes-xts-plain64` | accepted |
| `aead` (AES-256-GCM) | `aes-gcm-random` | refused for a new volume, and for an existing one before the release is called |

- A volume with a mode other than `none` is mapped through dm-integrity, and a block changed on the device fails to read. Formatting one writes the tags of the whole data area through device-mapper, so it needs a block device and root; a regular file must be attached to a loop device first.
- No mode detects a rollback. A block, or the whole volume, put back to an older state with its tags reads without an error.
- The token and the header are both plaintext on the device. The comparison finds a mode changed in one of them, not the same change made in both.
- A volume with `none` in its token and no integrity in its header opens as it did before the modes were offered.

### Tests

- `pkg/luks/keyrelease_test.go`: format, unlock, rotate and the refusals.
- `pkg/luks/keyrelease_integrity_test.go`: the integrity modes, in the header, the token and the policy.
- `pkg/luks/keyrelease_enroll_test.go`: `Enroll` on a volume that a passphrase opens; the passphrase still opens it afterwards.
- `sdk/go/luks/luks_test.go`: format, unlock and a refused release through the SDK's names only.
- `make integration-test-luks-key-release` (`test/integration/luks-key-release/`): the lifecycle, and `Enroll` and `ActivateWithRelease` on an existing volume. As root it maps the volume, writes and reads data through the mapping, and checks that dm-crypt took the volume key as a `logon` key that is no longer in the keyring. Without root it checks that the activation is refused, and maps nothing. The test there that changes a block behind the mapping (`luks_integrity_test.go`) needs root, loop devices, dm-crypt and dm-integrity, and is skipped without root.
- `make integration-test-luks-key-release-root`: the same suite as root in the devcontainer, on a host that has those devices; there a skipped test fails the run. No CI job runs this target.
