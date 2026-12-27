# LUKS key release

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

A volume on a node is opened as LUKS2 with a keyslot credential that go-xkms releases on the node's evidence. The credential is a keyslot passphrase, not the volume key, so revoking or rotating it is a keyslot operation and the LUKS2 header names the key and the release policy that open it. The header sits on the device and is readable by whoever holds the device; it carries no key material. go-luks2 holds no key-service code: the provider lives in `pkg/luks`.

## Acceptance

`pkg/luks` opens a volume with a credential obtained from `attested-key-release`: a go-luks2 `KeyProvider` whose passphrase is a `ReleaseKey` call and whose LUKS2 token records the key identifier and the release policy. Enrolling writes a keyslot for it, rotating the credential is a keyslot change with no data re-encryption, and the credential goes from the release response into a go-enclave handle and the kernel keyring only. A node whose evidence is refused opens nothing. The cipher, key-derivation function and integrity mode are parameters recorded in the LUKS2 header. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: `aes-xts-plain64`. The volume is confidential to the storage it sits on; a change of the volume key and block integrity are go-luks2's `online-key-rotation` and `integrity`, and this row claims neither. Seams: consumes go-luks2 (`KeyProvider`, `Enroll`, `UnlockWithProvider`); provides go-quicbaas and go-trusted-platform `volume`.

## Implementation

`pkg/luks/keyrelease.go`:

- `ReleaseProvider` is the go-luks2 `KeyProvider`. `Passphrase` calls the node's `ReleaseFunc` (the `ReleaseKey` call that presents the node's evidence) and opens the release with a `Recipient` into a go-enclave handle. `HPKERecipient` opens it with the P-256 key the evidence binds. It refuses a release for another key, under another suite, with no attestation result or with other HPKE info. `Token` writes a `go-xkms-key-release` token with the members `key_id`, `release_policy` and `integrity`.
- `FormatWithRelease` formats the container with a one-use random credential. It then enrolls the released credential and removes the one-use keyslot. A refused release erases the container.
- `Enroll` adds the keyslot and token to a volume under a volume key the caller has already recovered.
- `RotateRelease` enrolls the next credential and then removes the old keyslot and token. The volume key and the data are not touched. If it fails before the removal, the old credential still opens the volume.
- `UnlockWithRelease` returns the volume key. `ActivateWithRelease` maps the volume, and dm-crypt takes the volume key through the kernel keyring. Both refuse a node whose evidence is refused (`ErrReleaseRefused`, which wraps the `*keyrelease.RefusalError`).
- `VolumeParams.Negotiate` fills in the defaults: cipher `aes-xts-plain64`, go-luks2's KDF for the running mode, and integrity mode `none`. It refuses a cipher or KDF that is outside a `VolumePolicy` or that the build lacks, and refuses any integrity mode other than `none`.
- The crypto policy governs the cipher, key size, KDF and integrity mode of a volume when the caller passes it. A new volume or keyslot takes them only from the allowed set (`ErrNoAllowedAlgorithm`). An existing volume with a retired value opens until the policy's `VerifyUntil`; after that it is refused with `ErrAlgorithmRetired` before the release is called. Where the policy limits a parameter, a header value it does not know (another KDF, a segment under dm-integrity) is refused before the release too. A default the policy permits stays the default of go-luks2, and an Argon2 cost with no KDF named is judged as `argon2id`. With no policy nothing changes.

An SDK user imports `github.com/jeremyhahn/go-xkms/sdk/go/luks`, which re-exports these types, functions and errors, and the `Release` and `RefusalError` that a `ReleaseFunc` returns. The volume itself is a go-luks2 `*luks2.Volume`, opened with `luks2.Open`.

Tests:

- `pkg/luks/keyrelease_test.go`: format, unlock, rotate and the refusals.
- `pkg/luks/keyrelease_enroll_test.go`: `Enroll` on a volume that a passphrase opens; the passphrase still opens it afterwards.
- `sdk/go/luks/luks_test.go`: format, unlock and a refused release through the SDK's names only.
- `make integration-test-luks-key-release` (`test/integration/luks-key-release/`): the lifecycle, and `Enroll` and `ActivateWithRelease` on an existing volume. As root it maps the volume, writes and reads data through the mapping, and checks that dm-crypt took the volume key as a `logon` key that is no longer in the keyring. Without root it checks that the activation is refused, and maps nothing.
