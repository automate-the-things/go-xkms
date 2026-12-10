# LUKS key release

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A volume on a node is opened as LUKS2 with a keyslot credential that go-xkms releases on the node's evidence. The credential is a keyslot passphrase, not the volume key, so revoking or rotating it is a keyslot operation and the LUKS2 header names the key and the release policy that open it. The header sits on the device and is readable by whoever holds the device; it carries no key material. go-luks2 holds no key-service code: the provider lives in `pkg/luks`.

## Acceptance

`pkg/luks` opens a volume with a credential obtained from `attested-key-release`: a go-luks2 `KeyProvider` whose passphrase is a `ReleaseKey` call and whose LUKS2 token records the key identifier and the release policy. Enrolling writes a keyslot for it, rotating the credential is a keyslot change with no data re-encryption, and the credential goes from the release response into a go-enclave handle and the kernel keyring only. A node whose evidence is refused opens nothing. The cipher, key-derivation function and integrity mode are parameters recorded in the LUKS2 header. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: `aes-xts-plain64`. The volume is confidential to the storage it sits on; a change of the volume key and block integrity are go-luks2's `online-key-rotation` and `integrity`, and this row claims neither. Seams: consumes go-luks2 (`KeyProvider`, `Enroll`, `UnlockWithProvider`); provides go-quicbaas and go-trusted-platform `volume`.
