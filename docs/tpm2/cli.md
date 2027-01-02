# TPM 2.0 — CLI

> **Status: NORMATIVE** · Feature: `tpm2` · Repo: `go-xkms` · Last verified: 2026-12-27

`xkmsctl tpm` holds TPM policies (`tpm policy`, see
[`../tpm-policies/cli.md`](../tpm-policies/cli.md)) and their signing
authority (`tpm authority rotate`); it has no verb that drives the TPM itself.
A tenant's TPM mode is set with
`xkmsctl tenant tpm-mode <tenant-id> [none|shared|vtpm]`, and the virtual TPM
of a `vtpm` tenant with `xkmsctl tenant vtpm`.
The TPM is reached through whichever feature is using it, by selecting it as
the backend or strategy:

| To do this | Use | Documented in |
|---|---|---|
| put a key in the TPM | `xkmsctl --backend tpm2 key generate …` | [`../key-management/cli.md`](../key-management/cli.md) |
| attest a TPM-resident key | `xkmsctl key attest <id> --backend tpm2` | [`../key-management/cli.md`](../key-management/cli.md) |
| seal data to platform state | `xkmsctl seal <data> --backend tpm2 --tpm-policy platform` | [`../sealing-and-barrier/cli.md`](../sealing-and-barrier/cli.md) |
| protect the barrier with the TPM | configure the go-qrdb seal strategy `tpm2` (no `xkmsctl barrier` verb) | [`../sealing-and-barrier/architecture.md`](../sealing-and-barrier/architecture.md) |
| manage the TPM-backed PIN | `xkmsctl pin …` | [`../pin-management/cli.md`](../pin-management/cli.md) |
| store PIV certificates in NV | `xkmsctl piv …` (server configured `tpm2`) | [`../piv-smartcard/cli.md`](../piv-smartcard/cli.md) |
| enroll a device by its TPM | `trusted-acme-client device enroll` | [`../acme-issuance/cli.md`](../acme-issuance/cli.md) |
| issue a device's IAK, IDevID and LAK certificates | `xkmsctl ca tcg enroll`, `enroll-complete`, `issue-lak`; there is no standalone AK certificate | [`../certificate-authority/api.md`](../certificate-authority/api.md) |
| issue an EK certificate | ACME `endorse-01`; no `ca tcg` call issues one | [`../acme-issuance/api.md`](../acme-issuance/api.md) |

The desktop companion does have a group — `xkey tpm` — covering PCR policies
and TPM state from the client side. See the xkey documentation.

## Device identity enrollment

The CA side is two commands (`cmd/xkmsctl/ca_tcg.go`):

```
xkmsctl ca tcg enroll --cn "Device-001" --packed-csr tcg_csr.bin
xkmsctl ca tcg enroll-complete --enrollment-id <id> --activated-secret secret.bin
```

`enroll` verifies the packed `TCG_CSR_IDEVID` and the EK chain and returns an
enrollment ID and a credential challenge. The device answers it with
`TPM2_ActivateCredential`, and `enroll-complete` presents the recovered secret;
only then does the CA issue the IAK and IDevID certificates.
`ca tcg sign-csr` carries no such proof, and the CA refuses every call to it
(`ErrTCGActivationRequired`). No `ca tcg` command issues an EK certificate:
ACME `endorse-01` does.

On the device side, the
`TPM2_Certify` proving the IDevID lives in the same TPM as the IAK runs
under the IDevID's ADMIN-role policy as the Privacy Administrator, which
requires the endorsement hierarchy authorization (`ek.hierarchy-auth`) at
provisioning time. A device whose provisioning config lacks it cannot produce
a certifiable IDevID, and says so (`ErrDevIDPolicySession`) rather than
emitting an unverifiable CSR. See `user.md`, "Identity keys".

A CA operator sees two things on the device side: the packed CSR's first four
bytes are `01 00 01 00` (§13.1's structure version for an IDevID CSR), and
`xkmsctl ca tcg enroll` and the ACME `enroll-01` path also accept
`00 00 01 00`; and a device whose EK certificate is missing produces no CSR:
`TPM2.Install` stops with `ErrDevIDProvisionEKCert`. See `user.md`,
"Provisioning either completes or refuses".

The identity keys carry the `'IDEVID'` / `'IAK'` `unique` strings of TCG
§7.3.1, an RSA IDevID names no signature scheme, and `device-string` in
the device's `tpm2.Config` appends the optional per-device string. All three are
inputs to how the TPM derives the key, so a device provisioned without them
presents a different key to `ca tcg enroll` and needs its certificates
re-issued. See `user.md`, "Upgrading a device provisioned before this
release".

## Checking what you are actually talking to

Two things are worth confirming on any TPM deployment, because a healthy TPM, a
simulator and a locked-out TPM all look the same until something fails:

```
xkmsctl backends info tpm2 -o json    # is tpm2 configured, and what can it do?
xkmsctl pin lockout -o json           # is the TPM in dictionary-attack lockout?
```

## The simulator is configured differently from a device

Worth knowing before losing an afternoon to it. In the shipped configuration the
TPM simulator is addressed by **`simulator_host` / `simulator_port`** (default
`2321`), not by `device_path`. Putting a `tcp://host:port` string in
`device_path` names a file that does not exist —
`configs/xkmsd-integration.yaml` documents this at length for that reason.

The simulator also serves **exactly one client at a time**: a second connection
blocks rather than being refused, which looks like a hang.

## Parity coverage

The `tpm policy` verbs have `tpm-policy-*` `CommandDefinition` entries. Other
TPM coverage rides on the features that use it — `key-generate-tpm2`, `seal`, `unseal`, `can-seal` — plus
the large simulator suite in `pkg/tpm2` and `test/integration/tpm2`.
