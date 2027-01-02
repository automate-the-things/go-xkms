# Crypto Backends — User Guide

> **Status: NORMATIVE** · Feature: `crypto-backends` · Repo: `go-xkms` · Last verified: 2026-12-27

## Which backend should I use?

| If you want… | Use | Because |
|---|---|---|
| to get started, or to run in CI | `software` | no hardware, no accounts, works everywhere |
| keys that physically cannot leave the machine | `tpm2` | keys can be marked fixed to the TPM, and can be attested |
| an HSM or smartcard you already own | `pkcs11` | any Cryptoki token, including Nitrokey HSM |
| keys managed by your cloud provider | `awskms`, `gcpkms`, `azurekv` | the provider's HSM holds the material |
| HashiCorp Vault as the key service | `vault` | transit engine |
| post-quantum signatures or encapsulation | `quantum` | ML-DSA, ML-KEM; for applications that embed the SDK, `xkmsd` has no `quantum` section |
| a signing key split across several holders | `frost` | threshold signatures; see the FROST guide |
| your phone as the secure element | `phone` | TEE/StrongBox via the xkey pairing protocol; ML-DSA keys too, on a phone whose hardware makes them |
| a device backend from another module | its own name | registered through the hook in [`engineering.md`](engineering.md#registering-a-backend-from-another-module); the AVR device backend is trusted-firmware's `xkms/avr` |

## Before you commit to one

Ask the server what it actually has, and what that backend can actually do:

```
xkmsctl backends list
xkmsctl backends info tpm2 -o json
curl -H "Authorization: Bearer $TOKEN" https://xkms.example.com/api/v1/backends/tpm2
```

`backends info` prints only whether the backend has keys, is hardware backed,
signs, decrypts and rotates keys. The REST call returns the whole capability
block, and it is the one that matters. Two deployments can both offer
`pkcs11` and disagree about whether export is allowed, because the token's own
policy is stricter than the software's ceiling. Read the capability block rather
than assuming.

The capabilities you will care about most:

- **`HardwareBacked`** — is the private key outside this process?
- **`Export`** — can you ever get the material back out? On Azure Key Vault the
  answer is no, even though import works.
- **`Attestation`** — can this backend prove where a key was made?
- **`Sealing`** — can it protect arbitrary data with its own mechanism?

## Prerequisites per backend

- **software / pkcs8** — a writable key directory (`--key-dir`).
- **tpm2** — a TPM present, or the simulator for development. The simulator
  serves one client at a time; two test runs against the same simulator will
  block each other.
- **pkcs11** — the token's Cryptoki `.so`, the slot number, and the user PIN.
  Set the security-officer PIN before the user PIN on a fresh token.
- **cloud (awskms / gcpkms / azurekv / vault)** — credentials on the
  **server's** side, never on the command line:
  - **awskms** — static keys from config, or the AWS default credential chain.
  - **gcpkms** — a credentials file, or Application Default Credentials.
  - **azurekv** — a service principal, or `DefaultAzureCredential`.
  - **vault** — a token; Vault has no other auth method here.

  A program that embeds the SDK can give awskms, gcpkms and azurekv a
  `cloudidentity.Source` instead, as the setting `credential_source`. The
  backend then uses only that source's credential and none of the above.

  In `xkmsd` config, `credential_source` is for a seal only: a cloud barrier or
  platform secret store needs it set to `instance` or `preseal`
  ([`../sealing-and-barrier/user.md`](../sealing-and-barrier/user.md)).

  Secret fields in `xkmsd` config are `credential://` references. Each
  backend's keys are listed in
  [`engineering.md`](engineering.md#per-backend-configuration).
- **phone** — a paired xkey-android device. An ML-DSA key is made in the phone's
  hardware or refused; a key held in the phone's software is made only when
  asked for.

## "That backend is not compiled in"

Every backend is compiled in by default. A build can leave one out with its
`WITH_*` toggle set to `0`: `WITH_PKCS11`, `WITH_AWS_KMS`, `WITH_GCP_KMS`,
`WITH_AZURE_KV`, `WITH_VAULT`, `WITH_FROST`. The `software`, `pkcs8`, `tpm2` and
`quantum` backends are always compiled; `WITH_TPM2` only affects the TPM slot
of the PKCS#11 provider module.

If you configure a backend the binary does not have:

- **`xkmsd`** refuses to start, with an error such as
  `xkms: backend "vault" is not compiled into this binary; build with WITH_VAULT=1 (build tag "vault")`.
  This covers an enabled `awskms`, `gcpkms`, `azurekv`, `vault` or `frost`
  section, and such a backend named by `default_backend`,
  `backends.frost.secret_backend`, `barrier.strategy`,
  `credentials.seal_strategy` or, in a cluster of more than one member without
  `raft_tls` files, `cluster.raft_enrollment.key_backend`. A configured `pkcs11` backend, or an RNG whose
  `rng.mode` or `rng.fallback_mode` is `pkcs11`, is refused with
  `server: backend not compiled in: PKCS#11 (use -tags pkcs11)`. A restart
  with that configuration leaves the daemon down until you rebuild or change
  the configuration. `xkmsd init` refuses the same configurations before it
  writes anything.
- **An application using the SDK** (`xkms.AutoInitialize`) refuses to start
  with an error such as
  `xkms: backend "vault" is not compiled into this binary; build with WITH_VAULT=1 (build tag "vault")`.

Rebuild with the toggle on rather than falling back — a build that quietly
used software instead would put your keys somewhere you did not choose.

```
make build-full          # every feature on
xkmsctl backends list    # tells you what the server really has
```

## Moving a key between backends

```
xkmsctl key copy web-tls web-tls-cloud --dest-backend awskms
```

This only works when the source key is exportable and the destination supports
import. A TPM key marked fixed cannot be copied anywhere, ever — that is the
guarantee you bought.

## Troubleshooting

| What you see | What it means |
|---|---|
| backend missing from `backends list`, or `not compiled into this binary` | compiled out; rebuild with its `WITH_*` toggle on |
| `resolving key storage for backend …` | the SDK could not derive that backend's key storage from the datastore; fix the datastore, the backend is not skipped |
| `pkcs11: SO PIN required for this operation on YubiKey PIV (provide management key)` | a YubiKey PIV token needs its management key to generate or delete a key |
| export refused on Azure Key Vault | expected — it supports import and not export |
| operations hang against the TPM simulator | another process holds the single simulator connection |
| a cloud backend fails with credentials errors | fix the **server's** environment, not the client's |

## Where to go next

- Doing things with the keys: [`../key-management/user.md`](../key-management/user.md)
- Hardware sealing and PCR policies: [`../tpm2/user.md`](../tpm2/user.md)
- Token PINs and lockout: [`../pin-management/user.md`](../pin-management/user.md)
