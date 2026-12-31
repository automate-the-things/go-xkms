# Sealing and Barrier — CLI

> **Status: NORMATIVE** · Feature: `sealing-and-barrier` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`. The top-level `seal` / `unseal` / `can-seal` data verbs. Global flags: [`../key-management/cli.md`](../key-management/cli.md).

There is no `xkmsctl barrier` group: the barrier is go-qrdb's, and xkms does not
re-expose its verbs. Only the data-level sealing verbs are here.

## Data-level sealing

Separate from the barrier: sealing an arbitrary payload with a backend's native
mechanism.

| Verb | Args | Purpose |
|---|---|---|
| `seal <data>` | data | Seal with the backend's mechanism |
| `unseal <ciphertext>` | ciphertext | Unseal |
| `can-seal` | — | Whether the current backend can seal |

```
xkmsctl can-seal --backend tpm2
xkmsctl seal "secret payload" --backend tpm2 --tpm-policy platform
xkmsctl seal "secret payload" --backend software --key-id vault-key
```

| Flag | Verbs | Purpose |
|---|---|---|
| `--key-id` | both | the sealing key; on `tpm2` it names the sealed object, and `unseal` requires the `key_id` the seal printed |
| `--aad` | both | additional authenticated data |
| `--password` | both | authorization value of a TPM sealed object |
| `--data-file` | `seal` | read the data from a file instead of the argument |
| `--tpm-policy` | `seal` | TPM policy the object is bound to: `platform` or a named policy |
| `--ciphertext`, `--ciphertext-file` | `unseal` | the ciphertext in base64, or a file that holds it, instead of the argument |
| `--nonce`, `--tag` | `unseal` | nonce and authentication tag in base64, where the backend returned them |
| `--tpm-public`, `--tpm-private` | `unseal` | the TPM sealed object's two areas in base64, as the seal printed them |

On `tpm2` a seal must name `--tpm-policy`, `--password` or both; a seal with
neither is refused (`ErrSealUnprotected`), because nothing would protect the
object. With a policy, the password counts only inside it. See
[`../tpm2/engineering.md`](../tpm2/engineering.md) §"Object
authorization".

`--aad` binds additional authenticated data on every backend, `tpm2` and
`vault` included; `unseal` must present the same `--aad`. On `tpm2` at most 80
bytes of data seal with `--aad`.

```
xkmsctl seal "secret payload" --backend tpm2 --tpm-policy platform --aad volume=root
xkmsctl unseal --backend tpm2 --key-id "$KEY_ID" --aad volume=root \
  --tpm-public "$TPM_PUBLIC" --tpm-private "$TPM_PRIVATE"
```

`seal` prints JSON. On `tpm2` the sealed value is its `tpm_public` and
`tpm_private` fields, and its `ciphertext` is empty: `unseal` takes both
areas and no ciphertext, and one area without the other is refused
(`ErrTPMAreasRequired`). On the other backends pass `ciphertext`, with
`nonce` and `tag` where they are printed.

An unseal that fails because the backend established that the sealed value
is wrong — modified, truncated, from another key or backend, or a different
`--aad` — prints an error beginning `sealed data failed authentication`;
retrying it will not help. Any other error is not proof of an outage: a
backend whose own answer is ambiguous (a PKCS#11 token returning
`CKR_GENERAL_ERROR`, as SoftHSM before 2.7.0 does for a modified value)
reports bad data without that prefix.

`--key-id` names one of the calling tenant's keys; without it the tenant's
own default sealing key is used. On `tpm2` a seal creates its object in the
calling tenant's own scope, and prints the `key_id` the unseal needs (see [`api.md`](api.md) §"Data-level sealing is tenant-scoped").

## Node seal secrets: `xkmsd seal-pkcs11-pin`, `xkmsd seal-vault-token`

Binary: `xkmsd`. Two node seals need a secret before the node's barrier, or
anything behind it, is open: `pkcs11` logs in to its token with the user PIN,
and `vault` authenticates to Transit with a token. Each verb seals its secret
into the pre-barrier store, so that `xkmsd` with the matching
`barrier.strategy` unseals the node with no operator present. Run it once,
and again whenever the secret or the platform PCRs change.

| Verb | Secret | Store key | Released by |
|---|---|---|---|
| `seal-pkcs11-pin` | PKCS#11 token user PIN | `platform/pkcs11-pin` | `barrier.strategy: pkcs11` |
| `seal-vault-token` | Vault token | `platform/vault-token` | `barrier.strategy: vault` |

| Flag | Default | Meaning |
|---|---|---|
| `--config string` | none (required) | The configuration `xkmsd` loads; the TPM (`backends.tpm2`) and the store directory (`<datastore.path>/preseal`) come from it |

The secret is read from standard input, with its trailing newline removed.
There is no flag form. The TPM must have the Platform SRK enrolled.

```
xkmsd seal-pkcs11-pin --config /etc/xkmsd/xkmsd.yaml < /run/secrets/token-pin
xkmsd seal-vault-token --config /etc/xkmsd/xkmsd.yaml < /run/secrets/vault-token
```

Errors: `ErrSealSecretConfigRequired` (no `--config`), `ErrSealSecretEmpty`,
`ErrSealSecretReadFailed`, a `*embeddednode.NodeSealError` naming the
step that failed while the TPM and the store were opened, or a
`*preseal.SealError` when the seal itself failed. A later boot that cannot release the
secret fails closed with `*preseal.RefusedError` (the platform PCRs changed)
or `*preseal.NotFoundError` (the secret was never sealed).

The cloud KMS node seals (`awskms`, `gcpkms`, `azurekv`) have no verb. Each
authenticates as its `credential_source` says: with the machine's own identity
(`instance`), which stores nothing, or with a credential in the pre-barrier
store (`preseal`), which a program puts there (see
[`engineering.md`](engineering.md) §"Cloud seal credential").

## go-enclave provider

No CLI surface: the go-enclave provider bridge (`pkg/enclaveprovider`) is a
library seam that a Go program wires into its own go-enclave `Sealer`. See
[`api.md`](api.md) §"go-enclave provider".

## TPM policies

Named TPM policies
are managed with `xkmsctl tpm policy`; a TPM2 seal binds to one with
`seal --tpm-policy`. See [`../tpm-policies/cli.md`](../tpm-policies/cli.md).

## Exit codes

`0` on success. A failed seal or unseal is non-zero and never partial.

## Parity coverage

`CommandDefinition` entries exist for `seal`, `unseal` and `can-seal`.
