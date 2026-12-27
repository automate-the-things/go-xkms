# Platform Secrets — CLI

> **Status: NORMATIVE** · Feature: `platform-secrets` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`, group `platform` (`cmd/xkmsctl/platform.go`). Global flags:
[`../key-management/cli.md`](../key-management/cli.md).

xkmsd has a platform store only when `credentials.seal_strategy` is `tpm2`,
`awskms`, `gcpkms` or `azurekv`. With `manual` (the default) or `barrier`,
every verb fails with "not configured". So does every verb with
`--transport embedded`.

| Verb | Args | Purpose |
|---|---|---|
| `platform put <name>` | name | Store a secret |
| `platform get <name>` | name | Retrieve and unseal it |
| `platform delete <name>` | name | Remove it |
| `platform list` | — | List secret **names** |
| `platform reseal <name>` | name | Re-seal against the current platform state |
| `platform status` | — | Report the store's state |

## `platform put <name>`

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--value` | string | `""` | secret value; `-` reads stdin; read from a prompt when omitted; not together with `--file` |
| `--file` | string | `""` | read the secret bytes from a file |

```
xkmsctl platform put upstream-api-token
printf '%s' "$TOKEN" | xkmsctl platform put upstream-api-token --value -
xkmsctl platform put webhook-secret --file ./webhook.key
```

Omitting both flags prompts without echo on a terminal, and otherwise reads one
line from stdin. `-` reads all of stdin and drops trailing newlines; `--file`
keeps every byte. An empty secret is refused. A literal value on the command line
lands in shell history and `ps` output.

**`put` over an existing name overwrites it with a fresh seal.** There is no
versioning and no previous value to recover.

## `platform get <name>`

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--output` | string | `""` | write the raw bytes to a file at mode 0600 |

```
xkmsctl platform get upstream-api-token --output /run/secrets/token
xkmsctl platform get upstream-api-token          # base64, to stdout
```

Without `--output` the secret goes to stdout, base64-encoded — and into your
scrollback.

On this verb `--output` is the file, not the global output format, and the
short form `-o` is refused as an unknown flag. `platform get x --output json`
writes the secret to a file named `json`.

## `platform list` / `delete` / `status`

```
xkmsctl platform list -o json
xkmsctl platform delete upstream-api-token
xkmsctl platform status -o json
```

`list` returns **names**. Names are not secret; values are.

`status` prints whether the store is available, the number of secrets and their
names. Over REST and QUIC the number is always 0 and the names are missing; use
`list` there. The sealer is not reported on any transport.

## `platform reseal <name>`

```
xkmsctl platform reseal upstream-api-token
```

Reads the current plaintext, discards the old sealed copy, and writes it back
sealed against the machine's **current** state.

It refreshes a secret that still opens. It does not repair one that no longer
does: on a TPM-sealed store a firmware or boot change makes existing secrets
unopenable, and `reseal` then fails too, because it has to read the value first.
Before a planned change, `get` the value; after it, `put` the value again.

Three things to hold onto:

- It is **explicit on purpose**. Resealing automatically on every read would
  rebind secrets to whatever state the machine happens to be in.
- It re-binds to *this* machine, *now*. Run it on a machine whose state you have
  not verified and you have just blessed that state.
- It deletes the old copy before it writes the new one. If the write fails, the
  secret is gone from the store. Keep a copy of a value you cannot recreate.

## "Not found" and "cannot open" are different

A secret that will not unseal because the platform state changed is **not** a
missing secret. If `get` fails, check whether the platform state changed before
concluding that the name was never stored.

## Is this store actually sealed?

The store does not seal — its backend does. xkmsd always builds its store on a
sealed backend, with the sealer `credentials.seal_strategy` names. A program that
embeds `pkg/seal` can build one on a plain file or memory backend, where values
are stored as-is. The CLI cannot tell the two apart; `platform status` does not
say.

## Exit codes

`0` on success. Non-zero for a missing name, a value that cannot be unsealed in
the current state, or a failed reseal.

## Parity coverage

All six verbs have a `CommandDefinition`
(`PlatformCommands`, `test/integration/api/commands/commands_platform.go`), but
the CLI matrix runs none of them on any transport: its server fixture uses
`credentials.seal_strategy: barrier`, which has no platform store
(`ReasonNoPlatformStore`, `test/integration/api/commands/matrix.go`).
