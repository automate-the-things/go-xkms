# Platform Secrets — CLI

> **Status: NORMATIVE** · Feature: `platform-secrets` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`. Global flags:
[`../key-management/cli.md`](../key-management/cli.md).

| Group | Store | Source |
|---|---|---|
| `secret` | the secrets of your tenant, with versions | `cmd/xkmsctl/secret.go` |
| `platform` | the machine's sealed store, without versions | `cmd/xkmsctl/platform.go` |

## `secret`

The commands reach go-qrdb's secrets service through `OpenSecrets`
([`api.md`](api.md)). The tenant is the one of your client certificate or token.
The service checks its `credentials:*` permissions on every call.

It is served over `unix`, `rest`, `grpc` and `mcp`. `quic` and `embedded` are
refused, and so is a `--server` without TLS (`http://`, `grpc://`, `mcp://`).
Over `rest` and `mcp` the caller must be a client certificate: `--token` is
refused there.

| Verb | Purpose |
|---|---|
| `secret put <name>` | Store a value. Over an existing name it is the next version, and the value it replaces is not kept; use `rotate --grace-period` to keep it for a while |
| `secret get <name>` | Read the current value or one version |
| `secret list` | List secret **names** |
| `secret versions <name>` | List the versions that can still be read |
| `secret describe <name>` | Show version, delete and destroy state, and metadata |
| `secret metadata <name>` | Replace the metadata |
| `secret delete <name>` | Refuse reads, keep every version |
| `secret undelete <name>` | Make a deleted secret readable again |
| `secret destroy <name>` | Wipe the data of versions, for good |
| `secret purge <name>` | Remove the secret and all its versions, for good |
| `secret rotate <name>` | Replace the value, with a grace period for the old one |
| `secret rotation-policy get <name>` | Show the rotation schedule |
| `secret rotation-policy set <name>` | Set or stop the rotation schedule |

| Flag | On | Default | Purpose |
|---|---|---|---|
| `--file` | `put`, `rotate` | `""` | read the value from a file, every byte kept |
| `--version` | `get` | `0` | version to read; 0 is the current one |
| `--output-file` | `get` | `""` | write the raw value to a file at mode 0600 |
| `--set` | `metadata` | — | `key=value` to keep; repeat for more |
| `--clear` | `metadata` | `false` | remove all metadata |
| `--version` | `destroy` | — | version to destroy; repeat for more |
| `--all` | `destroy` | `false` | destroy every version |
| `--yes` | `destroy`, `purge` | `false` | do not ask |
| `--grace-period` | `rotate` | `0s` | how long the old version stays readable, in whole seconds |
| `--interval` | `rotation-policy set` | `""` | time between rotations, such as `720h` |
| `--retain` | `rotation-policy set` | `0` | earlier versions to keep |
| `--disable` | `rotation-policy set` | `false` | stop scheduled rotation |

```
xkmsctl secret put db/password
printf '%s' "$TOKEN" | xkmsctl secret put api-token
xkmsctl secret rotate db/password --file ./new --grace-period 24h
xkmsctl secret get db/password --version 1 --output-file /run/secrets/old
xkmsctl secret metadata db/password --set owner=billing --set env=prod
xkmsctl secret destroy db/password --version 1
```

**No flag takes the value.** It would show in the shell history and in `ps`.
Without `--file`, `put` and `rotate` prompt without echo on a terminal, and
otherwise read all of stdin and drop trailing newlines. An empty value is
refused.

**`get` prints the raw bytes** and adds no newline. With `-o json` the value is
base64.

**`destroy` and `purge` ask first**, and send nothing unless the answer is `y`
or `yes`. In a script, stdin has no answer, so give `--yes`. `destroy` needs
`--version` or `--all`. After `destroy` the numbers stay in `describe`; after
`purge` nothing is left.

`metadata` replaces all pairs: one that is not named is removed. Metadata is not
secret.

## `platform`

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

Reads the current plaintext and writes it over the old sealed copy, sealed
against the machine's **current** state.

It refreshes a secret that still opens. It does not repair one that no longer
does: on a TPM-sealed store a firmware or boot change makes existing secrets
unopenable, and `reseal` then fails too, because it has to read the value first.
Before a planned change, `get` the value; after it, `put` the value again.

Two things to hold onto:

- It is **explicit on purpose**. Resealing automatically on every read would
  rebind secrets to whatever state the machine happens to be in.
- It re-binds to *this* machine, *now*. Run it on a machine whose state you have
  not verified and you have just blessed that state.

A reseal that fails leaves the old copy as it was.

## "Not found" and "cannot open" are different

A secret that will not unseal because the platform state changed is **not** a
missing secret. If `get` fails, check whether the platform state changed before
concluding that the name was never stored.

## Is the platform store actually sealed?

The store does not seal — its backend does. xkmsd always builds its store on a
sealed backend, with the sealer `credentials.seal_strategy` names. A program that
embeds `pkg/seal` can build one on a plain file or memory backend, where values
are stored as-is. The CLI cannot tell the two apart; `platform status` does not
say.

## Exit codes

`0` on success, `1` for any failure: a missing name, a refused caller, an answer
other than yes to `secret destroy` or `secret purge`, a platform value that
cannot be unsealed in the current state, a failed reseal.

## Parity coverage

The `secret` verbs run in the CLI matrix as one chain on `unix`, `rest`, `grpc`
and `mcp` (`SecretCommands`,
`test/integration/api/commands/commands_secret.go`). On `quic` and `embedded`
they are skipped with the reason (`ReasonNoSecretsTransport`).

All six `platform` verbs have a `CommandDefinition`
(`PlatformCommands`, `test/integration/api/commands/commands_platform.go`), but
the CLI matrix runs none of them on any transport: its server fixture uses
`credentials.seal_strategy: barrier`, which has no platform store
(`ReasonNoPlatformStore`, `test/integration/api/commands/matrix.go`).
