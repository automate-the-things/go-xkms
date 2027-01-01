# Platform Secrets — CLI

> **Status: NORMATIVE** · Feature: `platform-secrets` · Repo: `go-xkms` · Last verified: 2026-12-29

Binary: `xkmsctl`, groups `platform` (`cmd/xkmsctl/platform.go`) and `secret`
(`cmd/xkmsctl/secret.go`). Global flags:
[`../key-management/cli.md`](../key-management/cli.md).

The two groups reach different stores. `platform` is the platform's own sealed
store, without versions. `secret` is the secrets service: each tenant has its
own secrets, with versions and rotation. See
[The `secret` group](#the-secret-group).

## The `platform` group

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

## The `secret` group

The commands dial xkmsd through `OpenSecrets`
([`api.md`](api.md#connecting-to-the-secrets-service)) with the global server,
TLS and token flags. The caller's tenant picks the store.

| Transport | Client certificate | `--token` |
|---|---|---|
| `unix` | yes | yes |
| `grpc` | yes | yes, with TLS |
| `rest`, `mcp` | yes | refused; use a certificate |
| `quic`, `embedded` | refused | refused |

| Verb | Purpose | Permission |
|---|---|---|
| `secret put <name>` | store a value | `credentials:store` |
| `secret get <name>` | read the current version | `credentials:retrieve` |
| `secret get <name> --version N` | read one version | `credentials:retrieve_version` |
| `secret list` | list the **names** | `credentials:list` |
| `secret versions <name>` | list the versions that can be read | `credentials:list_versions` |
| `secret describe <name>` | show the state and the metadata | `credentials:list_versions` |
| `secret metadata <name>` | replace the metadata | `credentials:store` |
| `secret rotate <name>` | store a value as the next version | `credentials:rotate` |
| `secret rotation-policy get <name>` | show the scheduled rotation | `credentials:rotate` |
| `secret rotation-policy set <name>` | set the scheduled rotation | `credentials:rotate` |
| `secret delete <name>` | delete it so that it can be restored | `credentials:delete` |
| `secret undelete <name>` | restore it | `credentials:delete` |
| `secret destroy <name>` | wipe versions for good | `credentials:delete` |
| `secret purge <name>` | remove it and all its versions for good | `credentials:delete` |

The credentials with which xkmsd opens its key backends stay with
`xkmsctl credential`
([`../backend-credentials/cli.md`](../backend-credentials/cli.md)).

`-o json` prints a record for every verb. Only the JSON of `get` holds a value.

### `secret put <name>` and `secret rotate <name>`

| Flag | Verb | Type | Default | Purpose |
|---|---|---|---|---|
| `--file` | both | string | `""` | read the value from this file; `-` is standard input |
| `--grace-period` | `rotate` | duration | `0s` | how long the version before can still be read |

```
printf '%s' 's3cret' | xkmsctl secret put db-password
xkmsctl secret put webhook-secret --file ./webhook.key
xkmsctl secret put db-password
printf '%s' 's3cret-2' | xkmsctl secret rotate db-password --grace-period 24h
```

Without `--file` the value comes from standard input, or, when that is a
terminal, from a prompt that does not echo. A value is never an argument and has
no flag. An empty value is refused.

**A final newline is part of the value.** The bytes of a file and of standard
input are stored as they are, so `echo s3cret | xkmsctl secret put …` stores
seven bytes. `printf '%s'` leaves the newline out. The Enter that ends the prompt
is not part of the value.

`rotate` prints the version numbers, and the time until which the version before
can be read:

```
Secret 'db-password' rotated from version 1 to 2
Version 1 can be read until 2026-12-30T23:34:32Z
```

Without `--grace-period` the version before is wiped at once. `put` over an
existing name also makes a new version and wipes the current one at once. A
version whose grace period still runs stays. `rotate` of a name that does not
exist creates it. `rotate` of a deleted secret is refused.

### `secret get <name>`

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--version` | uint | the current one | version to read |
| `--out-file` | string | `""` | write the value to this file at mode 0600 |

```
xkmsctl secret get db-password --out-file ./db-password
xkmsctl secret get db-password --version 1
xkmsctl secret get db-password -o json
```

Standard output gets the bytes as they are, with no newline added. With
`-o json` the value is base64-encoded:

```
{
  "name": "db-password",
  "value": "czNjcmV0"
}
```

`--out-file` prints nothing of the value. The value goes to a new file of mode
0600 which then takes the name, so an existing file with a wider mode never holds
it.

### `secret list`, `versions` and `describe`

```
xkmsctl secret list
xkmsctl secret list -o json
xkmsctl secret versions db-password
xkmsctl secret describe db-password
```

`list` also shows the names of deleted secrets. `versions` shows the current
version and those whose grace period still runs; the service reports the times of
the second kind only:

```
VERSION   STATE     CREATED                READABLE UNTIL
3         current   -                      -
1         previous  2026-12-29T23:38:55Z   2026-12-30T00:38:55Z
```

`describe` prints the current version, the metadata, the time of a deletion and
the numbers of destroyed versions.

### `secret metadata <name>`

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--set` | string, repeatable | — | a pair `key=value` |
| `--clear` | bool | `false` | remove all metadata |

```
xkmsctl secret metadata db-password --set owner=payments --set env=prod
```

The pairs replace all metadata of the secret; a pair that is not named is
dropped. Metadata is not secret: `describe` prints it.

### `secret rotation-policy get|set <name>`

| Flag of `set` | Type | Default | Purpose |
|---|---|---|---|
| `--interval` | string | `""` | time between rotations |
| `--retain-versions` | int | `1` | versions to keep, the current one included |
| `--disable` | bool | `false` | turn scheduled rotation off |

```
xkmsctl secret rotation-policy set db-password --interval 720h --retain-versions 3
xkmsctl secret rotation-policy get db-password
xkmsctl secret rotation-policy set db-password --disable
```

The server makes no values of its own. A scheduled rotation takes its value from
a source that the program that hosts the node supplies. Without one, use
`secret rotate`.

### `secret delete`, `undelete`, `destroy` and `purge`

| Flag | Verb | Type | Default | Purpose |
|---|---|---|---|---|
| `--versions` | `destroy` | ints | every version | versions to wipe, for example `1,2` |
| `--force`, `-f` | `destroy`, `purge` | bool | `false` | do not ask |

```
xkmsctl secret delete db-password
xkmsctl secret undelete db-password
xkmsctl secret destroy db-password --versions 1
xkmsctl secret purge db-password --force
```

`delete` keeps the values and `undelete` brings them back. `destroy` wipes values
and keeps the name and the version numbers. `purge` leaves nothing; it also
succeeds for a name that does not exist.

`destroy` and `purge` ask first. When standard input is not a terminal they
refuse, unless `--force` is given.

### What the errors say

| Answer | Message |
|---|---|
| no such name or version | names `secret list` and `secret versions` |
| the secret is deleted | names `secret undelete` |
| the version is destroyed | its value cannot be recovered |
| permission refused | names the permission from the table above |
| `quic` or `embedded` | names the transports that work |
| `--token` over `rest` or `mcp`, with TLS | names the certificate flags and the transports that take a token |
| `--token` over `rest`, `grpc` or `mcp`, without TLS | `refusing to send a token or a header to <address> without TLS`; names no flag |

To tell a deleted secret and a destroyed version from a missing one, `get` reads
the record as `describe` does. Without `credentials:list_versions` a destroyed
version is reported as missing.

## Exit codes

`0` on success, and when the question of `secret destroy` or `secret purge` is
answered with no. Non-zero for a missing name, a value that cannot be unsealed in
the current state, a failed reseal, or a refused command.

## Parity coverage

All six `platform` verbs have a `CommandDefinition`
(`PlatformCommands`, `test/integration/api/commands/commands_platform.go`), but
the CLI matrix runs none of them on any transport: its server fixture uses
`credentials.seal_strategy: barrier`, which has no platform store
(`ReasonNoPlatformStore`, `test/integration/api/commands/matrix.go`).

The `secret` verbs are in `SecretCommands`
(`test/integration/api/commands/commands_secret.go`) and run over `unix`,
`rest`, `grpc` and `mcp`. QUIC and the embedded mode are skipped with
`ReasonSecretTransports`: `OpenSecrets` does not dial them.
