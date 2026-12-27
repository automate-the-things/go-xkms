# SSH Keys, Known Hosts & Authorized Keys — CLI

> **Status: NORMATIVE** · Feature: `ssh-keys` · Repo: `go-xkms` · Last verified: 2026-12-27

`xkmsctl ssh` (`cmd/xkmsctl/ssh.go`) needs no build tag. It honors the global
`--server` / `--transport` / `--tls-ca` flags every command group shares
(see [`../key-management/cli.md`](../key-management/cli.md) §"Global
flags"): omit `--server` to run against the embedded (in-process) transport;
set it to a `http(s)://`, `grpc(s)://`, `unix://`, `quic://`, or `mcp(s)://`
URL to reach a remote `xkmsd`.

Every subcommand takes `--scope` (default `user`) and `--owner` (default
`default`) (`cmd/xkmsctl/ssh.go:221-222`) except `authorized-keys emit`,
which is a pure local formatting helper with no identity coordinates.

Against `xkmsd`, every caller — a system-tenant caller included — may name
only an owner it may address: its tenant ID for `--scope tenant`, its own
subject for `--scope user`, and a workload ID of its own tenant for
`--scope service`, which needs the `ssh:service` permission
(`pkg/ssh/tenancy/client.go:199-224,278-315`). Any other owner answers as a
missing asset and creates nothing, so a caller passes its own `--owner` rather
than the default. Over the local unix socket your subject is
`uid:<your uid>` (go-xkms#1406). See [`architecture.md`](architecture.md) §"Owner binding and tenant
partitions".

## `xkmsctl ssh keys`

### `generate`

| Flag | Default | Meaning |
|---|---|---|
| `--name` | — | Key name (required). |
| `--type` | `ed25519` | `ed25519`, `rsa`, `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`. |
| `--bits` | `0` | RSA modulus size (RSA only); `0` means the SDK default (4096). |
| `--comment` | — | Key comment. |
| `--key-backend` | — | Crypto backend to generate on (`software`, `tpm2`, `pkcs11`, cloud backend name). Empty generates a software key sealed in-process. |

```bash
xkmsctl ssh keys generate --name laptop --type ed25519
xkmsctl ssh keys generate --name laptop --type ecdsa-p256 --key-backend tpm2
```

### `list`

```bash
xkmsctl --server grpcs://kms.example.com:9443 --tls-ca ca.crt ssh keys list --scope user --owner alice
```

### `get` / `export` / `delete`

Each takes `--name` (required).

```bash
xkmsctl ssh keys get --name laptop
xkmsctl ssh keys export --name laptop        # prints the authorized_keys-format public line
xkmsctl ssh keys delete --name laptop
```

### `sign`

| Flag | Default | Meaning |
|---|---|---|
| `--name` | — | Key name (required). |
| `--data` | `xkmsctl-ssh-sign` | Data to sign (raw bytes of this string — no hashing applied by the CLI). |
| `--algorithm` | — | Signature algorithm. When empty, the server uses its default for the key. |

```bash
xkmsctl ssh keys sign --name laptop --data "prove it"
xkmsctl ssh keys sign --name rsa-key --data "prove it" --algorithm rsa-sha2-256
```

An RSA key takes `rsa-sha2-512` or `rsa-sha2-256`. Its default is `ssh-rsa`,
which signs over SHA-1: a server refuses it unless `crypto.allow_weak_hashes`
is true, so pass `--algorithm` when you sign with an RSA key. Any other key
takes only its own type, for example `ssh-ed25519`. An algorithm that does not
fit the key is refused, and the message names those that do.

### `import`

| Flag | Meaning |
|---|---|
| `--file` | Path to a PEM-encoded private key (required). |
| `--name` | Defaults to the file's base name without extension. |
| `--comment` | Key comment. |

An encrypted PEM's passphrase is read without echo from a TTY, or from
stdin when not attached to one — the plaintext lands directly in an
enclaved buffer (`cmd/xkmsctl/ssh.go`'s `sshPassphraseProvider`), never a
plain Go string.

```bash
xkmsctl ssh keys import --file ~/.ssh/id_ed25519 --name laptop
```

## `xkmsctl ssh known-hosts`

### `add`

| Flag | Meaning |
|---|---|
| `--host` | Host address (required). |
| `--key` | Host key as an `authorized_keys`-format line (required unless `--file`). |
| `--file` | Read the host key from a file instead of `--key`. |
| `--source` | Pin provenance; defaults to `xkmsctl`. |

```bash
xkmsctl ssh known-hosts add --host git.example.com --key "ssh-ed25519 AAAA..."
```

### `list` / `remove`

`remove` takes `--host` (required).

### `verify`

| Flag | Meaning |
|---|---|
| `--host` | Host address (required). |
| `--key` / `--file` | The key to check, as a line or a file — exactly one form is needed. |

```bash
xkmsctl ssh known-hosts verify --host git.example.com --file host.pub
```

A pin cannot be created or matched from a bare fingerprint — both
`add` and `verify` require the full public key, as an `authorized_keys`
line or a file containing one.

## `xkmsctl ssh authorized-keys`

### `add`

| Flag | Meaning |
|---|---|
| `--name` | Entry name (required). |
| `--line` | `authorized_keys` line (required). |
| `--option` | Repeatable OpenSSH restriction option (e.g. `no-pty`, `command="..."`). |
| `--comment` | Entry comment. |

```bash
xkmsctl ssh authorized-keys add --name ci-runner --line "ssh-ed25519 AAAA..." --option no-pty
```

### `get` / `list` / `remove`

`get` and `remove` take `--name` (required).

### `emit`

Pure local formatting — never contacts the server, and takes no
`--scope`/`--owner`.

| Flag | Meaning |
|---|---|
| `--line` | Public key as an `authorized_keys`-format line (required). |
| `--option` | Repeatable restriction option. |
| `--comment` | Entry comment. |

```bash
xkmsctl ssh authorized-keys emit --line "ssh-ed25519 AAAA..." --option no-pty
```

### `verify`

| Flag | Meaning |
|---|---|
| `--key` / `--file` | The public key to check — exactly one form is needed. |

```bash
xkmsctl ssh authorized-keys verify --key "ssh-ed25519 AAAA..."
```

## What this CLI does not cover

Interactive console sessions (`xkey ssh console`), hostless agent-signing
sessions (`git commit -S` under `gpg.format=ssh`, `ssh-keygen -Y sign`), and
saved connection profiles are separate surfaces of the `xkey` CLI/GUI built
on top of this feature and on
[`../ssh-agent-sessions/`](../ssh-agent-sessions/) — see
[`../ssh-sessions/`](../ssh-sessions/) for consoles and profiles, and
[`go-xkey/docs/ssh/cli.md`](https://github.com/automate-the-things/go-xkey/blob/main/docs/ssh/cli.md) for the `xkey ssh`
verbs.
