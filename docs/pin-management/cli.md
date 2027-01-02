# PIN Management — CLI

> **Status: NORMATIVE** · Feature: `pin-management` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`, group `pin` (`cmd/xkmsctl/pin.go`). Global flags:
[`../key-management/cli.md`](../key-management/cli.md).

## How PIN values are supplied

Every PIN flag except `so-set --current-pin` accepts three forms:

1. **omitted** — `xkmsctl` prompts, and the PIN is never on the command line.
   This is the right form for a human.
2. **`-`** — read from stdin. This is the right form for automation:
   `printf '%s' "$PIN" | xkmsctl pin user-verify --pin -`
3. **a literal value** — goes into shell history, `ps` output and any command
   log. Available, but the last resort.

When stdin is not a terminal, an omitted flag reads one line from stdin instead
of prompting. An empty PIN is refused before any request is sent.

**One command reads one PIN from stdin.** The first `-` reads stdin to the end, so
a second `-` in the same command gets an empty value and the command fails. The
same happens when two flags are omitted and stdin is a pipe. For a command with
two PINs, omit both flags on a terminal.

`so-set --current-pin` takes a literal value only: it does not prompt and does
not read stdin. To replace an SO PIN that is already set, use `pin so-change`.

## Security-officer PIN

| Verb | Flags |
|---|---|
| `pin so-set` | `--current-pin` (required when an SO PIN is already set), `--new-pin` |
| `pin so-change` | `--current-pin`, `--new-pin` |
| `pin so-verify` | `--pin` |

```
xkmsctl pin so-set --new-pin -
xkmsctl pin so-change
xkmsctl pin so-verify --pin -
```

**On the TPM2 backend these all fail with "PIN not set", by design.** The TPM
has no SO PIN — its administrative authorization is the platform's hierarchy
passwords. If you are on TPM2 and reaching for `so-*`, the operation you want is
at the platform level, not here. See
[`architecture.md`](architecture.md) §"The TPM2 backend is deliberately
asymmetric".

## User PIN

| Verb | Flags |
|---|---|
| `pin user-set` | `--so-pin` (authorizes the operation), `--new-pin` |
| `pin user-change` | `--current-pin`, `--new-pin` |
| `pin user-verify` | `--pin` |

```
xkmsctl pin user-set
xkmsctl pin user-change
xkmsctl pin user-verify --pin -
```

Setting a user PIN is authorized by the SO PIN; changing it is authorized by the
current user PIN. On the software backend `user-set` works once and then fails
with "PIN already set". On the TPM2 backend it does not use the SO PIN: it checks
the new PIN against the auth value the Platform SRK already has. `--so-pin` must
still not be empty.

## Lockout

| Verb | Flags | Purpose |
|---|---|---|
| `pin lockout` | — | Report the device's lockout state |
| `pin lockout-reset` | `--so-pin` | Clear the lockout |

```
xkmsctl pin lockout -o json
xkmsctl pin lockout-reset --so-pin -
```

**Check `pin lockout` before troubleshooting a PIN problem.** A device
approaching its retry limit and a device already locked out look the same from
the outside — a failed operation. The report has `failed_attempts`,
`max_attempts`, `is_locked` and `recovery_seconds`. The software backend keeps no
counter, so it reports zeros and `lockout-reset` changes nothing.

`lockout-reset` on the TPM2 backend uses the TPM's **lockout authorization**,
which is a different and stronger credential than the user PIN. The `--so-pin`
flag carries it on this verb.

## Which backend am I actually talking to?

Selection happens at server start, and the server logs
`PIN manager initialized  strategy=tpm2|software`. There is no CLI verb to
query it. With `pin.strategy: auto` the first start may record `software`, which
is a weaker PIN store than a TPM, so check that log line after the first start.
Set `pin.strategy: tpm2` to make the server refuse to start without the TPM.

## Exit codes

`0` on success; non-zero on wrong PIN, lockout, an unprovisioned platform, or an
absent device. A wrong PIN and a locked-out device are both failures but need
different responses — read the message, and check `pin lockout`.

## Parity coverage

All eight `pin` verbs have a `CommandDefinition` (`PINCommands` in
`test/integration/api/commands/secrets.go`), so the multiprotocol parity runner
covers them. They need a server; the embedded protocol is skipped.
