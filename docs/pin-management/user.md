# PIN Management — User Guide

> **Status: NORMATIVE** · Feature: `pin-management` · Repo: `go-xkms` · Last verified: 2026-12-27

## Two PINs, two jobs

- **Security-officer (SO) PIN** — the administrative credential. It authorizes
  setting the user PIN and resetting a lockout.
- **User PIN** — the everyday credential. On a TPM it is the auth value of the
  Platform SRK.

Which of them exists depends on the hardware. **On a TPM there is no SO PIN**:
the TPM's administrative authorization is its hierarchy passwords, held by the
platform, not something the KMS sets. Every `pin so-*` command against a TPM
backend reports "PIN not set", and that is the correct answer, not a
misconfiguration.

## Never put a PIN on the command line

Every PIN flag except `so-set --current-pin` supports three forms:

```
xkmsctl pin user-verify                        # prompts — use this
printf '%s' "$PIN" | xkmsctl pin user-verify --pin -   # stdin — use this in scripts
xkmsctl pin user-verify --pin 123456           # in your shell history forever
```

The third form exists. It should not be the one you reach for.

One command can read only one PIN from stdin. A second `-` finds stdin empty and
the command fails. For a command that takes two PINs, omit both flags and answer
the prompts.

## Setting up the software store

Order matters: the SO PIN first, because it authorizes the user PIN. Both
commands prompt:

```
xkmsctl pin so-set
xkmsctl pin user-set
```

A PIN has at least 6 characters. `user-set` works once; after that, use
`user-change`.

Check it worked:

```
xkmsctl pin user-verify
```

On a TPM, `user-set` does not set a PIN. It checks the PIN you give against the
auth value the Platform SRK already has. The value you give for the SO PIN is
not used there, but the command still asks for one.

## Changing PINs

```
xkmsctl pin so-change
xkmsctl pin user-change
```

## Lockout — read this before you retry

A TPM counts failed attempts, and the counter survives restarts and
reconnections. The software store keeps no counter: `pin lockout` reports zeros
and `pin lockout-reset` changes nothing.

```
xkmsctl pin lockout -o json
```

If a PIN is not working, check the lockout state *before* trying again. The
check costs no attempt.

These commands do not read or reset the retry counter of a PKCS#11 token. That
counter belongs to the token and is managed with the token's own tools.

To clear a lockout:

```
xkmsctl pin lockout-reset --so-pin -
```

On TPM2 this uses the TPM's **lockout authorization**, which is a separate,
stronger credential than the user PIN. If you do not have it, you cannot clear
the lockout, and the TPM will clear it itself only after its own recovery
interval.

## Which PIN store am I actually using?

This is worth knowing, because the stores are not equally strong. xkmsd
and xKey choose the store the same way, and the first choice is recorded in
`pin/strategy` beside the PIN state. After that, every start uses the recorded
store.

On xkmsd, set it with `pin.strategy`:

```yaml
pin:
  enabled: true
  strategy: tpm2      # auto (default) | software | tpm2
backends:
  tpm2:
    enabled: true     # required for strategy: tpm2
```

- `tpm2` keeps your PIN in the TPM as the auth value of the Platform SRK. The
  TPM checks the PIN and applies its own lockout. If no TPM is available, or the
  TPM has no Platform SRK, the server refuses to start instead of falling back
  to software. The server does not create the Platform SRK for this.
- `auto` uses a TPM only if the PIN on it is already confirmed. Otherwise it
  records `software`.
- Changing the setting after a store is recorded is refused, because it would
  orphan every PIN in the old store. To switch, reset PIN state deliberately.
- The PIN state is in `<datastore.path>/pin`. With `pin.enabled: true`, an empty
  `datastore.path` stops the server at startup.

The PIN of a PKCS#11 key backend is a different setting, `backend_pin`; see
[`../backend-credentials/user.md`](../backend-credentials/user.md).

The server logs the store it uses at startup:

```
PIN manager initialized  strategy=tpm2
```

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| "PIN not set" on every `so-*` command | you are on the TPM2 backend, which has no SO PIN | expected; the equivalent operation is at the platform level |
| "PIN manager not configured" | `pin.enabled` is not set on the server | set `pin.enabled: true` and restart |
| "PIN already set" on `user-set` | the user PIN exists | use `pin user-change` |
| wrong PIN, and it used to work | check the lockout state before retrying | `xkmsctl pin lockout` |
| the TPM is locked out | the TPM's failure counter is exhausted | wait for the recovery time, or `pin lockout-reset --so-pin -` |
| the server does not start with `strategy: tpm2` | the TPM backend is off, or the TPM has no Platform SRK | enable `backends.tpm2` and provision the platform |
| everything works but feels too easy | you may be on the software backend | check the startup log line |

## Where to go next

- The barrier the PIN protects: [`../sealing-and-barrier/user.md`](../sealing-and-barrier/user.md)
- TPM specifics: [`../tpm2/user.md`](../tpm2/user.md)
- PKCS#11 tokens: [`../crypto-backends/user.md`](../crypto-backends/user.md)
- PINs as an authentication factor: [`../auth-factors/user.md`](../auth-factors/user.md)
