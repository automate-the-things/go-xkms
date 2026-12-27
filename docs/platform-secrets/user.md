# Platform Secrets — User Guide

> **Status: NORMATIVE** · Feature: `platform-secrets` · Repo: `go-xkms` · Last verified: 2026-12-27

## What this is for

A small store of named secrets belonging to the platform itself — an upstream
API token, a webhook secret, a bootstrap credential. Not keys, not user
passwords, not application data.

| If you have… | Use |
|---|---|
| a cryptographic key | [`../key-management/user.md`](../key-management/user.md) |
| a user's password | the password vault (`pkg/staticpw`, xkey) |
| a platform credential | this |

## Before you start

The server has a platform store only when `credentials.seal_strategy` is `tpm2`,
`awskms`, `gcpkms` or `azurekv`, with the matching `backends.*` section
configured. `tpm2` also needs an enrolled Platform SRK. With `manual` (the
default) or `barrier` there is no store and every command answers "not
configured". `pkcs11`, `vault` and `passphrase` stop the server at startup.

The store belongs to the platform. A caller who belongs to a tenant is refused,
whatever their role, and names under `credentials/` are reserved for backend
credentials ([`../backend-credentials/user.md`](../backend-credentials/user.md)).

## The commands

```
xkmsctl platform put upstream-api-token
xkmsctl platform get upstream-api-token --output /run/secrets/token
xkmsctl platform list -o json
xkmsctl platform delete upstream-api-token
xkmsctl platform status -o json
```

`put` prompts when `--value` and `--file` are omitted, and `-` reads stdin:

```
printf '%s' "$TOKEN" | xkmsctl platform put upstream-api-token --value -
xkmsctl platform put webhook-secret --file ./webhook.key
```

`get` without `--output` writes the secret to stdout, base64-encoded, which means
into your scrollback. Use `--output`; it writes the raw bytes at mode 0600.

`list` returns **names**. Names are not secret; values are.

## Overwriting is permanent

`put` over an existing name replaces it with a fresh seal. There is no version
history and no previous value to recover. If the old value matters, read it out
before overwriting.

## The failure you will actually hit

On a TPM-sealed deployment, secrets are bound to the machine's measured state.
After a firmware update, a kernel change, or anything else that moves the PCRs,
existing secrets stop opening. By default the PCRs are 7 and 11.

**Nothing brings such a secret back** while the state differs, `reseal`
included. Before a planned change, read each value out to a safe place:

```
xkmsctl platform get upstream-api-token --output /run/secrets/token
```

After the change, store it again:

```
xkmsctl platform put upstream-api-token --file /run/secrets/token
```

## Resealing

```
xkmsctl platform reseal upstream-api-token
```

`reseal` reads the current plaintext, throws away the old sealed copy, and
writes it back sealed against the machine's state **now**. It works only while the
secret still opens.

Three things to be careful about:

- It is a separate command on purpose. Resealing silently on every read would
  quietly re-bind your secrets to whatever state the machine is in — including a
  state you would not have approved.
- Run it only on a machine whose state you have verified. Resealing on a
  compromised machine blesses that machine.
- The old copy is deleted before the new one is written. If that write fails, the
  secret is gone. Keep a copy of a value you cannot recreate.

## "Not found" is not the same as "will not open"

If `get` fails, ask which one it is:

- **Not found** — the name was never stored, or was deleted.
- **Cannot open in the current state** — the secret is there and the platform
  changed.

In the second case do not overwrite or delete the secret at once. If the machine
can go back to its old state, the stored copy opens again. If it cannot, `put`
the value again from your own copy. Over REST the first is `404` and the second
is `500`.

## Is your store actually sealed?

The store does not encrypt anything itself — its backend does. xkmsd always
seals its store, with the strategy `credentials.seal_strategy` names; this is
separate from the barrier's strategy. A program that embeds the store may put it
on a plain file, in which case **secrets are stored as-is**.

The commands behave identically either way, which is convenient and also means
you cannot tell from the client side. Confirm the backend before treating this
as protected storage.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| "not configured" (REST `503`) | the server has no platform store | set `credentials.seal_strategy`, see Before you start |
| "not found" for every command | the caller belongs to a tenant | use a platform identity |
| "not found" for a secret you stored | wrong name, or it was deleted | `platform list` |
| get fails after a firmware or kernel update | the sealed value is bound to the old platform state | return to the old state, or `put` the value again |
| reseal fails | the current plaintext could not be read, or the new copy could not be written | `platform list` shows whether the secret is still there |
| the old value is gone after a `put` | overwrite is destructive by design | read before overwriting |
| secrets readable straight off disk | the backend is not a sealed one | server-side configuration |

## Where to go next

- What does the sealing: [`../sealing-and-barrier/user.md`](../sealing-and-barrier/user.md)
- Why platform state changes break sealed data: [`../tpm2/user.md`](../tpm2/user.md)
- Per-tenant stores: [`../multi-tenancy/user.md`](../multi-tenancy/user.md)
