# FIDO2 / CTAP2 Client — User Guide

> **Status: NORMATIVE** · Feature: `fido2-ctap2` · Repo: `go-xkms` · Last verified: 2026-12-27

## What this does

Talks to the security key plugged into your machine, with no browser involved.
Two things: enroll a credential on the key, and use the key to derive a secret.

The second one is the interesting one. A FIDO2 key can compute a stable secret
from a salt you give it — the same salt always gives the same answer, only that
key can produce it, and it will not do so without a touch. That is a key you
cannot copy off a laptop.

## Prerequisites

- A FIDO2 authenticator on USB, or an xkey acting as one.
- On Linux, permission to open the HID device. "No devices found" with the key
  plugged in is almost always a udev rule, not a broken key.

## First run

```
xkmsctl fido2 list-devices
xkmsctl fido2 info
```

If `list-devices` is empty and the key's light is on, check device permissions
before anything else.

## Enrolling a key

```
xkmsctl fido2 register alice \
    --rp-id kms.example.com \
    --rp-name "Example KMS"
```

Touch the key when it blinks. You get back a credential id and a salt, both in
base64. Save both: `authenticate` needs both, and another salt gives another
key.

**Set `--rp-id` to your real relying-party id.** The default is `go-xkms`, a
development value. The id is recorded on the credential, and if you enroll under
one and authenticate under another, the key simply reports that it has no such
credential.

`--user-verification` asks the key to verify you with its own built-in method,
such as a fingerprint, as well as the touch. Without it, a touch is
enough — which means anyone with physical access to the plugged-in key can use
it. The `fido2` verbs take no PIN: a key whose only method is a PIN refuses the
flag. A program that uses the library can pass a PIN; see
[`api.md`](api.md).

## Deriving a key

```
xkmsctl fido2 authenticate \
    --rp-id kms.example.com \
    --credential-id "$CRED_ID" \
    --salt "$SALT" \
    --hex
```

Pass the credential id and the salt in base64, as `register` printed them.
Give `--user-verification` on every call or on none: the key computes a
different secret for a verified user.

The output is a secret of 64 bytes. It goes to stdout, and it lands in
your scrollback if you do not redirect it. For a script, add `-o json` and read
the `derived_key` field; the text output also holds the touch prompt and labels.

The same credential and the same salt always produce the same output. Different
salts give unrelated keys from one credential, which is how one key can protect
several things independently.

## Waiting for a key to be inserted

Useful in scripts:

```
xkmsctl fido2 wait-device --timeout 2m
```

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| "No FIDO2 devices found", key is plugged in | the process cannot open the HID device | fix device permissions (udev on Linux) |
| operation times out with no prompt | nobody touched the key | the key blinks; touch it within `--timeout` |
| "credential not found" | `--rp-id` differs from enrollment, or the credential is on another key | use the same value you registered with, and the same key |
| the key refuses an option, or asks for a PIN | it has no built-in user verification, or it has a PIN set | drop `--user-verification`; the `fido2` verbs cannot pass a PIN |
| PIN rejected, in a program that passes one | wrong PIN | note the remaining attempts — the key blocks its PIN when they run out |
| every PIN is refused | the PIN is blocked after too many wrong tries | only a factory reset of the key clears it, and that erases its credentials |
| a specific device is picked and it is the wrong one | multiple keys attached | pass `--device` |

The CTAP 2.1 §12.5 derivation is the only one. A volume keyed with another
derivation does not open with the key derived here: enroll the key for it again.

## Where to go next

- Using the key to log in to a server: [`../webauthn/user.md`](../webauthn/user.md)
- Using the key as an authentication factor: [`../auth-factors/user.md`](../auth-factors/user.md)
- Being an authenticator instead of driving one: [`go-xkey/docs/virtual-authenticator/user.md`](https://github.com/automate-the-things/go-xkey/blob/main/docs/virtual-authenticator/user.md)
