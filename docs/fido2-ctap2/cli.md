# FIDO2 / CTAP2 Client — CLI

> **Status: NORMATIVE** · Feature: `fido2-ctap2` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`, group `fido2` (`cmd/xkmsctl/fido2.go`). Global flags:
[`../key-management/cli.md`](../key-management/cli.md).

| Verb | Args | Purpose |
|---|---|---|
| `fido2 list-devices` | — | List attached FIDO2 authenticators |
| `fido2 wait-device` | — | Block until an authenticator is inserted |
| `fido2 info` | — | Show which device an authenticator is |
| `fido2 register <username>` | username | Enroll a credential |
| `fido2 authenticate` | — | Get an assertion and derive a key |

## `fido2 list-devices`

No flags. With no device attached it prints "No FIDO2 devices found" and exits
`0`.

```
xkmsctl fido2 list-devices
```

## `fido2 wait-device`

| Flag | Type | Default |
|---|---|---|
| `--timeout` | duration | `60s` |

```
xkmsctl fido2 wait-device --timeout 2m
```

## `fido2 info`

| Flag | Type | Default |
|---|---|---|
| `--device` | string | `""` — enumerate and pick |

```
xkmsctl fido2 info --device /dev/hidraw0
```

It prints the path, product, manufacturer, vendor id, product id, serial number
and transport from the HID enumeration. It does not ask the key for its CTAP2
capabilities. No device, or a `--device` that is not attached, is an error.

## `fido2 register <username>`

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--rp-id` | string | `go-xkms` | relying-party id recorded on the credential |
| `--rp-name` | string | `Go xKMS` | relying-party display name |
| `--display-name` | string | `""` | user display name; defaults to the username |
| `--timeout` | duration | `30s` | bound on each exchange with the key, the wait for a touch included |
| `--device` | string | `""` | pin to a specific device |
| `--user-verification` | bool | `false` | require the key's built-in user verification, not just a touch |

```
xkmsctl fido2 register alice --rp-id kms.example.com --rp-name "Example KMS" \
    --timeout 60s
```

The output holds the credential id and a random 32-byte salt, both in base64.
Keep both; `fido2 authenticate` requires them. `-o json` gives the same values
as fields.

**The `fido2` verbs take no PIN.** `--user-verification` sets the CTAP2 `uv`
option, which only a key with a built-in method (a fingerprint reader, for
example) accepts. A key that has only a PIN refuses it.

**`--rp-id` is not a label.** It is recorded on the credential, and
`fido2 authenticate` must use the same value or the authenticator will not find
the credential. The default `go-xkms` is a development value — set it to your
real relying-party id, and set it the same way on both verbs.

## `fido2 authenticate`

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--credential-id` | string | required | credential id, in base64 as `register` prints it |
| `--salt` | string | required | 32-byte salt for the `hmac-secret` derivation, in base64 as `register` prints it |
| `--rp-id` | string | `go-xkms` | must match enrollment |
| `--timeout` | duration | `30s` | bound on each exchange with the key, the wait for a touch included; see below for what is retried |
| `--device` | string | `""` | pin to a specific device |
| `--user-verification` | bool | `false` | require the key's built-in user verification |
| `--hex` | bool | `false` | output the derived key as hex instead of base64 |

```
xkmsctl fido2 authenticate \
    --rp-id kms.example.com \
    --credential-id "$CRED_ID" \
    --salt "$SALT" \
    --hex
```

**What a timeout does.** A request that times out is cancelled on the key, so
a later touch does not complete it. Waiting for the key to confirm that adds at
most half a second to `--timeout`; `fido2 register` does the same. The
derivation itself, the wait for a touch included, is then tried again, three
attempts in all. A timeout while the channel or the device information is set
up, before the first attempt, is not retried: the command fails. A key that
does not confirm the cancel is sent no further request while it is still busy,
and the command fails with the timeout.

The output is **key material**, not a status: a derived key of 64 bytes. It
goes to stdout, so it also goes into your terminal scrollback if you do not
redirect it. The text output mixes the key with the touch prompt and labels.
For a script use `-o json`, which prints only `success`, `derived_key` and
`key_length`.

Every credential authenticates with the CTAP 2.1 §12.5 derivation; there is
no flag to select another one.

## Exit codes

`0` on success; non-zero on any failure, with the typed error on stderr. A
user-presence timeout, an absent device and a refused option are all non-zero;
none of them fall back to anything. `fido2 list-devices` is the exception: no
device is a normal answer there.

## Parity coverage

`CommandDefinition` entries exist for `fido2-list-devices`, `fido2-wait-device`,
`fido2-info`, `fido2-register` and `fido2-authenticate` in
`test/integration/api/commands/commands.go`. The verbs are local: they use the
device on this machine and no server, so the suite runs them only in the
embedded cell. There only `fido2-list-devices` runs; the other four are skipped
because the test stack has no authenticator to touch. `test/integration/fido2`
runs them against a virtual authenticator.
