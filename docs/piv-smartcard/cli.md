# PIV Smartcard — CLI

> **Status: NORMATIVE** · Feature: `piv-smartcard` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`, group `piv` (`cmd/xkmsctl/piv.go`). Global flags —
`--backend`, `--pkcs11-module`, `--pkcs11-slot`, `--pkcs11-pin`, `--transport`,
`--server` — are in [`../key-management/cli.md`](../key-management/cli.md).

`<slot>` is always one of the defined PIV slots: `9a`, `9c`, `9d`, `9e`, `f9`,
or a retired slot `82`–`95`. Anything else is rejected before a device is
touched.

**Every verb prints one JSON object**, whatever `-o` says. A certificate or a CSR
is a field of that object, so take it out with a JSON tool such as `jq` before
you write it to a file.

| Verb | Args | Purpose |
|---|---|---|
| `piv list` | — | List slots and their occupancy |
| `piv get <slot>` | slot | Read the certificate in a slot |
| `piv store <slot>` | slot | Write a certificate into a slot |
| `piv delete <slot>` | slot | Delete the certificate in a slot; the key stays |
| `piv generate <slot>` | slot | Generate a key in a slot and store a self-signed certificate; replaces the slot's key |
| `piv import <slot>` | slot | Import a certificate |
| `piv export <slot>` | slot | Export the certificate |
| `piv csr <slot>` | slot | Produce a CSR for the slot's key |

## `piv list`

No flags. Reports each slot's metadata and whether it is occupied.

```
xkmsctl piv list
```

## `piv get <slot>` / `piv export <slot>`

| Flag | Type | Default |
|---|---|---|
| `--format` | string | `pem` — `pem` or `der` |

```
xkmsctl piv get 9a | jq -r .certificate > auth.crt
xkmsctl piv export 9a --format der | jq -r .certificate | base64 -d > auth.der
```

`export --format der` prints the certificate base64-encoded. For DER use
`export`: `get --format der` puts the raw bytes in a JSON string, which cannot be
read back.

Both return the **certificate**. There is no verb that exports a PIV private
key, on any storage type.

## `piv store <slot>` / `piv import <slot>`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--cert-file` | string | `""` | **yes** — path to the certificate |
| `--format` | string | `pem` | no — `pem` or `der` |

```
xkmsctl piv store 9a --cert-file auth.crt --format pem
```

**`piv import` imports a certificate, not a private key.** It is an alias for
`store` and shares its request type. Passing a private key to it puts the key
in a field named `Certificate` — the defect that motivated adding a real
private-key import path.

Importing a private key has **no CLI verb**: it is reachable only through the
SDK (`xkms.ImportPIVKey`), because its input is private key material and this
feature keeps key material off the transports. See
[`api.md`](api.md) and [`architecture.md`](architecture.md).

## `piv generate <slot>`

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--algorithm` | string | `ecdsap256` | key algorithm |
| `--subject` | string | `""` | common name of the certificate; the slot's name when empty |

```
xkmsctl piv generate 9a --algorithm ecdsap256 --subject alice
```

`--algorithm` takes `rsa2048`, `rsa4096`, `ecdsap256`, `ecdsap384` or `ed25519`.

`--subject` is the common name and nothing else. It is not parsed, so
`CN=alice,O=Example` becomes a common name with that text. Organization, country,
validity and the output format have no flag; they are fields of the API request
(see [`api.md`](api.md)).

**Generating on a slot that holds a key replaces it.** The old key is deleted and
the new self-signed certificate takes the place of the old one. There is no
question and no refusal. Run `piv list` first.

**Pick the slot for its purpose, not for convenience.** `9a` is
authentication, `9c` is digital signature and non-repudiation, `9d` is key
management, `9e` is card authentication *without cardholder interaction*. A
general-purpose key belongs in a retired slot (`82`–`95`) — that is what they
are for, and taking `9a` breaks card authentication for every other tool that
reads the card.

## `piv csr <slot>`

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--subject` | string | `""` | common name of the CSR; `PIV Slot <slot>` when empty |

```
xkmsctl piv csr 9a --subject alice | jq -r .csr > alice.csr
xkmsctl ca sign-csr --csr alice.csr --profile client --output alice.crt
xkmsctl piv store 9a --cert-file alice.crt
```

That three-step sequence — generate in the slot, CSR out, signed certificate
back in — is the normal PIV enrollment path. The private key never moves.

## `piv delete <slot>`

No flags. Deletes the certificate in the slot. The key stays, so `piv list` can
still show `has_key` for the slot.

## Choosing where the slots live

Storage is a server-side configuration choice between `file`, `tpm2` (NV) and
`pkcs11` (token objects) — see [`engineering.md`](engineering.md)
§Configuration. The verbs are identical across all three; what changes is where
the bytes end up and what the guarantee is.

## Exit codes

`0` on success; non-zero on an invalid slot, an absent device, a locked token, a
full NV space, or a format mismatch. An invalid slot fails before any device is
touched.

## Parity coverage

All eight verbs have a `CommandDefinition`: `PIVCommands` in
`test/integration/api/commands/secrets.go:290`.
`test/integration/api/cli_secrets_matrix_test.go` runs them against the software
backend. The routes behind them are in [`api.md`](api.md).
