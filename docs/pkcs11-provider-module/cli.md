# PKCS#11 Provider Module — CLI

> **Status: NORMATIVE** · Feature: `pkcs11-provider-module` · Repo: `go-xkms` · Last verified: 2026-12-27

The module itself has **no CLI**: it is a `.so` that other programs load. It
reads its configuration from environment variables and, in remote mode, from
`/etc/xkms/pkcs11.conf`
([`engineering.md`](engineering.md) §Configuration).

Two CLIs are adjacent to it.

## Building and loading the module

```
make build-pkcs11-module
```

The target builds with the project's tag set; a plain `go build` without
`-tags` leaves out the tag-gated backends such as TPM 2.0.

Then point any Cryptoki consumer at it:

```
export XKMS_PKCS11_MODE=local
export XKMS_PKCS11_LOCAL_KEYDIR=$XDG_DATA_HOME/xkms/pkcs11-keys
export XKMS_PKCS11_USER_PIN=…

pkcs11-tool --module ./build/lib/libxkms_pkcs11.so --list-slots
OPENSSL_CONF=./openssl.cnf openssl pkeyutl -sign \
  -inkey "pkcs11:object=my-key;type=private" -rawin -digest sha256 -in data -out sig
```

The `openssl` line uses pkcs11-provider, the supported path with OpenSSL 3 and
later. [`user.md`](user.md) shows the `openssl.cnf` it needs, and the limits of
the legacy libp11 engine (`-engine pkcs11`).

Remote mode is the default — omit `XKMS_PKCS11_MODE` and set
`XKMS_PKCS11_TARGET` instead.

## `xkmsctl pkcs11` — managing tokens, not the module

`cmd/xkmsctl/pkcs11.go`. These verbs operate on PKCS#11 tokens generally, which
includes third-party tokens used as a *backend*; they are not a control surface
for this module.

The verbs run inside the `xkmsctl` process: they load the module on the machine
you run them on, and nothing is registered with a server or kept for the next
command. `list-modules` and `list-tokens` probe the well-known paths first.

| Verb | Purpose |
|---|---|
| `pkcs11 probe` | Find installed modules at well-known paths |
| `pkcs11 register` | Load one module by path, for this command only: `--module` (required), `--name` |
| `pkcs11 list-modules` | List the modules found |
| `pkcs11 list-tokens` | List the tokens those modules show |
| `pkcs11 init-token` | Initialize a token: `--label`, `--so-pin`, `--user-pin` (all required), `--module` or `--module-id`, `--slot` |
| `pkcs11 connect` | Log in to a token: `--pin` (required), `--module` or `--module-id`, `--slot` |
| `pkcs11 disconnect` | Close a token: `--module-id` (required), `--slot` |

```
xkmsctl pkcs11 list-modules
xkmsctl pkcs11 list-tokens
xkmsctl pkcs11 init-token --module /usr/lib/softhsm/libsofthsm2.so --slot 0 \
    --label dev --so-pin "$SO_PIN" --user-pin "$USER_PIN"
```

`init-token` with neither `--module` nor `--module-id` uses the first module
found. The global `--pkcs11-*` flags do not apply to these verbs.

## The two directions, so nobody wires it backwards

| You want | Use |
|---|---|
| **other software to use xkms keys** | build and load `libxkms_pkcs11.so` — this feature |
| **xkms to use a third-party token's keys** | `--backend pkcs11` — [`../crypto-backends/cli.md`](../crypto-backends/cli.md) |

Both involve PKCS#11 and they are opposites. Pointing `XKMS_PKCS11_TARGET` at a
token, or `--pkcs11-module` at `libxkms_pkcs11.so`, are the two ways to get this
wrong.

## Exit codes and diagnostics

The module has no exit code — it returns `CK_RV` values to its host. A consumer
reporting a bare hex code should be read against
`pkg/pkcs11/module/errors.go`; `CKR_FUNCTION_NOT_SUPPORTED` (`0x54`) means the
token will never do that operation, as opposed to the operation having failed.
In remote mode a refused `C_Initialize`, and in every mode a refused `C_Login`,
writes the reason to standard error on a line that contains `pkcs11:`.

A `C_Initialize` failure that says `backend name is empty` means
`XKMS_PKCS11_DEFAULT_BACKEND` or an entry of `XKMS_PKCS11_PIV_BACKENDS` is
blank. A backend the server does not serve is refused when a key uses it
([`engineering.md`](engineering.md) §Configuration).

## Parity coverage

Not applicable to the module: the Cryptoki ABI is not one of the six transports
and the parity runner does not drive `.so` consumers. Coverage is
`cmd/pkcs11-module/*_test.go` — including the two-call idiom suite — plus
`test/integration/pkcs11`.

`xkmsctl pkcs11 probe`, `list-modules` and `list-tokens` have a
`CommandDefinition` in `test/integration/api/commands/commands_ssh_pkcs11.go`.
They run on the embedded cell only. `register`, `init-token`, `connect` and
`disconnect` have none: they change a real token.
