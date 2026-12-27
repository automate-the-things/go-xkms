# xkmsd Configuration — CLI

> **Status: NORMATIVE** · Feature: `xkmsd-configuration` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsd` (`cmd/xkmsd/main.go`, flags in `cmd/xkmsd/flags.go`). The
daemon uses the standard-library `flag` package: a flag is written `-host`
or `--host`, both forms are accepted.

## Global flags

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--config`, `-c` | path | `/etc/xkms/xkmsd.yaml` | configuration file. `XKMS_CONFIG` overrides it (a known divergence from the precedence order, tracked separately) |
| `--host` | string | *(unset)* | bind host for every network listener. Sets `server.host`; wins over `XKMS_SERVER_HOST` and the file. Applied only when given, so `--host ""` explicitly selects every interface |
| `--rest-http3` | bool | `true` | HTTP/3 (UDP, `Alt-Svc`) on the REST port. Sets `rest.http3`; wins over `XKMS_REST_HTTP3` and the file. Applied only when given; turn it off with `--rest-http3=false` |
| `--daemon`, `-d` | bool | `false` | only recorded in the start-up log line; the process stays in the foreground |
| `--pid-file` | path | `""` | write the PID file |
| `--version` | bool | `false` | print version and exit |

The daemon takes flags only: any other argument is refused with exit code 2.

`--seal-passphrase` was removed (go-xkms#653), and a `barrier.passphrase` key
or `XKMS_BARRIER_PASSPHRASE` variable that is still set stops the start-up: there is no config-, flag-, or
env-sourced boot-time barrier secret any more, matching go-qrdb's own
`SealConfig`. Unseal a software-strategy barrier through go-qrdb's own barrier
surface after every restart, or configure a hardware
seal strategy (`barrier.strategy: "tpm2"`/`"pkcs11"`) for unattended
auto-unseal.

## Examples

Pin the listeners to one address for this run, whatever the file says:

```sh
xkmsd --config /etc/xkms/xkmsd.yaml --host 10.0.0.5
```

Serve on every interface although the file pins a host:

```sh
xkmsd --config /etc/xkms/xkmsd.yaml --host ""
```

Set the host from the environment instead (a unit file, a container spec):

```sh
XKMS_SERVER_HOST=10.0.0.5 xkmsd --config /etc/xkms/xkmsd.yaml
```

## Subcommands

A subcommand is the first argument and has its own flags.

| Subcommand | Purpose |
|---|---|
| `xkmsd init` | bootstrap a new server; see [`../init-ceremony/cli.md`](../init-ceremony/cli.md) |
| `xkmsd seal-pkcs11-pin --config <path>` | seal the PKCS#11 user PIN under the TPM's platform policy, so a node with `barrier.strategy: pkcs11` unseals unattended |
| `xkmsd seal-vault-token --config <path>` | the same for the Vault token of `barrier.strategy: vault` |

Both `seal-*` commands read the secret from standard input, never from a flag,
and need `--config`. They exit with 0 on success and 1 on any failure
(`cmd/xkmsd/seal_secret.go`):

```sh
xkmsd seal-pkcs11-pin --config /etc/xkms/xkmsd.yaml < pin.txt
```
