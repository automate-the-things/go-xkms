# Core profile

> **Status: NORMATIVE** · Feature: `core-profile` · Repo: `go-xkms` · Last verified: 2026-12-23

The core profile is the smallest supported build of go-xkms: one named set of
build tags, with every optional feature left out. SPEC row:
[core-profile](../SPEC.md).

## The tag set

`CORE_TAGS` in the Makefile is the one place it is declared:

| Tag | Why it is in the core |
|---|---|
| `codec_cbor`, `codec_json`, `codec_msgpack` | go-qrdb's DAO layer needs its codecs |
| `qrdb_vlog` | Compiles go-qrdb's verifiable log; the node's CA refuses to issue without its [transparency log](../transparency-log/engineering.md) |

`make print-core-tags` prints the set on one line.

## Building

`make build-core` turns every `WITH_*` toggle off, ignores `GO_BUILD_TAGS`,
compiles every package, and builds:

| Binary | Tags |
|---|---|
| `xkmsd` | exactly `CORE_TAGS` |
| `xkmsctl` | `CORE_TAGS` and `gms_pure_go` |

## What a core daemon does

It initialises, unseals, starts and answers `/health` on the software backend.
A configuration that names a feature outside the core, such as
`backends.pkcs11`, is refused: `xkmsd` exits with an error that says the
backend is not compiled in and names the missing tag.

## Tests

`internal/buildgates/core_profile_test.go` builds the core binaries, checks the
tags recorded in them, starts the daemon to `/health`, and checks the PKCS#11
refusal.
