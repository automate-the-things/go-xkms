# xkmsd Configuration — Architecture

> **Status: NORMATIVE** · Feature: `xkmsd-configuration` · Repo: `go-xkms` · Last verified: 2026-12-27

## The problem

An infrastructure decision — which host a listener binds, which port, what
address is advertised — must come from configuration, never from a literal in
the code. The company ruling of 2026-08-26 (handbook
`software/conventions/configuration.md` §3) makes every such value settable
through the configuration file, the environment and command-line flags,
resolved by viper under one precedence order, with a literal allowed only as
the value of the defaults layer.

Before this feature existed, `server.host` validated, loaded, and was then
ignored on the REST listen path; the library gRPC listener hardcoded the
wildcard and had no host field; nothing had a defaults layer; and the daemon
exposed no flag for any listener setting. Those are items 1–3 of the
remediation issue (go-xkms#140, cluster 1).

## Layers and precedence

```
flags  >  environment  >  file  >  defaults
```

| Layer | Where it lives | Mechanism |
|---|---|---|
| defaults | `config.Defaults()` (`pkg/config/load.go`) | rendered to a key map and registered with viper, so every key is known |
| file | the YAML at `--config` / `XKMS_CONFIG` | `viper.MergeConfig`, decoded with the struct's `yaml` tags |
| environment | `XKMS_<SECTION>_<KEY>` | `SetEnvPrefix("XKMS")` + `SetEnvKeyReplacer` (`.` and `-` become `_`) + `AutomaticEnv`, and one `BindEnv` per leaf key; no alias table — see "Environment names" below |
| flags | `xkmsd --host …`, `--rest-http3=…` | applied only when the flag was set (`flag.Visit`, the standard-library form of `Changed()`) |

The first three layers resolve inside `config.Load`; the daemon applies the
flag layer on top of what `Load` returned. A flag's own default is never
written into the configuration — that is what lets `--host ""` (every
interface) still win over a file that pins a host, and what keeps an unset
flag from clobbering the environment.

### Why the defaults layer is a Config, not scattered constants

viper only consults the environment for keys it knows. `Defaults()` registers
the keys of the plain sections, and `registerEnvKeys` binds every leaf key of
the `Config` struct, the optional sections included. Both walk one struct, so
the defaults, the file keys and the environment names cannot drift apart.

### Why `server.host` defaults to empty

`DefaultServerHost` is the empty host. `net.JoinHostPort("", port)` renders
`:port`, which binds every interface, dual-stack. The alternative literal
`0.0.0.0` is IPv4-only and, because `server.host` also seeds the local
certificate SANs and the Raft Noise bind host, it would leak a wildcard into
places a wildcard must never appear.

## Data flow

```
xkmsd.yaml ─┐
XKMS_* ─────┼─► config.Load ─► *config.Config ─► serverFlags.apply ─► Server
Defaults() ─┘                                        (--host, --rest-http3) │
                                                                       ├─► buildRESTConfig ─► rest.Config.Host ─► net.JoinHostPort
                                                                       ├─► qrdb_node.go    ─► qcfg.Server.Host (unified API server)
                                                                       └─► metrics / MCP / Noise listeners
```

Every listener consumes `config.Server.Host`; none holds an address literal.
The library gRPC server (`pkg/api/grpc`) takes `ServerConfig.Host` from its
caller and binds `net.JoinHostPort(host, port)`.

## Environment names

There is no pre-viper alias ladder: `pkg/config/config.go`'s
`applyEnvOverrides`/`legacyEnv` ladder was removed outright. Every
configuration key resolves from exactly one environment name,
`XKMS_<SECTION>_<KEY>` (`canonicalEnvName` in `pkg/config/load.go`), bound
generically by `registerEnvKeys`/`walkYAMLKeys`. A variable spelled any other
way is simply not read — there is no fallback, no warning, and no precedence
contest to resolve.

## Rejected alternatives

- **A mutation-guard test around the literal.** Detecting a reintroduced
  literal is a fence, not a fix; the ruling requires the configuration path
  to be correct.
- **`BindPFlag`.** A bound flag's zero value is indistinguishable from unset,
  so `--host ""` could not be expressed. `Changed()` semantics can.
- **Defaulting the host to `0.0.0.0`.** See above.
- **An alias table for the old environment names.** Two names for one key need
  a precedence rule of their own; the old names were removed instead.
