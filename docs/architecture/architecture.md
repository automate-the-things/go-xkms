# Go-xKMS Architecture

> **Status: REFERENCE** · Feature: `architecture` · Repo: `go-xkms` · Last verified: 2026-12-27
> Index of the cross-cutting architecture documents and the high-level map of go-xkms layers; feature folders under `docs/<feature>/` are normative, each for its own design.

This page holds the index of this directory and the architecture overview.

## Documents in this directory

| Document | Contents |
|---|---|
| [architecture.md](./architecture.md) (this file) | Index; system overview: transports, layers, backends ([Architecture overview](#architecture-overview)) |
| [engineering.md](./engineering.md) | One-page cheat sheet: binaries, Make targets, configuration keys ([Quick reference](./engineering.md#quick-reference)); the auth, logging and adapter seams ([Authentication adapter framework](./engineering.md#authentication-adapter-framework)) |
| [api.md](./api.md) | REST routes, gRPC services and the CLI, checked against the code |
| [trusted-service-plane](../trusted-service-plane/architecture.md) | The trusted service plane: attested-caller gate, trust roots, image signing, workload identity, transparency log, moves |

## Absorbed documents

Earlier documents in this directory were folded into feature folders
(go-xkms#1433):

- Server architecture → [host-embedding](../host-embedding/engineering.md) and
  [xkmsd-configuration](../xkmsd-configuration/engineering.md)
- Storage and object storage → [datastore](../datastore/engineering.md)
- RBAC → [rbac](../rbac/architecture.md)
- Key ID format →
  [key-management](../key-management/engineering.md#key-id-format--pkgxkmskeyidgo)
- Hardware certificate storage →
  [certificate-authority](../certificate-authority/engineering.md#hardware-certificate-storage--pkgstoragehardware)
- Correlation IDs → [host-embedding](../host-embedding/engineering.md)
- Post-quantum cryptography → [post-quantum](../post-quantum/architecture.md)
- Symmetric encryption → [symmetric-aead](../symmetric-aead/)

## Transports at a glance

`xkmsd` binds every network listener on `server.host`
(`ServerConfig`, `pkg/config/config.go:319`); each transport is switched on under
`protocols:` (`ProtocolsConfig`, `config.go:361`). The shipped `configs/xkmsd.yaml` uses:

| Transport | Port key | Shipped value | Notes |
|---|---|---|---|
| Unix socket | `unix.socket_path` | `xkms-data/xkms.sock` | The only transport the shipped file turns on |
| REST (HTTP/1.1, HTTP/2) | `server.rest_port` | 8443 | |
| QUIC (HTTP/3) | — | rest port | HTTP/3 is served on `rest_port`, on UDP. `rest.http3` decides it (on by default); `protocols.quic` does not (`config.go:380-388`) |
| gRPC | `server.grpc_port` | 9443 | |
| MCP | `server.mcp_port` | 9444 (default `DefaultMCPPort`; the SDK dials `localhost:9444`) | Served by the embedded qrdb node (`pkg/server/qrdb_node.go:105-107`) |
| Metrics | `metrics.port` | 9090 | Path `/metrics` |

Health routes are public on REST: `/health`, `/health/live`,
`/health/ready`, `/health/startup` (`pkg/api/rest/routes.go:155-159`).

## Repository layout

```
cmd/       xkmsd, xkmsctl, pkcs11-module, cgo, acme-client, xkms-kubernetes-kms
pkg/api/   rest, grpc, unix, mcp, transport, apierrors, tenantgate
pkg/xkms/  the composite service and the Backend contract (keystore.go)
pkg/server/ xkmsd composition root
pkg/config/ xkmsd configuration
test/integration/  integration suites, one directory per feature
```

## Make targets

`make build`, `make build-server`, `make build-cli`, `make test`,
`make integration-test`, `make security`, `make deps-check`, `make bench`,
`make coverage`, `make proto`, `make docker-build`, `make docker-run`,
`make docker-test`. CI (`.github/workflows/ci.yml`) runs the lint, build, coverage and
integration targets in an image built from
`build/docker/devcontainer/Dockerfile`. `make security` and
`make deps-check` run in the scheduled `.github/workflows/scans.yml`.
Per-package
targets follow `test-<pkg>`, `integration-test-<pkg>`, `bench-<pkg>` and
`coverage-<pkg>`.

## Architecture overview

> High-level map of go-xkms layers; each feature folder under `docs/<feature>/` is normative for its own design.

### Layers

```
 clients     xkmsctl · REST · HTTP/3 · gRPC · MCP · Unix socket · in-process SDK
                                   │
 transport   pkg/api/{rest,grpc,unix,mcp}  →  transport.XKMSServicer
                                   │
 service     pkg/xkms  XKMSService (servicer_*.go, one file per capability)
                                   │
 backends    pkg/backend/*  (xkms.Backend)    pkg/keyprovider/*  (types.KeyProvider)
                                   │
 storage     pkg/storage  (storage.Backend over the embedded qrdb datastore)
```

- Every transport converts its wire format and calls the one
  `transport.XKMSServicer` interface (`pkg/api/transport/servicer.go:36`).
- `XKMSService` (`pkg/xkms/service.go:85`) implements it. Each capability
  lives in its own `servicer_<capability>.go` file in `pkg/xkms`.
- Subsystems that are built after the service are injected with setters, for
  example `SetPINManager` (`service.go:395`) and `SetCA` (`service.go:764`).
  A subsystem that was never set returns `ErrNotConfigured`
  (`pkg/xkms/errors.go:387`).
- `sdk.NewEmbedded(service)` (`sdk/go/xkms.go:251`) runs the SDK in-process
  against the same servicer, with no network hop.

Barrier, bootstrap and the user model are consumed from go-qrdb; see
[sealing-and-barrier](../sealing-and-barrier/engineering.md) and
[datastore](../datastore/engineering.md).

### Backends and key providers

A **backend** implements the full `xkms.Backend` contract
(`pkg/xkms/keystore.go:39`). A **key provider** implements the narrower
`types.KeyProvider` (`pkg/types/types.go:1883`) and is composed into a backend.

Backends are registered in `pkg/xkms/registry.go` (`RegisterBackend`,
line 133; `RegisterBackendFactory`, line 188), with `register_<name>.go` files beside it; the cloud, Vault and PKCS#11
registrations carry the build tags below. The phone backend is not in the
registry.

| Backend | Package | Build tag | `SecurityLevel` |
|---|---|---|---|
| Software | `pkg/backend/software` | none | Low (`software.go:223`) |
| TPM 2.0 | `pkg/backend/tpm2` | none | VeryHigh (`backend.go:235`) |
| PKCS#11 | `pkg/backend/pkcs11` | `pkcs11` | High (`pkcs11.go:251`) |
| AWS KMS | `pkg/backend/awskms` | `awskms` | Medium (`awskms.go:1305`) |
| GCP KMS | `pkg/backend/gcpkms` | `gcpkms` | Medium (`gcpkms.go:288`) |
| Azure Key Vault | `pkg/backend/azurekv` | `azurekv` | Medium (`azurekv.go:346`) |
| HashiCorp Vault | `pkg/backend/vault` | `vault` | Medium (`vault.go:175`) |
| Phone | `pkg/backend/phone` | none | High (`backend.go:232`) |

`SecurityLevel` runs from 0 (Low) to 3 (VeryHigh) (`pkg/types/types.go:1605-1628`)
and is read with `Capabilities.GetSecurityLevel()` (`types.go:1817`).

Key providers live in `pkg/keyprovider`: `pkcs8`, `symmetric`, `quantum`,
`frost` and `dispersal`.

See [crypto-backends](../crypto-backends/engineering.md) for per-backend
detail.

### Build toggles

Every optional feature is compiled in by default. Pass `WITH_<X>=0` to drop
it (Makefile lines 34-85): `WITH_PKCS8`, `WITH_TPM2`, `WITH_AWS_KMS`,
`WITH_GCP_KMS`, `WITH_AZURE_KV`, `WITH_VAULT`, `WITH_PKCS11`, `WITH_FROST`,
and the object-storage toggles `WITH_AWS_S3`, `WITH_GCP_STORAGE`,
`WITH_AZURE_BLOB`, `WITH_GLACIER`, `WITH_AZURE_ARCHIVE`. An S3-compatible
server is reached through the `s3` backend with its `endpoint` setting.
The umbrellas `WITH_AWS`, `WITH_GCP` and `WITH_AZURE` set a provider's KMS and
storage toggles together. A binary built without a feature fails closed when
the configuration names it. See
[crypto-backends → Build toggles](../crypto-backends/engineering.md#build-toggles).

### Testing

- Unit tests: `make test`, or `make test-<pkg>` for one package.
- Integration tests run in Docker Compose, in the devcontainer or on the host,
  as [testing](../testing/engineering.md) notes per suite: `make integration-test`, or
  per area, for example `integration-test-software`, `integration-test-pkcs11`,
  `integration-test-tpm2`, `integration-test-awskms`, `integration-test-gcpkms`,
  `integration-test-azurekv`, `integration-test-vault`.
- Suites live under `test/integration/<area>/`.

### See also

- [Architecture index](#documents-in-this-directory)
- [Datastore](../datastore/engineering.md)
- [PKCS#11 manager](../pkcs11-provider-module/engineering.md#pkgpkcs11manager)
- [Getting started](https://github.com/automate-the-things/go-xkey/blob/main/docs/usage/getting-started.md)
