# Docker Deployment Guide

> **Status: REFERENCE** · Last verified: 2026-12-27
> Scope: the six Dockerfiles, `docker-compose.production.yml` and the development compose environment.

This guide covers building and deploying go-xkms using Docker containers.

## Available Images

go-xkms provides six production-ready Docker images:

1. **Dockerfile.server** - Unified server (all protocols: REST, gRPC, QUIC, MCP)
2. **Dockerfile.rest** - REST-only server
3. **Dockerfile.grpc** - gRPC-only server
4. **Dockerfile.quic** - Builds the same `xkmsd` binary as the other images;
   with the standalone QUIC server package removed, QUIC now rides the REST
   listener as HTTP/3, so this profile no longer isolates a distinct
   listener the way REST-only/gRPC-only/MCP-only do. `protocols.quic` alone
   opens no port: set `protocols.rest: true`
5. **Dockerfile.mcp** - MCP-only server
6. **Dockerfile.cli** - CLI tool

All images follow security best practices:
- Multi-stage builds for minimal image size
- Non-root user (UID 1000: `appuser` in the server images, `xkms` in the CLI image)
- `debian:bookworm-slim` runtime base, matching the builder's libc. The
  binaries are built with `CGO_ENABLED=1` (required for PKCS#11) under
  `golang:1.27.5-bookworm`, so they are glibc-linked and cannot execute on a
  musl base such as Alpine. Each runtime stage runs `apt-get upgrade` so a
  rebuild picks up security advisories rather than freezing the base's
  packages.
- All backend support enabled (PKCS#8, TPM2, PKCS#11, AWS KMS, GCP KMS, Azure KV, Vault)

## Quick Start

### Build All Images

```bash
make docker-build-all
```

### Build Individual Images

```bash
make docker-build-server  # Unified server
make docker-build-rest    # REST-only
make docker-build-grpc    # gRPC-only
make docker-build-quic    # QUIC-only
make docker-build-mcp     # MCP-only
make docker-build-cli     # CLI tool
```

### Run Containers

There are no `docker-run-*` targets. Run an image with `docker run`, or start
its service from `docker-compose.production.yml` (see below). The data volume
must be initialized once with `xkmsd init`, and a `passphrase` barrier is
unsealed after every start: [docker-quickstart.md](docker-quickstart.md) shows
both steps.

```bash
# Unified server (all protocols)
docker run -d --name xkms-server \
  -p 8443:8443 -p 9443:9443 -p 9444:9444 \
  -v $PWD/configs:/etc/xkms:ro \
  -v xkms-data:/var/lib/xkms \
  go-xkms-server:latest
```

Each image is tagged `go-xkms-<profile>:<VERSION>` and
`go-xkms-<profile>:latest` (`Makefile:4420-4507`).

## Docker Compose

### Development Environment

The default `docker-compose.yml` provides a development environment with:
- SWTPM (TPM 2.0 simulator)
- SoftHSM (PKCS#11 simulator)
- Integration test runner (`integration-test`)
- Unit test runner (`unit-test`)
- Development shell (`dev`)

```bash
# Start development environment
make compose-up

# Run unit tests
make compose-test

# Run integration tests
make compose-integration

# Start interactive shell
make compose-dev

# Stop all services
make compose-down
```

### Production Environment

`docker-compose.production.yml` runs the images built above; it does not
build them itself (see "Building Images" below for why):

```bash
# Build the images the compose file references
make docker-build-all

# Initialize the unified server's volume (once)
docker compose -f docker-compose.production.yml run --rm -e XKMS_SO_PIN \
  xkms-server init --config /etc/xkms/config.yaml --admin-factor mtls

# Start production services
docker compose -f docker-compose.production.yml up -d

# The protocol-specific services sit behind the rest-only, grpc-only,
# quic-only and mcp-only profiles; start one by naming it
docker compose -f docker-compose.production.yml up -d xkms-rest

# View logs
docker compose -f docker-compose.production.yml logs -f

# Show service status
docker compose -f docker-compose.production.yml ps

# Stop services
docker compose -f docker-compose.production.yml down
```

### Building Images

Production images fetch their Go modules during `go mod download` through
proxy.golang.org and sum.golang.org. Private modules are named only by the
caller's `GOPRIVATE`: the build sets no default, and an empty `GOPRIVATE`
resolves every module publicly. When the caller names private modules, they
are fetched with the module credential. Each
`docker-build-*` Make target stages that credential to a gitignored file via
`stage-gomodauth` and hands it to BuildKit as a build secret
(`--secret id=gomodauth`); the Dockerfiles never see it any other way.

Build the images with the Make targets, not `docker compose build`:

```bash
make docker-build-server   # unified server
make docker-build-rest     # REST-only
make docker-build-grpc     # gRPC-only
make docker-build-quic     # QUIC-only
make docker-build-mcp      # MCP-only
make docker-build-all      # all of the above
```

`docker compose -f docker-compose.production.yml build` (and an accidental
`docker compose up` before the images exist) is intentionally unsupported:
compose has no equivalent secret-injection step, so building through it would
fail on the first private module with an opaque authentication error instead
of an actionable one. The `build:` block in `docker-compose.production.yml`
instead points at `Dockerfile.compose-build-unsupported`, a stub that fails
immediately with a message naming the correct `docker-build-*` target. The
`image:` tags in that compose file match what the Make targets produce
(`go-xkms-server:${VERSION:-latest}`, etc.), so `docker compose up` uses the
Make-built image once it exists.

## Port Mappings

### Default Ports

| Service | Protocol | Port | Description |
|---------|----------|------|-------------|
| REST    | HTTPS    | 8443 | REST API endpoint (also serves QUIC/HTTP3 via `Alt-Svc`) |
| gRPC    | TLS      | 9443 | gRPC endpoint |
| MCP     | TLS      | 9444 | MCP endpoint (Streamable HTTP, served by the embedded qrdb node) |

QUIC has no port of its own: it is HTTP/3 served on the REST port above,
advertised via the `Alt-Svc` response header. There is no separate QUIC
server package or container profile. With `rest.http3: false`
(`XKMS_REST_HTTP3=false`) the REST port is TCP only: no UDP socket is bound
and no `Alt-Svc` header is sent, so there is nothing to publish over UDP.
To reach HTTP/3 from outside the container, publish the port for UDP as well
(`-p 8443:8443/udp`).

### Docker Compose Ports

When running multiple services, ports are mapped to avoid conflicts:

| Service | External Port | Internal Port |
|---------|--------------|---------------|
| Unified Server (REST) | 8443 TCP | 8443 TCP |
| Unified Server (HTTP/3) | 8443 UDP | 8443 UDP |
| Unified Server (gRPC) | 9443 | 9443 |
| Unified Server (MCP)  | 9444 | 9444 |
| REST-only | 8445 TCP and UDP | 8443 TCP and UDP |
| gRPC-only | 9445 | 9443 |
| QUIC-only | 8446 TCP and UDP | 8443 TCP and UDP |
| MCP-only  | 9446 | 9444 |

HTTP/3 uses the REST port over UDP, so each service with REST publishes that
port for TCP and for UDP. On `xkms-rest` and `xkms-quic` the host port differs
from the port the `Alt-Svc` header names (8443), so a client outside the
container has to be told to use HTTP/3 on 8445 or 8446.

## Configuration

### Volume Mounts

The server images start `xkmsd --config /etc/xkms/config.yaml` (each
Dockerfile's `CMD`):

```bash
docker run -d \
  -v $PWD/configs:/etc/xkms:ro \
  -p 8443:8443 \
  go-xkms-server:latest
```

### Config Path

To read the config from elsewhere, pass `--config <path>` as the container
command. Every image, and every service in `docker-compose.production.yml`,
also sets `KEYSTORE_CONFIG`, but no code reads it: the per-protocol compose
services' `config-rest.yaml`, `config-grpc.yaml`, `config-quic.yaml` and
`config-mcp.yaml` values have no effect, and those services load
`/etc/xkms/config.yaml`.

### Data Persistence

Mount volumes for persistent data:

```bash
docker run -d \
  -v xkms-data:/var/lib/xkms \
  -v $PWD/configs:/etc/xkms:ro \
  go-xkms-server:latest
```

## Configuration Files

Create the configuration in `configs/`:

### configs/config.yaml (Unified Server)

Take the complete sample from
[docker-quickstart.md](docker-quickstart.md#2-create-a-config) and turn on the
other protocols:

```yaml
server:
  host: 0.0.0.0
  rest_port: 8443
  grpc_port: 9443
  mcp_port: 9444

protocols:
  unix: false
  rest: true    # also serves HTTP/3 unless rest.http3 is false
  grpc: true
  mcp: true
```

`protocols.quic` and `server.quic_port` open no listener.

The files in `examples/config/` (`config-server.yaml`, `config-rest.yaml`,
`config-grpc.yaml`, ...) show the protocol settings, but have no `barrier` and
no `ca` section: `xkmsd` refuses them until you add both. Whatever the file is
called on the host, the container reads it as `/etc/xkms/config.yaml`.

### REST-only

```yaml
protocols:
  unix: false
  rest: true
  grpc: false
  mcp: false
```

### gRPC-only

```yaml
protocols:
  unix: false
  rest: false
  grpc: true
  mcp: false
```

With REST off, the REST unseal route is not served. Use a hardware barrier
strategy (`tpm2` or `pkcs11`), which unseals unattended, or keep REST on.

## Build Arguments

The `docker-build-*` targets pass `VERSION`, `GIT_COMMIT` and `BUILD_DATE`
as build arguments. Only `Dockerfile.cli` declares any (`ARG VERSION`,
`COMMIT`, `DATE`), and of those only `VERSION` matches what Make passes. The
server Dockerfiles declare no `ARG`, so their binaries report version `dev`.

## Multi-Architecture Builds and Registry Publishing

There are no Make targets for multi-architecture builds or for pushing
images. The server Dockerfiles compile for `linux/amd64` only; `Dockerfile.cli`
compiles for the builder's architecture. The targets load the result into the
local Docker image store; tag and push with `docker` yourself:

```bash
docker tag go-xkms-server:latest ghcr.io/your-org/go-xkms-server:latest
docker push ghcr.io/your-org/go-xkms-server:latest
```

Published release images are built by `.github/workflows/release.yml`; see
[release engineering](../release-engineering/user.md).

## Health Checks

Every server image declares a `HEALTHCHECK`, and the compose services repeat it.
The unified and REST images open a TCP connection to port 8443
(`Dockerfile.server:135`, `Dockerfile.rest:127`); the gRPC, QUIC and MCP images
look for their port in `netstat` output (`Dockerfile.grpc:124`,
`Dockerfile.quic:125`, `Dockerfile.mcp:124`).

The check needs no credential, so it gives the same answer for every
`tls.client_auth`. It proves that the port is open. It does not prove that the
barrier is open: a sealed container is `healthy` too. To learn whether the node
is ready, use the command under [REST health endpoint](#rest-health-endpoint).

```bash
# Check container health
docker ps
docker inspect xkms-server | grep -A 10 Health
```

### REST Health Endpoint

`/health` answers 200 when the node is unsealed and 503 while it is sealed. With
`client_auth: require_and_verify` the request needs a client certificate. After an
unseal it answers before the XKMS API does, so this command asks for a route of
that API. It proves readiness for a node that runs a file of `examples/config/`, with
the administrator certificate that `init` wrote to the data volume:

```bash
docker exec xkms-server curl -fsS \
  --cacert /var/lib/xkms/metadata/unified-tls/ca-bundle.pem \
  --cert /var/lib/xkms/admin-cert.pem --key /var/lib/xkms/admin-key.pem \
  https://localhost:8443/api/v1/backends
```

`ca-bundle.pem` is in `unified-tls` below `datastore.path`, and exists only after
the first unseal.

## Security Considerations

### Non-Root User

The server images run as the non-root user `appuser`, the CLI image as `xkms`
(both UID 1000):

```dockerfile
USER appuser
```

### TLS/mTLS

Always use TLS in production:

```yaml
tls:
  enabled: true
  cert_file: /etc/xkms/server.crt
  key_file: /etc/xkms/server.key
  client_auth: require_and_verify
  client_cas:
    - /etc/xkms/client-ca.crt
```

With a CA configured, which `xkmsd` requires, the daemon serves the certificate
its CA issued for `tls.server_cn`; `cert_file` and `key_file` are only the
fallback. With `require_and_verify` a client without a certificate cannot
connect; the image's health check needs none, because it only opens the port.
`verify` checks a certificate when one is given.

### Secrets Management

Never commit secrets to the repository. Use:
- Docker secrets
- Kubernetes secrets
- Environment variables
- Mounted volumes (read-only)

```bash
docker run -d \
  -v /secure/path/certs:/etc/xkms/certs:ro \
  -v $PWD/configs:/etc/xkms:ro \
  go-xkms-server:latest
```

`docker run` has no `--secret` flag; Docker secrets are a Swarm and Compose
feature, mounted under `/run/secrets/`.

## Troubleshooting

### View Logs

```bash
# Docker logs
docker logs xkms-server

# Follow logs
docker logs -f xkms-server

# Docker Compose logs
docker compose -f docker-compose.production.yml logs -f
```

### Container Shell

Access running container:

```bash
docker exec -it xkms-server sh
```

### Verify Binary

Check server version:

```bash
docker run --rm go-xkms-server:latest --version   # reports "dev"; see Build Arguments
```

### Check Health

```bash
# Readiness of a node with the configuration of the Quick Start, which has
# datastore.path /var/lib/xkms. For another path put <datastore.path>/unified-tls
# in the place of /var/lib/xkms/unified-tls: the files of examples/config/ have
# /var/lib/xkms/metadata/unified-tls
docker exec xkms-server curl -fsS \
  --cacert /var/lib/xkms/unified-tls/ca-bundle.pem \
  --cert /var/lib/xkms/admin-cert.pem --key /var/lib/xkms/admin-key.pem \
  https://localhost:8443/api/v1/backends

# Container health status: the port is open, sealed or not
docker inspect --format='{{.State.Health.Status}}' xkms-server
```

## Performance Tuning

### Resource Limits

Set resource limits in `docker-compose.production.yml` (it sets none today):

```yaml
services:
  xkms-server:
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 1G
        reservations:
          cpus: '1'
          memory: 512M
```

### Network Configuration

For production, use custom networks:

```yaml
networks:
  xkms-net:
    driver: bridge
    ipam:
      config:
        - subnet: 172.28.0.0/16
```

## Makefile Targets

The Docker targets live in the top-level `Makefile`; there is no separate
`Makefile.docker`. `make help` lists every target.

### Available Targets

| Target | Description |
|--------|-------------|
| docker-build-all | Build all six images below |
| docker-build-server | Build the unified server image (`go-xkms-server`) |
| docker-build-rest | Build the REST-only image (`go-xkms-rest`) |
| docker-build-grpc | Build the gRPC-only image (`go-xkms-grpc`) |
| docker-build-quic | Build the QUIC image (`go-xkms-quic`) |
| docker-build-mcp | Build the MCP-only image (`go-xkms-mcp`) |
| docker-build-cli | Build the CLI image (`go-xkms-cli`) |
| docker-build, docker-build-toolchain, docker-build-it, toolchain-image, docker-run | The CI toolchain and integration images (`build/docker/devcontainer/Dockerfile`), not the deployment images. `docker-run` runs `CMD` in the toolchain image |
| docker-test, docker-build-test-image, docker-stop, docker-clean | The root `Dockerfile` test image and its container |
| compose-up, compose-down, compose-test, compose-integration, compose-dev | The development `docker-compose.yml` environment |

`docker-compose.production.yml` has no corresponding `compose-*` Make
targets; drive it directly with `docker compose -f
docker-compose.production.yml <up|down|logs|ps>` after building images with
the targets above (see "Building Images").

## Examples

### Running Unified Server

```bash
# Build image
make docker-build-server

# Create configs/config.yaml, run `init` and unseal the node after the start:
# see docker-quickstart.md, steps 2 to 4

# Run container
docker run -d --name xkms \
  -p 127.0.0.1:8443:8443 -p 127.0.0.1:9443:9443 \
  -v "$PWD/configs:/etc/xkms:ro" \
  -v xkms-data:/var/lib/xkms \
  go-xkms-server:latest

# Check health (503 until the node is unsealed; with client_auth:
# require_and_verify add --cert and --key)
curl -k https://localhost:8443/health

# View logs
docker logs -f xkms
```

### Running REST-Only Server

```bash
make docker-build-rest
docker compose -f docker-compose.production.yml up -d xkms-rest

# Access REST API (with client_auth: require_and_verify add --cert and --key)
curl -k https://localhost:8445/health
```

### Using CLI Tool

The CLI image's entrypoint is `xkmsctl` (installed as
`/usr/local/bin/xkmsctl`), so arguments go straight to it:

```bash
# Build CLI image
make docker-build-cli

# Run CLI command
docker run --rm \
  -v $PWD/configs:/etc/xkms:ro \
  go-xkms-cli:latest \
  key list --help

# Interactive shell
docker run -it --rm \
  -v $PWD/configs:/etc/xkms:ro \
  --entrypoint sh \
  go-xkms-cli:latest
```

## References

- [Docker Best Practices](https://docs.docker.com/develop/dev-best-practices/)
- [Docker Security](https://docs.docker.com/engine/security/)
- [Multi-stage Builds](https://docs.docker.com/build/building/multi-stage/)
- [Docker Compose](https://docs.docker.com/compose/)
