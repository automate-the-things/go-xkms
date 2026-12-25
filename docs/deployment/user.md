# Deployment — User Guide

> **Status: REFERENCE** · Feature: `deployment` · Repo: `go-xkms` · Last verified: 2026-12-23
> Scope: the container deployment options, and building and running the go-xkms server and CLI images with the Makefile's `docker-build-*` targets; service units live in `deploy/`.

## Available Guides

- [Docker deployment guide](engineering.md) - Comprehensive Docker deployment guide covering:
  - Multi-protocol server deployment
  - Individual protocol servers (REST, gRPC, QUIC, MCP)
  - Configuration management
  - TLS and mTLS setup
  - Security best practices
  - Performance tuning
  - Troubleshooting

- [Docker quick start](#docker-quick-start) (below) - Quick start guide for Docker deployment:
  - First start, provisioning and unseal
  - Basic configuration examples
  - Production setup with `docker-compose.production.yml`
  - Common use cases

## Deployment Options

go-xkms provides multiple deployment options:

1. **Unified Server** - Run all protocols (REST, gRPC, QUIC, MCP) in one container
2. **Protocol-Specific Servers** - Deploy individual protocol servers for focused use cases
3. **CLI Tool** - Command-line interface for direct xkms operations

See the individual guides for detailed instructions on each deployment option.
For systemd and OpenRC service units, see [deploy/README.md](../../deploy/README.md).

## Docker Quick Start

Build the server image, provision a data volume, and start and unseal the server.

### Prerequisites

- Docker 20.10+ with buildx support
- Docker Compose 2.0+
- Make

### Quick Start

#### 1. Build the Unified Server

```bash
make docker-build-server
```

This tags `go-xkms-server:<VERSION>` and `go-xkms-server:latest`. Build through Make rather than with a bare `docker build`:
the target stages the private-module credential and hands it to BuildKit as
the `gomodauth` secret (see [engineering.md](engineering.md#building-images)).

#### 2. Create a Minimal Config

`xkmsd` refuses to start unless the barrier, TLS, authentication and a CA are
all configured, so even a test configuration has all four:

```bash
mkdir -p configs
cat > configs/config.yaml <<'EOF'
server:
  host: 0.0.0.0
  rest_port: 8443

protocols:
  unix: true
  rest: true
  grpc: false
  quic: false
  mcp: false

unix:
  socket_path: /var/lib/xkms/xkms.sock

tls:
  enabled: true
  client_auth: verify
  server_cn: localhost      # the name clients use to reach the server

auth:
  enabled: true
  type: composite

barrier:
  enabled: true
  strategy: passphrase
  # Required because server.host is not loopback; see the warning below.
  sealed_window_allow_remote: true

# A development root. The daemon creates it on first start and issues its own
# TLS server certificate from it.
ca:
  identity:
    - subject:
        cn: "xkms Development Root CA"
        organization: "go-xkms"
      valid: 10
      keys:
        - algorithm: "ECDSA"
          ecc:
            curve: "P-256"
          hash: "SHA-256"
          key-type: "CA"
      keystore-type: "software"
      is-root: true
  selected-ca: 0
  default-validity-days: 365

datastore:
  engine: file
  path: /var/lib/xkms/storage

default_backend: software

backends:
  software:
    enabled: true
    path: /var/lib/xkms/keys

logging:
  level: info
  format: json
EOF
```

**Warning:** a passphrase barrier starts sealed after every start. While it is
sealed the server answers barrier status, initialize and unseal requests
without authentication. `sealed_window_allow_remote: true` accepts that on a
non-loopback address, which a container needs. Publish the port on the
loopback interface, as below, or on a trusted management network only. A
hardware strategy (`tpm2` or `pkcs11`) unseals unattended and does not need
the setting.

#### 3. Provision the Data Volume

`xkmsd init` creates the administrator and initializes the barrier. Run it
once, before the server uses the volume. `XKMS_SO_PIN` is the Security Officer
PIN you choose; with the passphrase strategy it is also the unseal secret.

```bash
export XKMS_SO_PIN='<your SO PIN>'
docker run --rm -e XKMS_SO_PIN \
  -v "$PWD/configs:/etc/xkms:ro" \
  -v xkms-data:/var/lib/xkms \
  go-xkms-server:latest \
  init --config /etc/xkms/config.yaml --hostname localhost
```

It writes `admin-cert.pem`, `admin-key.pem`, `ca-bundle.pem` and
`spki-pin.txt` to the datastore directory (`/var/lib/xkms/storage` in the
volume). `admin-key.pem` is the administrator's private key: keep it safe. See
the [init ceremony guide](../init-ceremony/user.md).

#### 4. Run and Unseal the Server

```bash
docker run -d --name xkms \
  -p 127.0.0.1:8443:8443 \
  -v "$PWD/configs:/etc/xkms:ro" \
  -v xkms-data:/var/lib/xkms \
  go-xkms-server:latest

# Unseal: the secret is the SO PIN, base64-encoded. Success is HTTP 204.
printf '{"secret":"%s"}' "$(printf '%s' "$XKMS_SO_PIN" | base64 -w0)" |
  curl -k -X POST -H 'Content-Type: application/json' --data-binary @- \
    https://localhost:8443/v1/barrier/unseal
```

Unseal again after every restart. A server left sealed for 15 minutes exits;
`barrier.sealed_window_timeout` changes the limit.

#### 5. Test the Server

```bash
# Answers once the barrier is unsealed. -k accepts the development root.
curl -k https://localhost:8443/health

# View logs
docker logs xkms

# Follow logs
docker logs -f xkms
```

#### 6. Stop and Clean Up

```bash
docker stop xkms
docker rm xkms
```

### Production Deployment

#### 1. Create the Configuration

Start from the configuration above and change what your deployment needs:

- `protocols`: turn on `grpc`, `quic` and `mcp` as required.
- `tls.server_cn`: the host name clients use. The daemon serves a certificate
  its own CA issues for this name; `tls.cert_file` and `tls.key_file` are only
  a fallback.
- `ca.identity`: your own CA subject instead of the development root.
- `barrier.strategy`: a hardware strategy if the server must restart
  unattended.

The files in `examples/config/` show further options. None of them has a
`barrier` or a `ca` section, so `xkmsd` refuses them until you add both.

#### 2. Provision and Run with Docker Compose

`docker-compose.production.yml` runs images the Make targets built; it has no
`compose-*` Make targets of its own. It mounts `./configs` at `/etc/xkms` and
publishes its ports on every host interface: restrict them with a firewall
while a passphrase barrier is sealed.

```bash
# Build the images the compose file references
make docker-build-all

# Provision the service's data volume once
docker compose -f docker-compose.production.yml run --rm -e XKMS_SO_PIN \
  xkms-server init --config /etc/xkms/config.yaml --hostname kms.example.com

# Start, then unseal as in the quick start
docker compose -f docker-compose.production.yml up -d

# View logs
docker compose -f docker-compose.production.yml logs -f

# Stop
docker compose -f docker-compose.production.yml down
```

### Common Use Cases

Each service has its own data volume. Provision it with `xkmsd init` before
its first start, and unseal it after each start, as shown above.

#### REST API Only

```bash
make docker-build-rest
docker compose -f docker-compose.production.yml up -d xkms-rest

# Published at https://localhost:8445; answers once unsealed
curl -k https://localhost:8445/health
```

`xkms-rest` sits behind the `rest-only` compose profile; naming the service
starts it. Its `KEYSTORE_CONFIG=/etc/xkms/config-rest.yaml` is not read (see
[Configuration File](#configuration-file)), so it loads
`/etc/xkms/config.yaml`: put a REST-only config there.

#### gRPC Only

```bash
make docker-build-grpc
docker compose -f docker-compose.production.yml up -d xkms-grpc

# Published at localhost:9445
```

`xkms-grpc` also loads `/etc/xkms/config.yaml`. The compose file publishes
only the gRPC port, while a sealed server takes its unseal request on
`server.rest_port`: publish that port too, or use a barrier strategy that
unseals unattended.

#### All Protocols (Unified Server)

```bash
make docker-build-server
docker compose -f docker-compose.production.yml up -d xkms-server

# REST:  https://localhost:8443
# gRPC:  localhost:9443
# QUIC:  HTTP/3 on https://localhost:8443 (via Alt-Svc, same port as REST), unless `rest.http3: false`
# MCP:   localhost:9444
```

#### CLI Tool

```bash
make docker-build-cli

# The image's entrypoint is xkmsctl; arguments go straight to it
docker run --rm \
  -v "$PWD/configs:/etc/xkms:ro" \
  go-xkms-cli:latest \
  --help
```

### Troubleshooting

#### Port Already in Use

```bash
# Check what's using the port
sudo lsof -i :8443

# Use a different host port
docker run -d --name xkms \
  -p 127.0.0.1:9443:8443 \
  -v "$PWD/configs:/etc/xkms:ro" \
  -v xkms-data:/var/lib/xkms \
  go-xkms-server:latest
```

#### Permission Denied

The server images run as `appuser` and the CLI image as `xkms`, both UID 1000.

```bash
# Fix config ownership
chown -R 1000:1000 configs/

# Or run as root (not recommended)
docker run --user root ...
```

#### Container Won't Start

```bash
# Check logs. A refused configuration lists its missing settings in "gaps".
docker logs xkms

# Open a shell instead of starting xkmsd (the entrypoint is /app/xkmsd)
docker run -it --rm \
  -v "$PWD/configs:/etc/xkms:ro" \
  --entrypoint sh \
  go-xkms-server:latest
```

#### Health Check Fails

The image's own `HEALTHCHECK` probes `curl -fsSk https://localhost:8443/health`.
It fails while the barrier is sealed, so unseal the server first.

```bash
# Health status as Docker sees it
docker inspect --format='{{.State.Health.Status}}' xkms

# Run the same probe inside the container
docker exec xkms curl -fsSk https://localhost:8443/health
```

### Configuration File

The server images start `xkmsd --config /etc/xkms/config.yaml` (the
Dockerfile's `CMD`). To use another path, pass the flag as the container
command:

```bash
docker run -d \
  -v "$PWD/configs:/custom/path:ro" \
  go-xkms-server:latest \
  --config /custom/path/config.yaml
```

The images also set `KEYSTORE_CONFIG`, but nothing reads it: changing it does
not move the config file.

### Volume Mounts

#### Configuration (Read-Only)

```bash
-v "$PWD/configs:/etc/xkms:ro"
```

#### Persistent Data

```bash
-v xkms-data:/var/lib/xkms
```

#### Certificates

```bash
-v "$PWD/configs/certs:/etc/xkms/certs:ro"
```

### Make Targets

```bash
# Build images
make docker-build-all
make docker-build-server
make docker-build-rest
make docker-build-grpc
make docker-build-quic
make docker-build-mcp
make docker-build-cli
```

Run and stop the images with `docker` or `docker compose` as shown above.
`docker-run`, `docker-stop` and `docker-clean` exist but manage the toolchain
and test containers, not these images.

### Next Steps

- Read [engineering.md](engineering.md) for complete documentation
- Review [configuration examples](../../examples/config/)
- Configure [TLS and mTLS](engineering.md#security-considerations)
- Deploy as a service: [deploy/README.md](../../deploy/README.md) covers the systemd and OpenRC units

### Resources

- [Docker Documentation](https://docs.docker.com/)
- [Docker Compose](https://docs.docker.com/compose/)
- [go-xkms Documentation](../README.md)
