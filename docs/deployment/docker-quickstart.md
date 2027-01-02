# Docker Quick Start Guide

> **Status: REFERENCE** · Last verified: 2026-12-27
> Scope: building and running the go-xkms server and CLI images with the Makefile's `docker-build-*` targets.

Get go-xkms running in Docker in 5 minutes.

## Prerequisites

- Docker 20.10+ with buildx support
- Docker Compose 2.0+
- Make

## Quick Start

### 1. Build the Unified Server

```bash
make docker-build-server
```

This tags `go-xkms-server:<VERSION>` and `go-xkms-server:latest`
(`Makefile:4495`). Build through Make rather than with a bare `docker build`:
the target stages the private-module credential and hands it to BuildKit as
the `gomodauth` secret (see [docker.md](docker.md#building-images)).

### 2. Create a Config

`xkmsd` refuses to start without encryption at rest (`barrier`), TLS,
authentication and a CA; there is no override (see
[Settings xkmsd insists on](../xkmsd-configuration/user.md#settings-xkmsd-insists-on)).
This is a small configuration that meets them:

```bash
mkdir -p configs
cat > configs/config.yaml <<'EOF'
server:
  host: 0.0.0.0
  rest_port: 8443

protocols:
  unix: false   # the default socket directory is not writable in the image
  rest: true

logging:        # both keys are required
  level: info
  format: json

tls:
  enabled: true
  server_cn: localhost   # the host name clients dial
  client_auth: verify    # the administrator logs in with a client certificate

auth:
  enabled: true
  type: composite

barrier:
  enabled: true
  strategy: passphrase
  sealed_window_allow_remote: true   # the sealed node listens on 0.0.0.0

health:
  enabled: true
  path: /health

datastore:
  engine: pebble
  mode: standalone
  path: /var/lib/xkms

default_backend: software

backends:
  software:
    enabled: true
    path: /var/lib/xkms/keys

ca:
  identity:
    - subject:
        cn: "xkms Root CA"
        organization: "Example"
      valid: 10
      keys:
        - algorithm: ECDSA
          ecc:
            curve: P-256
          hash: SHA-256
          key-type: CA
      keystore-type: software
      is-root: true
  selected-ca: 0
  default-validity-days: 365
EOF
```

The `datastore` keys are `DatastoreConfig` (`pkg/config/config.go:737`);
`datastore.path` is required in standalone mode for every engine. No
certificate file is needed: a self-signed bootstrap certificate serves until
the CA issues the server certificate.

### 3. Initialize the Node

Run `xkmsd init` once on the data volume. It initializes the barrier and
creates the administrator:

```bash
export XKMS_SO_PIN='<a long passphrase>'

docker run --rm \
  -e XKMS_SO_PIN \
  -v "$PWD/configs:/etc/xkms:ro" \
  -v xkms-data:/var/lib/xkms \
  go-xkms-server:latest \
  init --config /etc/xkms/config.yaml --admin-factor mtls
```

Keep the PIN: it is the passphrase that unseals the node after every start.
The administrator's certificate and key are `admin-cert.pem` and
`admin-key.pem` in the volume. See
[Init Ceremony](../init-ceremony/user.md).

### 4. Run and Unseal the Server

```bash
docker run -d --name xkms \
  -p 127.0.0.1:8443:8443 \
  -v "$PWD/configs:/etc/xkms:ro" \
  -v xkms-data:/var/lib/xkms \
  go-xkms-server:latest
```

The node starts sealed and answers `/health` with 503. While it is sealed,
its unseal routes take no login, so the port is published on loopback only.
Unseal it, trusting the certificate the node wrote to its volume:

```bash
docker cp xkms:/var/lib/xkms/unified-tls/cert.pem bootstrap.pem

printf '{"secret":"%s"}' "$(printf '%s' "$XKMS_SO_PIN" | base64 -w0)" |
  curl --cacert bootstrap.pem -H 'Content-Type: application/json' \
    --data-binary @- https://localhost:8443/v1/barrier/unseal
```

Success is HTTP 204 with no body. Repeat this after each restart. The hardware
strategies (`barrier.strategy: tpm2` or `pkcs11`) unseal unattended.

### 5. Test the Server

```bash
# The CA bundle is written moments after the unseal
docker cp xkms:/var/lib/xkms/unified-tls/ca-bundle.pem server-ca.pem
curl --cacert server-ca.pem https://localhost:8443/health

# View logs
docker logs xkms

# Follow logs
docker logs -f xkms
```

### 6. Stop and Clean Up

```bash
docker stop xkms
docker rm xkms
```

The `xkms-data` volume stays, and with it the initialized node.

## Production Deployment

### 1. Create the Production Config

Start from the configuration above, saved as `configs/config.yaml`. Set
`tls.server_cn` to the host name clients dial. `configs/xkmsd.yaml` is for a
local run and does not fit the images: it listens on `127.0.0.1`, turns REST off
and uses relative data paths. The files in `examples/config/`
have no `barrier` and no `ca` section, so `xkmsd` refuses them until you add
both.

With a CA configured the daemon serves the certificate its CA issued.
`tls.cert_file` and `tls.key_file` are only the fallback when that certificate
cannot be loaded.

### 2. Run with Docker Compose

`docker-compose.production.yml` runs images the Make targets built; it has no
`compose-*` Make targets of its own. It mounts `./configs` at `/etc/xkms` and
gives each service its own data volume, so initialize each service you use
once. These volumes are not the `xkms-data` volume of the quick start. Remove
the quick start's container first (`docker rm -f xkms`): both publish port 8443.

```bash
# Build the images the compose file references
make docker-build-all

# Initialize the node (once)
export XKMS_SO_PIN='<a long passphrase>'
docker compose -f docker-compose.production.yml run --rm -e XKMS_SO_PIN \
  xkms-server init --config /etc/xkms/config.yaml --admin-factor mtls

# Start
docker compose -f docker-compose.production.yml up -d

# Unseal (after each start)
docker cp xkms-server:/var/lib/xkms/unified-tls/cert.pem bootstrap.pem
printf '{"secret":"%s"}' "$(printf '%s' "$XKMS_SO_PIN" | base64 -w0)" |
  curl --cacert bootstrap.pem -H 'Content-Type: application/json' \
    --data-binary @- https://localhost:8443/v1/barrier/unseal

# Check; the CA bundle is written moments after the unseal
docker cp xkms-server:/var/lib/xkms/unified-tls/ca-bundle.pem server-ca.pem
curl --cacert server-ca.pem https://localhost:8443/health

# View logs
docker compose -f docker-compose.production.yml logs -f

# Stop
docker compose -f docker-compose.production.yml down
```

The compose file publishes its ports on every interface. With a `passphrase`
barrier, keep the host on a trusted management network while the node is
sealed (see [Init Ceremony](../init-ceremony/user.md)).

## Common Use Cases

### REST API Only

```bash
make docker-build-rest

# Initialize the node (once)
export XKMS_SO_PIN='<a long passphrase>'
docker compose -f docker-compose.production.yml run --rm -e XKMS_SO_PIN \
  xkms-rest init --config /etc/xkms/config.yaml --admin-factor mtls

# Start; published at https://localhost:8445
docker compose -f docker-compose.production.yml up -d xkms-rest

# Unseal (after each start)
docker cp xkms-rest:/var/lib/xkms/unified-tls/cert.pem bootstrap.pem
printf '{"secret":"%s"}' "$(printf '%s' "$XKMS_SO_PIN" | base64 -w0)" |
  curl --cacert bootstrap.pem -H 'Content-Type: application/json' \
    --data-binary @- https://localhost:8445/v1/barrier/unseal

# Check; the CA bundle is written moments after the unseal
docker cp xkms-rest:/var/lib/xkms/unified-tls/ca-bundle.pem server-ca.pem
curl --cacert server-ca.pem https://localhost:8445/health
```

`xkms-rest` sits behind the `rest-only` compose profile; naming the service
starts it. Its `KEYSTORE_CONFIG=/etc/xkms/config-rest.yaml` is not read (see
[Configuration File](#configuration-file)), so it loads
`/etc/xkms/config.yaml`: put a REST-only config there. The quick start's
configuration is one.

### gRPC Only

Set these keys in `configs/config.yaml`. `server.grpc_port` has no default, and
`xkmsd` refuses to start with gRPC on and no port:

```yaml
server:
  grpc_port: 9443

protocols:
  grpc: true
```

With a `passphrase` barrier, keep `protocols.rest: true`: the unseal below uses
the REST port, which is published on loopback only. With a hardware barrier
strategy the node unseals unattended; you can then set `protocols.rest: false`
and leave out the 8447 port and the unseal.

```bash
make docker-build-grpc

# Initialize the node (once)
export XKMS_SO_PIN='<a long passphrase>'
docker run --rm \
  -e XKMS_SO_PIN \
  -v "$PWD/configs:/etc/xkms:ro" \
  -v xkms-grpc-data:/var/lib/xkms \
  go-xkms-grpc:latest \
  init --config /etc/xkms/config.yaml --admin-factor mtls

# Start; gRPC is published at localhost:9445
docker run -d --name xkms-grpc \
  -p 9445:9443 \
  -p 127.0.0.1:8447:8443 \
  -v "$PWD/configs:/etc/xkms:ro" \
  -v xkms-grpc-data:/var/lib/xkms \
  go-xkms-grpc:latest

# Unseal (after each start)
docker cp xkms-grpc:/var/lib/xkms/unified-tls/cert.pem bootstrap.pem
printf '{"secret":"%s"}' "$(printf '%s' "$XKMS_SO_PIN" | base64 -w0)" |
  curl --cacert bootstrap.pem -H 'Content-Type: application/json' \
    --data-binary @- https://localhost:8447/v1/barrier/unseal
```

### All Protocols (Unified Server)

Initialize and unseal this service as in
[Run with Docker Compose](#2-run-with-docker-compose).

```bash
make docker-build-server
docker compose -f docker-compose.production.yml up -d xkms-server

# REST:  https://localhost:8443
# gRPC:  localhost:9443 (protocols.grpc: true and server.grpc_port: 9443)
# MCP:   localhost:9444 (protocols.mcp: true)
```

HTTP/3 runs on the REST port over UDP. The compose file publishes 8443 for TCP
only, so clients outside the container do not reach it. Add `"8443:8443/udp"`
to the service's `ports` to use it. The published `8444/udp` has no listener.

### CLI Tool

```bash
make docker-build-cli

# The image's entrypoint is xkmsctl; arguments go straight to it
docker run --rm \
  -v $PWD/configs:/etc/xkms:ro \
  go-xkms-cli:latest \
  --help
```

## Troubleshooting

### Port Already in Use

```bash
# Check what's using the port
sudo lsof -i :8443

# Use different port
docker run -d -p 127.0.0.1:9443:8443 \
  -v "$PWD/configs:/etc/xkms:ro" \
  -v xkms-data:/var/lib/xkms \
  go-xkms-server:latest
```

### Permission Denied

The server images run as `appuser`, the CLI image as `xkms`; both are UID 1000.

```bash
# Fix config ownership
chown -R 1000:1000 configs/

# Or run as root (not recommended)
docker run --user root ...
```

### Container Won't Start

`xkmsd refuses to start with an insecure configuration` names each missing
setting in its `gaps` field: compare your file with the sample above.

```bash
# Check logs
docker logs xkms

# Open a shell instead of starting xkmsd (the entrypoint is /app/xkmsd)
docker run -it --rm \
  -v $PWD/configs:/etc/xkms:ro \
  --entrypoint sh \
  go-xkms-server:latest
```

### Health Check Fails

The image's own `HEALTHCHECK` probes `curl -fsSk https://localhost:8443/health`
(`Dockerfile.server:137`). A sealed node answers 503, so Docker reports the
container `unhealthy` until the node is unsealed.

```bash
# Health status as Docker sees it
docker inspect --format='{{.State.Health.Status}}' xkms

# Run the same probe inside the container
docker exec xkms curl -fsSk https://localhost:8443/health
```

## Configuration File

The server images start `xkmsd --config /etc/xkms/config.yaml` (the
Dockerfile's `CMD`). To use another path, pass the flag as the container
command:

```bash
docker run -d \
  -v $PWD/configs:/custom/path:ro \
  go-xkms-server:latest \
  --config /custom/path/config.yaml
```

The images also set `KEYSTORE_CONFIG`, but nothing reads it: changing it does
not move the config file.

## Volume Mounts

### Configuration (Read-Only)

```bash
-v $PWD/configs:/etc/xkms:ro
```

### Persistent Data

```bash
-v xkms-data:/var/lib/xkms
```

### Certificates

```bash
-v $PWD/configs/certs:/etc/xkms/certs:ro
```

## Make Targets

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

There are no `docker-run-*`, `docker-logs`, `docker-stop-all`,
`docker-clean-production`, `compose-prod-*` or `docker-help` targets: run
and stop the images with `docker` or `docker compose` as shown above.
`docker-stop` and `docker-clean` exist but manage the integration-test
container, not these images.

## Next Steps

- Read [docker.md](docker.md) for complete documentation
- Review [configuration examples](../../examples/config/)
- Configure [TLS and mTLS](docker.md#security-considerations)
- Deploy as a service: [deploy/README.md](../../deploy/README.md) covers the systemd and OpenRC units. There is no Kubernetes manifest or guide in the repository yet.

## Resources

- [Docker Documentation](https://docs.docker.com/)
- [Docker Compose](https://docs.docker.com/compose/)
- [go-xkms Documentation](../README.md)
