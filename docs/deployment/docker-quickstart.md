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
(`Makefile:4421`). Build through Make rather than with a bare `docker build`:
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
Unseal it, trusting the certificate the node wrote to its volume. The block waits
up to 60 tries for the sealed node:

```bash
(
  set -eu
  D=$(mktemp -d)
  trap 'rm -rf "${D:?}"' EXIT
  call() {
    curl -sS --max-time 60 --cacert "$D/cert.pem" \
      -o /dev/null -w '%{http_code}' "$@" || true
  }
  tries=0
  until docker cp xkms:/var/lib/xkms/unified-tls/cert.pem "$D" 2>/dev/null &&
    [ "$(call --max-time 2 https://localhost:8443/v1/barrier/status 2>/dev/null)" = 200 ]; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || { echo 'the sealed node does not answer: see docker logs xkms' >&2; exit 1; }
    sleep 1
  done
  answer=$(printf '{"secret":"%s"}' "$(printf %s "$XKMS_SO_PIN" | base64 -w0)" |
    call -H 'Content-Type: application/json' -d @- \
      https://localhost:8443/v1/barrier/unseal)
  echo "unseal answered $answer"
  [ "$answer" = 204 ]
)
```

The block succeeds only when the answer is 204. Repeat this after each restart. The hardware
strategies (`barrier.strategy: tpm2` or `pkcs11`) unseal unattended.

### 5. Test the Server

```bash
# Lists the key backends when the XKMS API answers, a few seconds after the
# unseal: repeat it until then
docker exec xkms curl -fsS \
  --cacert /var/lib/xkms/unified-tls/ca-bundle.pem \
  --cert /var/lib/xkms/admin-cert.pem --key /var/lib/xkms/admin-key.pem \
  https://localhost:8443/api/v1/backends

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

Start from the configuration above or from `configs/xkmsd.yaml`. Set
`tls.server_cn` to the host name clients dial. The files in `examples/config/`
have no `barrier` and no `ca` section, so `xkmsd` refuses them until you add
both.

With a CA configured the daemon serves the certificate its CA issued.
`tls.cert_file` and `tls.key_file` are only the fallback when that certificate
cannot be loaded.

### 2. Run with Docker Compose

`docker-compose.production.yml` runs images the Make targets built; it has no
`compose-*` Make targets of its own. It mounts `./configs` at `/etc/xkms` and
gives each service its own data volume, so initialize each service you use
once:

```bash
# Build the images the compose file references
make docker-build-all

# Initialize the node (once)
docker compose -f docker-compose.production.yml run --rm -e XKMS_SO_PIN \
  xkms-server init --config /etc/xkms/config.yaml --admin-factor mtls

# Start, then unseal as in the quick start
docker compose -f docker-compose.production.yml up -d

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
docker compose -f docker-compose.production.yml up -d xkms-rest

# Published at https://localhost:8445; answers 503 until the node is unsealed.
# With client_auth: require_and_verify add --cert and --key
curl -k https://localhost:8445/health
```

`xkms-rest` sits behind the `rest-only` compose profile; naming the service
starts it. Its `KEYSTORE_CONFIG=/etc/xkms/config-rest.yaml` is not read (see
[Configuration File](#configuration-file)), so it loads
`/etc/xkms/config.yaml`: put a REST-only config there.

### gRPC Only

Set `protocols.grpc: true` and `protocols.rest: false` in the config, and
initialize the volume as above. With REST off there is no REST port, so the
`curl` unseal does not work: use a hardware barrier strategy, or keep REST on.

```bash
make docker-build-grpc
docker run -d --name xkms-grpc \
  -p 9445:9443 \
  -v "$PWD/configs:/etc/xkms:ro" \
  -v xkms-grpc-data:/var/lib/xkms \
  go-xkms-grpc:latest

# Published at localhost:9445
```

### All Protocols (Unified Server)

```bash
make docker-build-server
docker compose -f docker-compose.production.yml up -d xkms-server

# REST:  https://localhost:8443
# gRPC:  localhost:9443 (protocols.grpc: true)
# MCP:   localhost:9444 (protocols.mcp: true)
```

HTTP/3 runs on the REST port over UDP, and the compose file publishes 8443 for
TCP and for UDP.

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

The image's own `HEALTHCHECK` opens a TCP connection to port 8443
(`Dockerfile.server:135`). It proves that the REST port is open, not that the
node is unsealed: a sealed container is `healthy`. An `unhealthy` one has no REST
listener: `xkmsd` ended, or `protocols.rest` is false.

```bash
# Health status as Docker sees it
docker inspect --format='{{.State.Health.Status}}' xkms

# Run the same check inside the container
docker exec xkms bash -c '</dev/tcp/localhost/8443'

# Readiness: succeeds only when the node is unsealed and the XKMS API answers
docker exec xkms curl -fsS \
  --cacert /var/lib/xkms/unified-tls/ca-bundle.pem \
  --cert /var/lib/xkms/admin-cert.pem --key /var/lib/xkms/admin-key.pem \
  https://localhost:8443/api/v1/backends
```

The request needs the client certificate: it is how the administrator logs in.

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
