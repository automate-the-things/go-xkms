# Configuration Examples

Example configuration files for the go-xkms daemon, `xkmsd`. Each one starts
as it is; the host name, the paths and the key backend are what you change.

## Available Configurations

| File | Description | Opens | Ports |
|------|-------------|-------|-------|
| [config-default.yaml](config-default.yaml) | Local use through the Unix socket | Unix socket (gRPC over TLS) | none |
| [config-server.yaml](config-server.yaml) | Unified server | Unix socket, REST with HTTP/3, gRPC, MCP | 8443 TCP and UDP, 9443 TCP, 9444 TCP |
| [config-rest.yaml](config-rest.yaml) | REST-only server | REST with HTTP/3 | 8443 TCP and UDP |
| [config-quic.yaml](config-quic.yaml) | REST-only server, for clients that use HTTP/3 | REST with HTTP/3 | 8443 TCP and UDP |
| [config-grpc.yaml](config-grpc.yaml) | gRPC-only server | gRPC | 9443 TCP |
| [config-mcp.yaml](config-mcp.yaml) | MCP-only server | MCP | 9444 TCP |

Every file also turns metrics on, on port 9090 TCP. The Unix socket is
`/var/run/xkms/xkms.sock`.

**The metrics port is not TLS.** It is plain HTTP on `server.host`, with no login
and no client certificate. With `server.host: 0.0.0.0`, which every file here but
`config-default.yaml` sets, anyone who reaches port 9090 of the host can read the
metrics. Let only your Prometheus server through the firewall, or set
`metrics.enabled: false`. The Docker commands below do not publish the port.

HTTP/3 has no port of its own: it is served over UDP on `server.rest_port`,
beside HTTP/1.1 and HTTP/2 over TCP. `rest.http3: false` turns it off.

## First Start

Every file has an encrypted data store behind a passphrase barrier, and every
listener but the metrics port is TLS. So the first start has five steps, in this
order. The commands use `config-server.yaml`; `config-rest.yaml` and
`config-quic.yaml` are the same. The other files open no REST port: follow
[Without REST](#without-rest). In a container follow [With Docker](#with-docker)
or [With Docker Compose](#with-docker-compose).

1. **Copy the file and create the directories.** The daemon's user must be able
   to write `/var/lib/xkms` and, for a file that opens the Unix socket,
   `/var/run/xkms`.

   ```bash
   sudo mkdir -p /etc/xkms /var/lib/xkms /var/run/xkms
   sudo chown "$USER" /var/lib/xkms /var/run/xkms
   sudo cp examples/config/config-server.yaml /etc/xkms/config.yaml
   ```

   Set `tls.server_cn` to the host name clients use. No certificate has to be
   made: the embedded CA (the `ca` section) issues the server certificate.

2. **Initialize.** This creates the barrier and the first administrator. The
   value of `XKMS_SO_PIN` becomes the barrier passphrase: keep it, because
   every later start needs it. Type it after the first command:

   ```bash
   read -rs XKMS_SO_PIN && export XKMS_SO_PIN
   ```

   ```bash
   xkmsd init --config /etc/xkms/config.yaml --data-dir /var/lib/xkms
   ```

   It writes `admin-cert.pem`, `admin-key.pem` and `ca-bundle.pem` to
   `/var/lib/xkms`. `tls.client_cas` names that `ca-bundle.pem`, so a sealed
   node accepts the administrator certificate.

3. **Start the daemon.** It stays sealed and waits for the passphrase. After 15
   minutes without one it exits (`barrier.sealed_window_timeout`).

   ```bash
   xkmsd --config /etc/xkms/config.yaml
   ```

4. **Unseal it**, from a second shell. Give that shell the passphrase first:

   ```bash
   read -rs XKMS_SO_PIN && export XKMS_SO_PIN
   ```

   The passphrase is sent as base64. A sealed node serves a self-signed
   certificate, so the client trusts that one file. The answer is `204`.

   ```bash
   D=/var/lib/xkms
   printf '{"secret":"%s"}' "$(printf %s "$XKMS_SO_PIN" | base64 -w0)" |
     curl -fsS -w '%{http_code}\n' --cacert $D/metadata/unified-tls/cert.pem \
       --cert $D/admin-cert.pem --key $D/admin-key.pem \
       -H 'Content-Type: application/json' -d @- \
       https://localhost:8443/v1/barrier/unseal
   ```

5. **Check that it is ready.** The node now serves the certificate its own CA issued,
   so clients trust `ca-bundle.pem` in the same directory. The command lists the
   key backends; repeat it for a few seconds while the node finishes its start.
   `/health` answers earlier than the XKMS API does.

   ```bash
   D=/var/lib/xkms
   curl -fsS --cacert $D/metadata/unified-tls/ca-bundle.pem \
     --cert $D/admin-cert.pem --key $D/admin-key.pem \
     https://localhost:8443/api/v1/backends
   ```

   Before step 4 the same address answers `503` with `"code":"SEALED"`.

A passphrase barrier never opens by itself: repeat steps 3 to 5 after every
restart. For a start without an operator use a hardware strategy
(`barrier.strategy: tpm2` or `pkcs11`).

### Without REST

`config-default.yaml`, `config-grpc.yaml` and `config-mcp.yaml` open no REST
port. go-qrdb's CLI, `qrdb`, unseals them. The commands use
`config-default.yaml`.

1. Copy the file and create the directories:

   ```bash
   sudo mkdir -p /etc/xkms /var/lib/xkms /var/run/xkms
   sudo chown "$USER" /var/lib/xkms /var/run/xkms
   sudo cp examples/config/config-default.yaml /etc/xkms/config.yaml
   ```

2. Choose the barrier passphrase, type it after the first command, and
   initialize:

   ```bash
   read -rs XKMS_SO_PIN && export XKMS_SO_PIN
   ```

   ```bash
   xkmsd init --config /etc/xkms/config.yaml --data-dir /var/lib/xkms
   ```

3. Start the daemon:

   ```bash
   xkmsd --config /etc/xkms/config.yaml
   ```

4. Unseal it from a second shell. Give that shell the passphrase first:

   ```bash
   read -rs XKMS_SO_PIN && export XKMS_SO_PIN
   ```

   ```bash
   D=/var/lib/xkms
   qrdb barrier unseal --passphrase "$XKMS_SO_PIN" \
     --transport unix --server /var/run/xkms/xkms.sock \
     --ca-file $D/metadata/unified-tls/cert.pem \
     --cert-file $D/admin-cert.pem --key-file $D/admin-key.pem
   ```

5. Check it after a few seconds. The answer says `Sealed: false`:

   ```bash
   D=/var/lib/xkms
   qrdb barrier status \
     --transport unix --server /var/run/xkms/xkms.sock \
     --ca-file $D/metadata/unified-tls/ca-bundle.pem \
     --cert-file $D/admin-cert.pem --key-file $D/admin-key.pem
   ```

In steps 4 and 5 use `--transport grpc --server localhost:9443` for
`config-grpc.yaml`, and `--transport mcp --server https://localhost:9444/mcp` for
`config-mcp.yaml`.

### The sealed window

A sealed node serves its unseal endpoint on `server.host`. The files that listen
on `0.0.0.0` set `barrier.sealed_window_allow_remote: true`, because the daemon
refuses to open the window beyond loopback without it. The window has no
authentication beyond the TLS client certificate: keep the port on a trusted
management network, or set `server.host: 127.0.0.1` and remove the line.

## With Docker

`make docker-build-server` builds `go-xkms-server:latest`. The image runs as UID
1000 and reads `/etc/xkms/config.yaml`; the data is in the volume
`/var/lib/xkms`.

1. Copy the file. It must be readable by UID 1000:

   ```bash
   cp examples/config/config-server.yaml configs/config.yaml
   ```

2. Initialize, once, into the data volume. The value of `XKMS_SO_PIN` becomes
   the barrier passphrase; type it after the first command:

   ```bash
   read -rs XKMS_SO_PIN && export XKMS_SO_PIN
   ```

   ```bash
   docker run --rm -e XKMS_SO_PIN \
     -v "$PWD/configs:/etc/xkms:ro" -v xkms-data:/var/lib/xkms \
     go-xkms-server:latest \
     init --config /etc/xkms/config.yaml --data-dir /var/lib/xkms
   ```

3. Start the server. The image has no `/var/run/xkms`, which the Unix socket
   needs, so the command mounts one:

   ```bash
   docker run -d --name xkms-server \
     -v "$PWD/configs:/etc/xkms:ro" -v xkms-data:/var/lib/xkms \
     --tmpfs /run/xkms:uid=1000,gid=1000,mode=0750 \
     -p 8443:8443 -p 8443:8443/udp -p 9443:9443 -p 9444:9444 \
     go-xkms-server:latest
   ```

4. Unseal it from the same shell, with the client files of the container. The
   block waits up to 60 tries for the sealed node, and it succeeds only when the
   answer is `204`:

   ```bash
   (
     set -eu
     D=$(mktemp -d)
     trap 'rm -rf "${D:?}"' EXIT
     docker cp xkms-server:/var/lib/xkms/admin-cert.pem "$D"
     docker cp xkms-server:/var/lib/xkms/admin-key.pem "$D"
     call() {
       curl -sS --max-time 60 --cacert "$D/cert.pem" \
         --cert "$D/admin-cert.pem" --key "$D/admin-key.pem" \
         -o /dev/null -w '%{http_code}' "$@" || true
     }
     tries=0
     until docker cp xkms-server:/var/lib/xkms/metadata/unified-tls/cert.pem "$D" 2>/dev/null &&
       [ "$(call --max-time 2 https://localhost:8443/v1/barrier/status 2>/dev/null)" = 200 ]; do
       tries=$((tries + 1))
       [ "$tries" -lt 60 ] || { echo 'the sealed node does not answer: see docker logs xkms-server' >&2; exit 1; }
       sleep 1
     done
     answer=$(printf '{"secret":"%s"}' "$(printf %s "$XKMS_SO_PIN" | base64 -w0)" |
       call -H 'Content-Type: application/json' -d @- \
         https://localhost:8443/v1/barrier/unseal)
     echo "unseal answered $answer"
     [ "$answer" = 204 ]
   )
   ```

   The block deletes the copy of the administrator's private key when it ends,
   also after a failure, and keeps the result of the unseal.

5. Check that it is ready, after a few seconds, with the
   [readiness command](#container-health).

The other images are `go-xkms-rest`, `go-xkms-grpc`, `go-xkms-quic` and
`go-xkms-mcp` (`make docker-build-rest` and so on). They hold the same daemon:
the configuration file decides what is opened.

### With Docker Compose

`docker-compose.production.yml` runs the images that the Make targets build.

1. Copy the config to the name the image reads, `/etc/xkms/config.yaml`, with
   the Unix socket turned off: the compose file mounts no directory for it.
   ```bash
   sed 's/^  unix: true/  unix: false/' \
     examples/config/config-server.yaml > configs/config.yaml
   ```

2. Initialize, once, into the data volume. The value of `XKMS_SO_PIN` becomes
   the barrier passphrase; type it after the first command:
   ```bash
   read -rs XKMS_SO_PIN && export XKMS_SO_PIN
   ```

   ```bash
   docker compose -f docker-compose.production.yml run --rm -e XKMS_SO_PIN \
     xkms-server init --config /etc/xkms/config.yaml --data-dir /var/lib/xkms
   ```

3. Start services from the repository root (the Makefile has no target for
   the production compose file):
   ```bash
   docker compose -f docker-compose.production.yml up -d
   ```

4. Unseal it from the same shell, with the client files of the container. The
   block waits up to 60 tries for the sealed node, and it succeeds only when the
   answer is `204`:
   ```bash
   (
     set -eu
     D=$(mktemp -d)
     trap 'rm -rf "${D:?}"' EXIT
     docker cp xkms-server:/var/lib/xkms/admin-cert.pem "$D"
     docker cp xkms-server:/var/lib/xkms/admin-key.pem "$D"
     call() {
       curl -sS --max-time 60 --cacert "$D/cert.pem" \
         --cert "$D/admin-cert.pem" --key "$D/admin-key.pem" \
         -o /dev/null -w '%{http_code}' "$@" || true
     }
     tries=0
     until docker cp xkms-server:/var/lib/xkms/metadata/unified-tls/cert.pem "$D" 2>/dev/null &&
       [ "$(call --max-time 2 https://localhost:8443/v1/barrier/status 2>/dev/null)" = 200 ]; do
       tries=$((tries + 1))
       [ "$tries" -lt 60 ] || { echo 'the sealed node does not answer: see docker logs xkms-server' >&2; exit 1; }
       sleep 1
     done
     answer=$(printf '{"secret":"%s"}' "$(printf %s "$XKMS_SO_PIN" | base64 -w0)" |
       call -H 'Content-Type: application/json' -d @- \
         https://localhost:8443/v1/barrier/unseal)
     echo "unseal answered $answer"
     [ "$answer" = 204 ]
   )
   ```

5. Check that it is ready, after a few seconds, with the
   [readiness command](#container-health).

### Container health

The health check of each image and compose service needs no credential. It proves
that the port of the image's protocol is open. It does **not** prove that the
barrier is open: a container that waits for the passphrase is `healthy` too. The
images hold no client certificate for the check, and an administrator's key does
not belong in one.

This command proves that a server with REST is ready. It runs in the container
and uses the administrator certificate that `init` wrote to the data volume:

```bash
docker exec xkms-server curl -fsS \
  --cacert /var/lib/xkms/metadata/unified-tls/ca-bundle.pem \
  --cert /var/lib/xkms/admin-cert.pem --key /var/lib/xkms/admin-key.pem \
  https://localhost:8443/api/v1/backends
```

It lists the key backends when the XKMS API answers. It fails while the node is
sealed: `ca-bundle.pem` in that directory exists only after the first unseal, and
a sealed node answers `503`. It also fails for a short time after the unseal,
when `/health` answers already and the XKMS service still starts: repeat it. The
log line `All servers started successfully` marks the end of the start.

## Configuration Sections

### Server

```yaml
server:
  host: 0.0.0.0    # all interfaces
  rest_port: 8443  # TCP, and UDP for HTTP/3
  grpc_port: 9443
  mcp_port: 9444
```

`server.quic_port` is only checked when `protocols.quic` is true. No listener
uses it.

### Protocols

```yaml
protocols:
  unix: true
  rest: true
  grpc: true
  mcp: false

rest:
  http3: true  # HTTP/3 on the REST port
```

### TLS

```yaml
tls:
  enabled: true
  server_cn: localhost  # the embedded CA issues the certificate for this name
  client_auth: require_and_verify  # every client needs a certificate
  client_cas:
    - /var/lib/xkms/ca-bundle.pem
  min_version: TLS1.2
```

To serve a certificate of your own, remove `server_cn` and set `cert_file` and
`key_file`.

### Embedded CA

The key of the CA is in the backend that `store` names under `ca.identity`, and
that backend must be enabled. The examples use `software`. `pkcs8` does not work
there: the node then keeps its self-signed certificate.

### Authentication

```yaml
auth:
  enabled: true
  type: mtls  # Options: mtls, jwt, composite
  mtls: true

  # Role-based authorization for every transport. Roles and permissions live in
  # the qrdb identity plane, which every deployment has.
  enable_rbac: true

  # JWT example. public_key_file is required for type jwt; the
  # daemon refuses to start without it.
  # type: jwt
  # jwt:
  #   public_key_file: /etc/xkms/jwt-public.pem
  #   issuer: xkms
  #   audience: ["xkms"]
```

Authentication cannot be turned off: `noop` and `enabled: false` are refused.

### Backends

```yaml
default_backend: pkcs8

backends:
  pkcs8:
    enabled: true
    path: /var/lib/xkms/keys

  tpm2:
    enabled: true
    device_path: /dev/tpmrm0

  pkcs11:
    enabled: true
    library: /usr/lib/softhsm/libsofthsm2.so
    token: xkms-token                  # the token label
    pin: credential://pkcs11-user-pin

  awskms:
    enabled: true
    region: us-east-1
    access_key: my-access-key-id
    secret_key: credential://aws-secret-key

  gcpkms:
    enabled: true
    project_id: my-project
    location: global
    key_ring: xkms

  azurekv:
    enabled: true
    vault_url: https://my-vault.vault.azure.net/

  vault:
    enabled: true
    address: https://vault.example.com:8200
    token: credential://vault-token
```

## Secrets

The fields `pin`, `secret_key`, `client_secret` and `token` (Vault) of the
backends do not take the secret itself. They take a reference to a credential
that the server holds, `credential://<name>`. A literal value is refused, in the
file and in the environment:

```yaml
backends:
  awskms:
    enabled: true
    region: us-east-1
    access_key: AKIAEXAMPLE
    secret_key: credential://aws-secret-key
```

`xkmsctl credential submit` gives the server a credential, and
`xkmsctl credential list` shows the names it holds.

## Environment Variables

Every key can be set in the environment, and the environment wins over the
file. The name is `XKMS_` and the path of the key in capitals, with `_` between
the parts. The file itself does not expand `${VAR}`.

```bash
XKMS_LOGGING_LEVEL=debug
XKMS_BACKENDS_AWSKMS_REGION=eu-west-1
XKMS_BACKENDS_AWSKMS_SECRET_KEY=credential://aws-secret-key
```

With Docker, pass the variable with `-e`, for example
`-e XKMS_LOGGING_LEVEL=debug`, in the `docker run` command of
[With Docker](#with-docker).

## Security Recommendations

1. **Always use TLS in production**:
   ```yaml
   tls:
     enabled: true
     min_version: TLS1.2
   ```

2. **Enable mTLS for client authentication**:
   ```yaml
   tls:
     client_auth: require_and_verify
   auth:
     type: mtls
   ```

3. **Keep secrets out of config files**:
   - Don't commit credentials to config files
   - Use `credential://<name>` references (see [Secrets](#secrets))

4. **Enable rate limiting**:
   ```yaml
   ratelimit:
     enabled: true
     requests_per_min: 1000
   ```

5. **Mount configs as read-only**:
   ```bash
   -v "$PWD/configs:/etc/xkms:ro"
   ```

## Troubleshooting

| Message or answer | Cause |
|---|---|
| `503`, `"code":"SEALED"` | The node waits for the passphrase: step 4. |
| `failed to create socket directory` | The user cannot create the directory of `unix.socket_path`: step 1. |
| The TLS handshake is refused | The client sent no certificate, or one that no CA in `client_cas` and not the embedded CA issued. |
| The server certificate is not trusted | Trust `unified-tls/cert.pem` while the node is sealed and `unified-tls/ca-bundle.pem` after it. |
| The daemon exits and names a configuration fault | See [Invalid config](#invalid-config). |

### Invalid config

The server checks the file when it starts, and stops with an error that names
the problem. There is no separate validate flag. Run it in the foreground to
see the error:
```bash
docker run --rm \
  -v "$PWD/configs:/etc/xkms:ro" \
  go-xkms-server:latest
```

### Permission errors

Ensure correct ownership:
```bash
chown -R 1000:1000 configs/
```

### TLS errors

If you serve a certificate of your own, verify its paths and permissions:
```bash
ls -la configs/*.crt configs/*.key
```

## Additional Resources

- [Main Documentation](../../README.md)
- [Docker Guide](../../docs/deployment/docker.md)
- [Sealing and Barrier](../../docs/sealing-and-barrier/user.md)
- [Server Configuration (TLS)](../../docs/xkmsd-configuration/user.md)
- [Backend Configuration](../../docs/crypto-backends/user.md)
