# Configuration Examples

Example configuration files for the go-xkms daemon, `xkmsd`. Each one starts
as it is; the host name, the paths and the key backend are what you change.

## Available Configurations

| File | Opens | Ports |
|------|-------|-------|
| [config-default.yaml](config-default.yaml) | Unix socket (gRPC over TLS) | none |
| [config-server.yaml](config-server.yaml) | Unix socket, REST with HTTP/3, gRPC, MCP | 8443 TCP and UDP, 9443 TCP, 9444 TCP |
| [config-rest.yaml](config-rest.yaml) | REST with HTTP/3 | 8443 TCP and UDP |
| [config-quic.yaml](config-quic.yaml) | REST with HTTP/3, for clients that use HTTP/3 | 8443 TCP and UDP |
| [config-grpc.yaml](config-grpc.yaml) | gRPC | 9443 TCP |
| [config-mcp.yaml](config-mcp.yaml) | MCP | 9444 TCP |

Every file also turns metrics on, on port 9090 TCP. The Unix socket is
`/var/run/xkms/xkms.sock`.

HTTP/3 has no port of its own: it is served over UDP on `server.rest_port`,
beside HTTP/1.1 and HTTP/2 over TCP. `rest.http3: false` turns it off.

## First Start

Every file has an encrypted data store behind a passphrase barrier, and every
listener is TLS. So the first start has five steps, in this order. The commands
use `config-server.yaml`; `config-rest.yaml` and `config-quic.yaml` are the same.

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
   every later start needs it.

   ```bash
   read -rs XKMS_SO_PIN && export XKMS_SO_PIN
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

4. **Unseal it**, from a second shell that has `XKMS_SO_PIN`. The passphrase is
   sent as base64. A sealed node serves a self-signed certificate, so the client
   trusts that one file. The answer is `204`.

   ```bash
   D=/var/lib/xkms
   printf '{"secret":"%s"}' "$(printf %s "$XKMS_SO_PIN" | base64 -w0)" |
     curl --cacert $D/metadata/unified-tls/cert.pem \
       --cert $D/admin-cert.pem --key $D/admin-key.pem \
       -H 'Content-Type: application/json' -d @- \
       https://localhost:8443/v1/barrier/unseal
   ```

5. **Check its health.** The node now serves the certificate its own CA issued,
   so clients trust `ca-bundle.pem` in the same directory. Give the node a few
   seconds to finish its first start.

   ```bash
   curl --cacert $D/metadata/unified-tls/ca-bundle.pem \
     --cert $D/admin-cert.pem --key $D/admin-key.pem \
     https://localhost:8443/health
   ```

   Before step 4 the same address answers `503` with `"code":"SEALED"`.

A passphrase barrier never opens by itself: repeat steps 3 to 5 after every
restart. For a start without an operator use a hardware strategy
(`barrier.strategy: tpm2` or `pkcs11`).

### Without REST

`config-default.yaml`, `config-grpc.yaml` and `config-mcp.yaml` open no REST
port. Unseal those with go-qrdb's CLI, `qrdb`, in step 4:

```bash
qrdb barrier unseal --passphrase "$XKMS_SO_PIN" \
  --transport unix --server /var/run/xkms/xkms.sock \
  --ca-file $D/metadata/unified-tls/cert.pem \
  --cert-file $D/admin-cert.pem --key-file $D/admin-key.pem
```

For gRPC use `--transport grpc --server localhost:9443`, for MCP
`--transport mcp --server https://localhost:9444/mcp`. `qrdb barrier status`
with the same flags and `ca-bundle.pem` as `--ca-file` shows `Sealed: false`
afterwards.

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

2. Initialize, once, into the data volume:

   ```bash
   read -rs XKMS_SO_PIN && export XKMS_SO_PIN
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

4. Copy the client files out of the container and unseal as in step 4 of the
   first start:

   ```bash
   D=$(mktemp -d) && mkdir "$D/metadata"
   docker cp xkms-server:/var/lib/xkms/admin-cert.pem "$D"
   docker cp xkms-server:/var/lib/xkms/admin-key.pem "$D"
   docker cp xkms-server:/var/lib/xkms/metadata/unified-tls "$D/metadata"
   ```

   Run the last command again after the unseal: `unified-tls/ca-bundle.pem`
   exists only then. The directory holds private keys: delete it when you are
   done.

The other images are `go-xkms-rest`, `go-xkms-grpc`, `go-xkms-quic` and
`go-xkms-mcp` (`make docker-build-rest` and so on). They hold the same daemon:
the configuration file decides what is opened.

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
  type: mtls  # mtls, jwt, adaptive, composite
  mtls: true

  # Role-based authorization for every transport.
  enable_rbac: true

  # public_key_file is required for the types jwt and adaptive.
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
    pin: credential://pkcs11-pin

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

## Secrets and Environment Variables

PINs, tokens and secret keys are references to a stored credential,
`credential://<name>`. A literal value is refused, in the file and in the
environment.

Every key can be set in the environment as `XKMS_<SECTION>_<KEY>`, the path of
the key joined by underscores, and the environment wins over the file. The file
itself is not expanded: `${NAME}` in it stays as it is.

```bash
XKMS_LOGGING_LEVEL=debug
XKMS_BACKENDS_AWSKMS_REGION=eu-west-1
XKMS_BACKENDS_AWSKMS_SECRET_KEY=credential://aws-secret-key
```

## Troubleshooting

| Message or answer | Cause |
|---|---|
| `503`, `"code":"SEALED"` | The node waits for the passphrase: step 4. |
| `failed to create socket directory` | The user cannot create the directory of `unix.socket_path`: step 1. |
| The TLS handshake is refused | The client sent no certificate, or one that no CA in `client_cas` and not the embedded CA issued. |
| The server certificate is not trusted | Trust `unified-tls/cert.pem` while the node is sealed and `unified-tls/ca-bundle.pem` after it. |
| The daemon exits and names a configuration fault | It checks the file at every start and prints each fault. There is no separate check command. |

## Additional Resources

- [Main Documentation](../../README.md)
- [Docker Guide](../../docs/deployment/docker.md)
- [Sealing and Barrier](../../docs/sealing-and-barrier/user.md)
- [Server Configuration (TLS)](../../docs/xkmsd-configuration/user.md)
- [Backend Configuration](../../docs/crypto-backends/user.md)
