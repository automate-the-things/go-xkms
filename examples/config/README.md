# Configuration Examples

This directory contains example configuration files for different go-xkms server deployments.

## Available Configurations

| File | Description | Protocols |
|------|-------------|-----------|
| config-default.yaml | Local use through the Unix socket | Unix socket |
| config-server.yaml | Unified server | Unix socket, REST, gRPC, QUIC, MCP |
| config-rest.yaml | REST-only server | REST |
| config-grpc.yaml | gRPC-only server | gRPC |
| config-quic.yaml | QUIC-only server | QUIC |
| config-mcp.yaml | MCP-only server | MCP |

## Usage

### With Docker

1. Copy the desired config to `configs/config.yaml`:
   ```bash
   cp examples/config/config-server.yaml configs/config.yaml
   ```

2. Update paths and credentials in the config file, and add the `barrier` and
   `ca` sections: these files have neither, and `xkmsd` refuses to start
   without them. See the
   [Docker quick start](../../docs/deployment/user.md#2-create-a-minimal-config)
   for both sections, provisioning and unseal

3. Build the image and run the container:
   ```bash
   make docker-build-server
   docker run -d \
     -v "$PWD/configs:/etc/xkms:ro" \
     -p 8443:8443 \
     go-xkms-server:latest
   ```

### With Docker Compose

1. Copy the config to the name the image reads, `/etc/xkms/config.yaml`:
   ```bash
   cp examples/config/config-server.yaml configs/config.yaml
   ```

2. Start services from the repository root (the Makefile has no target for
   the production compose file):
   ```bash
   docker compose -f docker-compose.production.yml up -d
   ```

## Configuration Sections

### Server

Defines host and port bindings:

```yaml
server:
  host: 0.0.0.0  # Listen on all interfaces
  rest_port: 8443
  grpc_port: 9443
  quic_port: 8444  # Checked, but not used: HTTP/3 is served on rest_port
  mcp_port: 9444
```

### Protocols

Enable/disable specific protocols:

```yaml
protocols:
  rest: true
  grpc: true
  quic: false  # Disable QUIC
  mcp: false   # Disable MCP
```

### TLS

Configure TLS/mTLS settings:

```yaml
tls:
  enabled: true
  cert_file: /etc/xkms/server.crt
  key_file: /etc/xkms/server.key
  client_auth: require_and_verify  # Enforce mTLS
```

The API listener accepts TLS 1.3 only; `min_version` does not change that.

### Authentication

Configure authentication method:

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

### Backends

Configure key storage backends:

```yaml
default_backend: pkcs8  # Default backend for operations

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
    token: xkms-token
    pin: credential://pkcs11-user-pin

  awskms:
    enabled: true
    region: us-east-1

  gcpkms:
    enabled: true
    project_id: my-project

  azurekv:
    enabled: true
    vault_url: https://my-vault.vault.azure.net/

  vault:
    enabled: true
    address: https://vault.example.com:8200
```

## Secrets

The fields `pin`, `secret_key`, `client_secret` and `token` (Vault) of the
backends do not take the secret itself. They take a reference to a credential
that the server holds, `credential://<name>`:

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

An environment variable overrides a key of the file. Its name is `XKMS_` and
the path of the key in capitals, with `_` between the parts. The file itself
does not expand `${VAR}`.

```bash
docker run -d \
  -v "$PWD/configs:/etc/xkms:ro" \
  -e XKMS_LOGGING_LEVEL=debug \
  go-xkms-server:latest
```

## Security Recommendations

1. **Always use TLS in production**:
   ```yaml
   tls:
     enabled: true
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

4. **Limit request rates in front of the server**: `xkmsd` limits login
   attempts and ACME requests only. The `ratelimit` section has no effect.

5. **Mount configs as read-only**:
   ```bash
   -v "$PWD/configs:/etc/xkms:ro"
   ```

## Troubleshooting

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

Verify certificate paths and permissions:
```bash
ls -la configs/*.crt configs/*.key
```

## Additional Resources

- [Main Documentation](../../README.md)
- [Docker Guide](../../docs/deployment/engineering.md)
- [Server Configuration (TLS)](../../docs/xkmsd-configuration/user.md)
- [Backend Configuration](../../docs/crypto-backends/user.md)
