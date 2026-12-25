# xKMS Daemon Configuration

This directory contains configuration files and examples for the xkms daemon (`xkmsd`).

## Files

- `xkmsd.yaml.example` - Longer commented example. It has no `barrier` or `ca` section, so `xkmsd` refuses it as it is; see the [key reference](../docs/configuration/api.md) for every section
- `xkmsd.yaml` - Minimal working configuration for development/testing
- `xkmsd.service` - Systemd service unit file
- `README.md` - This file

## Quick Start

### Development/Testing

1. Copy the minimal config:
   ```bash
   cp configs/xkmsd.yaml /tmp/xkmsd-dev.yaml
   ```

2. Provision the data directory once. `XKMS_SO_PIN` is a PIN you choose:
   ```bash
   export XKMS_SO_PIN='<your SO PIN>'
   ./bin/xkmsd init --config /tmp/xkmsd-dev.yaml
   ```

3. Start the daemon:
   ```bash
   ./bin/xkmsd -c /tmp/xkmsd-dev.yaml
   ```

4. Unseal it from another terminal, after every start (HTTP 204 is success):
   ```bash
   printf '{"secret":"%s"}' "$(printf '%s' "$XKMS_SO_PIN" | base64 -w0)" |
     curl -k -X POST -H 'Content-Type: application/json' --data-binary @- \
       https://127.0.0.1:8443/v1/barrier/unseal
   ```

### Production Installation

1. Create the xkms user and group:
   ```bash
   sudo useradd --system --no-create-home --shell /bin/false xkms
   ```

2. Create required directories:
   ```bash
   sudo mkdir -p /etc/xkms /var/lib/xkms /var/run/xkms
   sudo chown xkms:xkms /var/lib/xkms /var/run/xkms
   sudo chmod 750 /var/lib/xkms /var/run/xkms
   ```

3. Copy and customize the configuration:
   ```bash
   sudo cp configs/xkmsd.yaml /etc/xkms/xkmsd.yaml
   sudo chown xkms:xkms /etc/xkms/xkmsd.yaml
   sudo chmod 640 /etc/xkms/xkmsd.yaml
   sudo vi /etc/xkms/xkmsd.yaml  # Customize as needed
   ```

4. Install the binary:
   ```bash
   sudo cp bin/xkmsd /usr/bin/xkmsd
   sudo chown root:root /usr/bin/xkmsd
   sudo chmod 755 /usr/bin/xkmsd
   ```

5. Install and enable the systemd service. Before its first start, provision
   the node, and unseal it after each start, as in
   [First-Time Setup](../deploy/README.md#first-time-setup):
   ```bash
   sudo cp configs/xkmsd.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable xkmsd
   sudo systemctl start xkmsd
   ```

6. Check the service status:
   ```bash
   sudo systemctl status xkmsd
   sudo journalctl -u xkmsd -f
   ```

## Command Line Options

```
xkmsd [OPTIONS]

Options:
  -c, --config PATH        Path to configuration file (default: /etc/xkms/xkmsd.yaml)
  --host HOST              Bind host for every network listener (server.host);
                           wins over XKMS_SERVER_HOST and the file, "" binds all interfaces
  --rest-http3=BOOL        Serve HTTP/3 on the REST port (rest.http3, default true);
                           false makes it TCP only, wins over XKMS_REST_HTTP3 and the file
  -d, --daemon             Run as daemon (deprecated - use systemd instead)
  --pid-file PATH          Write PID to file
  --version                Show version information
```

## Environment Variables

Precedence is flags > environment > file > defaults
([docs/xkmsd-configuration/](../docs/xkmsd-configuration/)). Every key in the
file resolves from `XKMS_<SECTION>_<KEY>` — the key's path joined by
underscores and uppercased, e.g. `server.host` → `XKMS_SERVER_HOST`,
`server.rest_port` → `XKMS_SERVER_REST_PORT`. This is the only name any key
resolves under; there is no alias or legacy-name ladder. A variable that is
present but empty is a value: `XKMS_SERVER_HOST=` binds every interface even
when the file pins a host.

### Server Configuration
- `XKMS_CONFIG` - Configuration file path; when set, it replaces the `--config` value
- `XKMS_SERVER_HOST` - Server host address
- `XKMS_SERVER_REST_PORT` - REST API port
- `XKMS_SERVER_GRPC_PORT` - gRPC server port
- `XKMS_SERVER_QUIC_PORT` - Checked when `protocols.quic` is on, but not used: HTTP/3 is served on the REST port
- `XKMS_SERVER_MCP_PORT` - MCP server port
- `XKMS_REST_HTTP3` - HTTP/3 on the REST port (`true`/`false`, default `true`); `false` binds no UDP socket and sends no `Alt-Svc`

### Unix Socket Configuration
- `XKMS_UNIX_SOCKET_PATH` - Unix socket file path (the socket is gRPC over TLS)

### Logging Configuration
- `XKMS_LOGGING_LEVEL` - Log level (debug, info, warn, error, fatal)
- `XKMS_LOGGING_FORMAT` - Log format (json, text, console)

### Storage Configuration
- `XKMS_DATASTORE_PATH` - Data storage directory

### RNG Configuration
- `XKMS_RNG_MODE` - RNG mode (auto, software, tpm2, pkcs11)
- `XKMS_RNG_FALLBACK_MODE` - RNG fallback mode

## Signal Handling

The daemon responds to the following signals:

- `SIGTERM` / `SIGINT` - Graceful shutdown
- `SIGHUP` - Reload configuration (logging and authentication only)

### Reloading Configuration

To reload the configuration without restarting:

```bash
sudo systemctl reload xkmsd
# or
sudo kill -HUP $(cat /var/run/xkmsd.pid)
```

**Note:** Only the `logging` and `auth` sections are reloaded. Changes to protocols, backends, or network settings require a full restart:

```bash
sudo systemctl restart xkmsd
```

## Configuration Options

### Protocols

Enable/disable different communication protocols:

- `unix` - Unix domain socket (recommended for local access)
- `rest` - REST API over HTTPS (`xkmsd` refuses to serve without TLS)
- `grpc` - gRPC over TCP
- `quic` - HTTP/3, on the REST port
- `mcp` - Model Context Protocol (JSON-RPC)

### Unix Socket Protocol

The Unix socket serves gRPC over TLS.

### Backends

Supported key storage backends:

- `software` - Software-based PKCS#8 keys (default)
- `pkcs8` - Explicit PKCS#8 backend
- `tpm2` - TPM 2.0 hardware
- `pkcs11` - PKCS#11 HSMs (YubiKey, SoftHSM, etc.)
- `awskms` - AWS Key Management Service
- `gcpkms` - Google Cloud KMS
- `azurekv` - Azure Key Vault
- `vault` - HashiCorp Vault

### Security Features

- **TLS/mTLS** - Mutual TLS authentication
- **Rate Limiting** - Login attempts and ACME requests; the `ratelimit` section has no effect
- **Authentication** - JWT, mTLS, or a composite of them
- **Audit Logging** - To a file when `auth.audit.enabled` and `auth.audit.path` are set, otherwise the last 1024 records in memory
- **Health Checks** - Kubernetes-compatible health endpoints

## Troubleshooting

### Check service status
```bash
sudo systemctl status xkmsd
```

### View logs
```bash
sudo journalctl -u xkmsd -f
```

### Test connectivity
```bash
# REST API, when protocols.rest is on. -k accepts a development root.
curl -k https://localhost:8443/health
```

### Validate configuration
There is no separate check command. `xkmsd` checks the whole configuration when
it starts, and its log names each setting it refuses.

### Permission issues

If you encounter permission errors:

```bash
# Check directory permissions
ls -la /var/lib/xkms /var/run/xkms

# Check socket permissions
ls -la /var/run/xkms/xkms.sock

# Verify user can access socket
sudo -u xkms stat /var/run/xkms/xkms.sock
```

## Security Considerations

1. **File Permissions** - Ensure proper permissions on config files and data directories
2. **Unix Socket** - The socket should be readable/writable by the xkms group only
3. **TLS Certificates** - Use proper TLS certificates for network protocols
4. **Authentication** - `xkmsd` does not start with authentication off; choose `jwt`, `mtls` or `composite`
5. **Rate Limiting** - Limit general request rates in front of `xkmsd`; it limits only logins and ACME
6. **Systemd Hardening** - The provided service file includes security hardening options

## See Also

- Main project README: `/README.md`
- Example configuration: `xkmsd.yaml.example`
- API documentation: `/docs/`
