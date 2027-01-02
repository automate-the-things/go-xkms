# xKMS Daemon Configuration

This directory contains configuration files and examples for the xkms daemon (`xkmsd`).

## Files

- `xkmsd.yaml` - Default xkmsd configuration. It keeps its data in `xkms-data/` under the working directory
- `xkmsd.yaml.example` - Commented reference of the options, and a working configuration: a passphrase barrier, an embedded CA, and the Unix socket as the only listener. Run `xkmsd init` with it once and unseal the server after every start; [Without REST](../examples/config/README.md#without-rest) has the commands. Its datastore is `/var/lib/xkms`, so the certificates of the daemon are in `/var/lib/xkms/unified-tls`
- `xkmsd-dev.yaml` - Development configuration with debug logging
- `xkmsd-local.yaml` - Local development without Docker, with its data in `/tmp/xkms-local`
- `xkmsd-integration.yaml` - Configuration for the integration tests
- `quicbaasd-integration.yaml` - quicbaasd fixture for `make integration-test-logins-quicbaas`
- `xkms-client.yaml` - Example configuration for the `xkmsctl` client
- `xkmsd.service` - Systemd service unit file
- `install.sh` - Installation script
- `CHANGES.md` - Notes on the configuration and signal handling of the daemon
- `README.md` - This file

## Quick Start

### Development/Testing

1. Build the binaries and copy the default config:
   ```bash
   make build-server build-cli
   cp configs/xkmsd.yaml /tmp/xkmsd-dev.yaml
   ```

2. Set `protocols.rest: true` in `/tmp/xkmsd-dev.yaml`. The server is unsealed
   over the REST port, and the default file leaves REST off.

3. Initialize the deployment. The Security Officer PIN is also the passphrase
   that unseals the server:
   ```bash
   build/bin/xkmsd init --config /tmp/xkmsd-dev.yaml --so-pin "$SO_PIN" --hostname localhost
   ```

4. Start the daemon from the same directory:
   ```bash
   build/bin/xkmsd -c /tmp/xkmsd-dev.yaml
   ```

5. The server starts sealed. Unseal it from a second terminal, after every start:
   ```bash
   curl -fsS -w '%{http_code}\n' --cacert xkms-data/storage/unified-tls/cert.pem \
     -X POST https://localhost:8443/v1/barrier/unseal \
     -H "Content-Type: application/json" \
     -d "{\"secret\": \"$(printf '%s' "$SO_PIN" | base64 -w0)\"}"
   ```

6. List the keys as the administrator that `xkmsd init` created:
   ```bash
   build/bin/xkmsctl --server "$PWD/xkms-data/xkms.sock" \
     --tls-cert xkms-data/storage/admin-cert.pem \
     --tls-key xkms-data/storage/admin-key.pem \
     --tls-ca xkms-data/storage/unified-tls/ca-bundle.pem \
     key list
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
   Set `protocols.rest: true`, because the server is unsealed over the REST port.

4. Install the binary:
   ```bash
   sudo cp build/bin/xkmsd /usr/bin/xkmsd
   sudo chown root:root /usr/bin/xkmsd
   sudo chmod 755 /usr/bin/xkmsd
   ```

5. Initialize the deployment as the `xkms` user, in the directory the service
   runs in:
   ```bash
   sudo -u xkms sh -c 'cd /var/lib/xkms && exec xkmsd init \
     --config /etc/xkms/xkmsd.yaml --so-pin "$1" --hostname localhost' sh "$SO_PIN"
   ```

6. Install and enable the systemd service:
   ```bash
   sudo cp configs/xkmsd.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable xkmsd
   sudo systemctl start xkmsd
   ```

7. Unseal the server, as soon as the sealed node answers. Do this after every
   start; the answer is `204`:
   ```bash
   for _ in $(seq 60); do
     sudo curl -fsS -o /dev/null --max-time 2 \
       --cacert /var/lib/xkms/xkms-data/storage/unified-tls/cert.pem \
       https://localhost:8443/v1/barrier/status && break
     sleep 1
   done
   sudo curl -fsS -w '%{http_code}\n' --cacert /var/lib/xkms/xkms-data/storage/unified-tls/cert.pem \
     -X POST https://localhost:8443/v1/barrier/unseal \
     -H "Content-Type: application/json" \
     -d "{\"secret\": \"$(printf '%s' "$SO_PIN" | base64 -w0)\"}"
   ```

8. Check the service status:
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

For configuration keys, precedence is flags > environment > file > defaults
([docs/xkmsd-configuration/](../docs/xkmsd-configuration/)). Every key in the
file resolves from `XKMS_<SECTION>_<KEY>` — the key's path joined by
underscores and uppercased, e.g. `server.host` → `XKMS_SERVER_HOST`,
`server.rest_port` → `XKMS_SERVER_REST_PORT`. This is the only name any key
resolves under; there is no alias or legacy-name ladder. A variable that is
present but empty is a value: `XKMS_SERVER_HOST=` binds every interface even
when the file pins a host.

### Server Configuration
- `XKMS_CONFIG` - Configuration file path. When set, it wins over `--config`. `xkmsd init` does not read it
- `XKMS_SERVER_HOST` - Server host address
- `XKMS_SERVER_REST_PORT` - REST API port
- `XKMS_SERVER_GRPC_PORT` - gRPC server port
- `XKMS_SERVER_QUIC_PORT` - checked when `protocols.quic` is true; no listener uses it, HTTP/3 is on the REST port
- `XKMS_SERVER_MCP_PORT` - MCP server port
- `XKMS_REST_HTTP3` - HTTP/3 on the REST port (`true`/`false`, default `true`); `false` binds no UDP socket and sends no `Alt-Svc`

### Unix Socket Configuration
- `XKMS_UNIX_SOCKET_PATH` - Unix socket file path (the socket is gRPC over TLS)

### Logging Configuration
- `XKMS_LOGGING_LEVEL` - Log level (debug, info, warn, error, fatal)
- `XKMS_LOGGING_FORMAT` - Log format (json, text, console)

### Storage Configuration
- `XKMS_DATASTORE_PATH` - Datastore directory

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
sudo kill -HUP $(pidof xkmsd)
```

**Note:** Only the logging and authentication configuration can be reloaded. Changes to protocols, backends, or network settings require a full restart:

```bash
sudo systemctl restart xkmsd
```

## Configuration Options

### Protocols

Enable/disable different communication protocols:

- `unix` - Unix domain socket (recommended for local access)
- `rest` - REST API over HTTPS, with HTTP/3 on the same port number unless `rest.http3` is `false`
- `grpc` - gRPC over TLS
- `quic` - opens no listener; HTTP/3 comes with `rest` (`rest.http3`)
- `mcp` - Model Context Protocol (JSON-RPC)

### Unix Socket Protocol

The Unix socket serves gRPC over TLS. Callers authenticate as they do on the
network ports. There is no option for another protocol.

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
- **Rate Limiting** - Request rate limiting per client
- **Authentication** - JWT or mTLS auth, or both (`composite`)
- **Audit Logging** - Structured JSON logging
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
# REST API (needs protocols.rest: true). It answers 503 while the server is sealed.
curl -k https://localhost:8443/health
```

### Check the configuration

`xkmsd` checks the configuration when it starts. If it refuses to start, the
error in the log names the setting. For an insecure configuration, the `gaps`
field lists each setting to turn on.
```bash
sudo journalctl -u xkmsd -e
```

### Permission issues

If you encounter permission errors (the paths are those of `configs/xkmsd.yaml`
under the systemd service):

```bash
# Check directory permissions
sudo ls -la /var/lib/xkms /var/lib/xkms/xkms-data

# Check socket permissions
sudo ls -la /var/lib/xkms/xkms-data/xkms.sock

# Verify user can access socket
sudo -u xkms stat /var/lib/xkms/xkms-data/xkms.sock
```

## Security Considerations

1. **File Permissions** - Ensure proper permissions on config files and data directories
2. **Unix Socket** - The socket should be readable/writable by the xkms group only
3. **TLS Certificates** - Use proper TLS certificates for network protocols
4. **Authentication** - Enable authentication for network-exposed protocols
5. **Rate Limiting** - Enable rate limiting to prevent abuse
6. **Systemd Hardening** - The provided service file includes security hardening options

## See Also

- Main project README: `/README.md`
- Example configuration: `xkmsd.yaml.example`
- API documentation: `/docs/`
