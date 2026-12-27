# xKMS Daemon Configuration

This directory contains configuration files and examples for the xkms daemon (`xkmsd`).

## Files

- `xkmsd.yaml.example` - Comprehensive example configuration with all available options
- `xkmsd.yaml` - Minimal working configuration for development/testing
- `xkmsd.service` - Systemd service unit file
- `README.md` - This file

## Quick Start

### Development/Testing

1. Copy the minimal config:
   ```bash
   cp configs/xkmsd.yaml /tmp/xkmsd-dev.yaml
   ```

2. Start the daemon:
   ```bash
   ./bin/xkmsd -c /tmp/xkmsd-dev.yaml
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
   sudo cp configs/xkmsd.yaml.example /etc/xkms/xkmsd.yaml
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

5. Install and enable the systemd service:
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
- `XKMS_CONFIG` - Configuration file path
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
- `XKMS_STORAGE_PATH` - Data storage directory

### RNG Configuration
- `XKMS_RNG_MODE` - RNG mode (auto, software, tpm2, pkcs11)
- `XKMS_RNG_FALLBACK_MODE` - RNG fallback mode

## Signal Handling

The daemon responds to the following signals:

- `SIGTERM` / `SIGINT` - Graceful shutdown
- `SIGHUP` - Reload configuration (currently supports logging config only)

### Reloading Configuration

To reload the configuration without restarting:

```bash
sudo systemctl reload xkmsd
# or
sudo kill -HUP $(cat /var/run/xkmsd.pid)
```

**Note:** Currently only logging configuration can be reloaded. Changes to protocols, backends, or network settings require a full restart:

```bash
sudo systemctl restart xkmsd
```

## Configuration Options

### Protocols

Enable/disable different communication protocols:

- `unix` - Unix domain socket (recommended for local access)
- `rest` - REST API over HTTPS, with HTTP/3 on the same port
- `grpc` - gRPC over TCP
- `quic` - opens no listener; HTTP/3 comes with `rest` (`rest.http3`)
- `mcp` - Model Context Protocol (JSON-RPC)

### Unix Socket Protocol

The Unix socket can use either:
- `grpc` - gRPC protocol (default, more efficient)
- `http` - HTTP protocol (for REST-like access)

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
- **Authentication** - API key, JWT, or mTLS auth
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
# Unix socket (gRPC)
grpcurl -unix /var/run/xkms/xkms.sock list

# REST API
curl http://localhost:8443/health
```

### Validate configuration
```bash
xkmsd --config /etc/xkms/xkmsd.yaml --version
```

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
4. **Authentication** - Enable authentication for network-exposed protocols
5. **Rate Limiting** - Enable rate limiting to prevent abuse
6. **Systemd Hardening** - The provided service file includes security hardening options

## See Also

- Main project README: `/README.md`
- Example configuration: `xkmsd.yaml.example`
- API documentation: `/docs/`
