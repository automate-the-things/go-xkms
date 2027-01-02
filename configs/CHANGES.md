# xKMS Daemon Configuration Updates

## Summary

Updated the xkms daemon (`xkmsd`) to properly support daemon operation with comprehensive configuration file support, signal handling, and systemd integration.

## Changes Made

### 1. `cmd/xkmsd/main.go`

It has the following features:

- **Configuration flag support**:
  - `--config` / `-c` - Path to configuration file (default: `/etc/xkms/xkmsd.yaml`)
  - `--daemon` / `-d` - Run as daemon flag (for compatibility)
  - `--pid-file` - PID file path support
  - `--version` - Show version information

- **Environment variable support**:
  - `XKMS_CONFIG` - Configuration file path; when set, it wins over `--config`

- **Signal handling**:
  - `SIGTERM` / `SIGINT` - Graceful shutdown
  - `SIGHUP` - Configuration reload

- **PID file management**:
  - Creation and cleanup of the PID file when `--pid-file` is given
  - Directory creation if needed

- **Configuration reload**:
  - Runtime configuration reload on SIGHUP
  - Validation before applying new config
  - Error handling for failed reloads

### 2. `pkg/config`

- **Environment variable support** (`pkg/config/load.go`):
  - Every key resolves from `XKMS_<SECTION>_<KEY>`, for example
    `unix.socket_path` from `XKMS_UNIX_SOCKET_PATH`
  - There are no other names for a key

- **Validation**: the `Validate()` method checks the loaded configuration

### 3. `pkg/server/server.go`

- **Added mutex field** (`mu sync.RWMutex`):
  - Thread-safe configuration reloading
  - Protects server state during updates

### 4. `pkg/server/reload.go`

This file implements configuration reload:

- **`Reload(cfg *config.Config)` method**:
  - Safely reloads server configuration
  - Applies logging and authentication changes
  - Thread-safe with mutex locking
  - Validates configuration before applying

- **`reloadLogging(cfg *config.Config)` method**:
  - Updates logger instance with new configuration
  - Logs configuration changes

### 5. Created Configuration Files

#### `configs/xkmsd.yaml.example`
Commented reference of the options. `xkmsd` refuses to start with it as it is:
the barrier is off and it has no `ca` section. It has:
- Server options
- Detailed comments for each setting
- Protocol configurations
- Backend configurations
- TLS/mTLS settings
- Authentication options
- Rate limiting configuration
- RNG configuration
- Environment variable documentation

#### `configs/xkmsd.yaml`
Default configuration:
- `software` and `pkcs8` backends
- Unix socket enabled, every other protocol off
- Data in `xkms-data/` under the working directory
- Barrier, TLS, authentication and an embedded CA, which `xkmsd` requires

#### `configs/xkmsd.service`
Production-ready systemd service file with:
- Proper service configuration
- Security hardening (NoNewPrivileges, ProtectSystem, etc.)
- Resource limits
- Directory management (RuntimeDirectory, StateDirectory, etc.)
- Reload support via SIGHUP
- Auto-restart on failure
- Proper user/group isolation

#### `configs/README.md`
Complete documentation including:
- Quick start guide
- Production installation instructions
- Command-line options reference
- Environment variables reference
- Signal handling documentation
- Configuration reload instructions
- Troubleshooting guide
- Security considerations

#### `configs/install.sh`
Installation script that:
- Creates system user and group
- Creates required directories with proper permissions
- Installs binary to `/usr/bin/xkmsd`
- Installs configuration to `/etc/xkms/`
- Installs systemd service
- Provides post-installation instructions

## Features

### Signal Handling

- **SIGTERM / SIGINT**: Graceful shutdown
  - Stops all protocol servers
  - Closes all backends
  - Waits for in-flight requests
  - Clean resource cleanup

- **SIGHUP**: Configuration reload
  - Reloads configuration file
  - Validates new configuration
  - Applies changes without restart
  - Applies the logging and authentication configuration; everything else needs a restart

### Environment Variables

All configuration can be overridden via environment variables:

**Server:**
- `XKMS_SERVER_HOST`
- `XKMS_SERVER_REST_PORT`
- `XKMS_SERVER_GRPC_PORT`
- `XKMS_SERVER_MCP_PORT`

**Unix Socket:**
- `XKMS_UNIX_SOCKET_PATH`

**Logging:**
- `XKMS_LOGGING_LEVEL`
- `XKMS_LOGGING_FORMAT`

**Storage:**
- `XKMS_DATASTORE_PATH`

**RNG:**
- `XKMS_RNG_MODE`
- `XKMS_RNG_FALLBACK_MODE`

### Unix Socket Protocol

The Unix socket serves gRPC over TLS. No option selects another protocol.

### Production Deployment

The systemd service file includes:

**Security Hardening:**
- `NoNewPrivileges=true`
- `PrivateTmp=true`
- `ProtectSystem=strict`
- `ProtectHome=true`
- `ProtectKernelTunables=true`
- `ProtectControlGroups=true`
- `RestrictRealtime=true`
- `RestrictNamespaces=true`
- `RestrictSUIDSGID=true`
- `LockPersonality=true`
- System call filtering

**Resource Management:**
- File descriptor limits
- Process limits
- Automatic directory creation
- Proper file permissions

**Reliability:**
- Automatic restart on failure
- Graceful shutdown support

## Usage Examples

### Development

The daemon starts sealed. [README.md](README.md#developmenttesting) shows how to
unseal it.

```bash
# Build the binary
make build-server

# Initialize once, before the first start
build/bin/xkmsd init --config configs/xkmsd-dev.yaml --so-pin "$SO_PIN" --hostname localhost

# Run with development config
build/bin/xkmsd -c configs/xkmsd-dev.yaml

# Run with custom config and PID file
build/bin/xkmsd --config /tmp/my-config.yaml --pid-file /tmp/xkmsd.pid
```

### Production Installation

Follow [docs/deployment/single-node.md](../docs/deployment/single-node.md): it
installs one node from the files of a release, initializes it and starts the
service.

### Configuration Reload

```bash
# Edit configuration
sudo vi /etc/xkms/xkmsd.yaml

# Reload configuration
sudo systemctl reload xkmsd

# Or send SIGHUP directly
sudo kill -HUP $(pidof xkmsd)
```

## Testing

Build and test the daemon. `xkmsd init` must have run once with the same
configuration, as above:

```bash
# Build
make build-server

# Test version
build/bin/xkmsd --version

# Test with config
build/bin/xkmsd -c configs/xkmsd-dev.yaml

# Test in background with PID file
build/bin/xkmsd -c configs/xkmsd-dev.yaml --pid-file /tmp/xkmsd.pid &

# Reload configuration
kill -HUP $(cat /tmp/xkmsd.pid)

# Shutdown
kill -TERM $(cat /tmp/xkmsd.pid)
```

## Backward Compatibility

- `KEYSTORE_*` environment variables are not read
- `barrier.passphrase` and `acme.reuse_tls` were removed; a file that still sets one does not load

## Future Enhancements

Potential improvements for config reload (none of these exists):

1. **TLS Certificate Reload**
   - Hot reload of TLS certificates
   - No downtime for certificate updates

2. **Rate Limit Updates**
   - Dynamic rate limit adjustments
   - Per-client rate limit configuration

3. **Backend Configuration**
   - Add/remove backends at runtime
   - Update backend credentials

4. **Protocol Enable/Disable**
   - Start/stop protocol servers dynamically
   - Port changes without restart

## Files Modified

- `cmd/xkmsd/main.go` - Main daemon entry point
- `pkg/config/config.go`, `pkg/config/load.go` - Configuration loading and validation
- `pkg/server/server.go` - Server struct
- `pkg/server/reload.go` - Configuration reload implementation

## Files Created

- `configs/xkmsd.yaml.example` - Example configuration
- `configs/xkmsd.yaml` - Default configuration
- `configs/xkmsd.service` - Systemd service file
- `configs/README.md` - Configuration documentation
- `configs/install.sh` - Installation script
- `configs/CHANGES.md` - This file
