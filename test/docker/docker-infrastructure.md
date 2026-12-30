# Docker Infrastructure Summary

Complete Docker infrastructure for SWTPM and SoftHSM testing environments.

## Overview

This infrastructure provides production-ready containerized testing environments for:
- **TPM 2.0 operations** via SWTPM simulator
- **PKCS#11 operations** via SoftHSM library
- **Integration testing** with real services

## Architecture

```
┌────────────────────────────────────────────────────────────────┐
│                       Docker Infrastructure                    │
├────────────────────────────────────────────────────────────────┤
│                                                                │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │    SWTPM     │  │   SoftHSM    │  │  Integration Tests   │  │
│  │  Container   │  │  Container   │  │     Container        │  │
│  ├──────────────┤  ├──────────────┤  ├──────────────────────┤  │
│  │ Alpine 3.24  │  │ Alpine 3.24  │  │   Go Environment     │  │
│  │              │  │              │  │                      │  │
│  │ Port: 2321   │  │ Library:     │  │ Depends on:          │  │
│  │       2322   │  │ libsofthsm2  │  │  - swtpm (healthy)   │  │
│  │              │  │              │  │  - softhsm (healthy) │  │
│  │ User: tpm    │  │ User: softhsm│  │                      │  │
│  │ UID:  1000   │  │ UID:  1000   │  │ Env:                 │  │
│  └──────┬───────┘  └──────┬───────┘  │  TPM_DEVICE_PATH     │  │
│         │                 │          │  PKCS11_LIBRARY      │  │
│         │                 │          └──────────┬───────────┘  │
│         │                 │                     │              │
│  ┌──────▼─────────────────▼─────────────────────▼───────────┐  │
│  │              Docker Bridge Network                       │  │
│  │              (xkms-test)                                 │  │
│  └──────────────────────────────────────────────────────────┘  │
│                                                                │
│  ┌──────────────┐  ┌──────────────┐                            │
│  │ swtpm-data   │  │ softhsm-     │                            │
│  │ (volume)     │  │ tokens       │                            │
│  │              │  │ (volume)     │                            │
│  └──────────────┘  └──────────────┘                            │
│                                                                │
└────────────────────────────────────────────────────────────────┘
```

## Components

### 1. SWTPM Service (`test/docker/swtpm/`)

**Purpose**: Software TPM 2.0 simulator for testing TPM operations

**Specifications**:
- Base: Alpine 3.24
- Build: Multi-stage (builder + runtime)
- Ports: 2321 (commands), 2322 (control) in the container; Docker picks a free host port for each
- User: tpm:tpm (UID/GID 1000)
- Volume: `/var/lib/swtpm/tpmstate`

**Components**:
- libtpms: commit `b4d81572c15b504a4e60b4b46c91d3ec0a92c79e`
- SWTPM: commit `665486b8179fef6eba845e8437acd2da6ae2634e`

**Health Check**:
- Command: `nc -z localhost 2321`
- Interval: 5s
- Timeout: 3s
- Retries: 5

### 2. SoftHSM Service (`test/docker/softhsm/`)

**Purpose**: Software PKCS#11 implementation for testing HSM operations

**Specifications**:
- Base: Alpine 3.24
- Build: Multi-stage (builder + runtime)
- Version: SoftHSM v2.7.0
- User: softhsm:softhsm (UID/GID 1000)
- Volume: `/tokens`

**Configuration**:
- Location: `/home/softhsm/softhsm2.conf`
- Token directory: `/tokens`
- Backend: file
- Log level: INFO

**Health Check**:
- Command: `softhsm2-util --show-slots`
- Interval: 10s
- Timeout: 3s
- Retries: 3

### 3. Integration Test Service

**Purpose**: Run integration tests against SWTPM and SoftHSM services

**Specifications**:
- Base: the root `Dockerfile` (Go toolchain, SoftHSM library)
- User: testuser (UID 1000)
- Depends on: SWTPM (healthy), SoftHSM (healthy)
- Volumes: Source code, tokens, TPM state
- Environment: Full TPM and PKCS#11 configuration

**Environment Variables**:
```bash
# TPM Configuration
TPM_DEVICE_PATH=tcp://swtpm:2321
TPM_USE_SIMULATOR=true
TPM_SIM_HOST=swtpm
TPM_SIM_PORT=2321
TPM2TOOLS_TCTI=mssim:host=swtpm,port=2321

# PKCS#11 Configuration
PKCS11_LIBRARY=/usr/local/lib/softhsm/libsofthsm2.so
PKCS11_TOKEN=test-token
SOFTHSM2_CONF=/etc/softhsm/softhsm2.conf
```

## Files

```
test/docker/
├── swtpm/
│   └── Dockerfile              # SWTPM multi-stage build
├── softhsm/
│   ├── Dockerfile              # SoftHSM multi-stage build
│   └── softhsm2.conf           # SoftHSM configuration
├── docker-compose.test.yml     # Test-specific configuration
├── test-infrastructure.sh      # Infrastructure validation script
├── README.md                   # Full documentation
├── quickstart.md               # Quick start guide
└── docker-infrastructure.md    # This file
```

## Usage

### Quick Commands

```bash
# Build all images
make compose-build

# Start services
make compose-up

# Run integration tests
make compose-integration

# Development shell
make compose-dev

# Stop services
make compose-down

# Remove containers, networks and volumes (images stay)
make compose-clean
```

### Manual Docker Compose

The make targets use the project name `go-xkms-local-root`. Plain
`docker compose` takes the project name from the folder. Add
`-p go-xkms-local-root` to reach a stack that make started.

```bash
# Build specific service
docker compose build swtpm
docker compose build softhsm

# Start services
docker compose up -d

# View logs
docker compose logs -f swtpm
docker compose logs -f softhsm

# Check status
docker compose ps

# Run the integration tests
docker compose run --rm integration-test

# Stop and clean
docker compose down -v
```

## Performance

- The first build compiles libtpms, SWTPM and SoftHSM from source. Later builds use the layer cache.
- The SWTPM and SoftHSM images hold only the runtime stage. The integration test image holds the Go toolchain and the source.
- Health checks run every 5 seconds for SWTPM and every 10 seconds for SoftHSM.

## Security

### Non-Root Users

All services run as non-root:
- SWTPM: `tpm:tpm` (UID 1000)
- SoftHSM: `softhsm:softhsm` (UID 1000)
- Test and development containers: `testuser` (UID 1000)

### Minimal Attack Surface

- Alpine Linux base (minimal)
- Multi-stage builds (no build tools in runtime)
- Only necessary runtime dependencies

### Network Isolation

- Dedicated bridge network
- No host network access
- Only the two SWTPM ports are published, on free host ports

## Testing

### Validation Script

`test/docker/test-infrastructure.sh` does not run through on this commit: it stops
at its first test, and it looks for the Dockerfiles in `docker/`, not in
`test/docker/`. Use the manual tests below. The script has tests for:
- Docker installation
- Image builds
- Service startup
- Health checks
- Port accessibility
- Volume creation
- Network configuration
- Log output

### Manual Testing

```bash
# Test SWTPM connectivity
docker compose exec swtpm nc -zv localhost 2321

# Show the host port that reaches port 2321 in the container
docker compose port swtpm 2321

# Test SoftHSM library
docker compose exec softhsm ls -la /usr/local/lib/softhsm/

# Test from integration container
docker compose run --rm dev -c "timeout 3 bash -c '</dev/tcp/swtpm/2321' && echo ok"
```

## CI/CD Integration

### Makefile Targets

All Docker operations available via Makefile:

```bash
make compose-build              # Build all images
make compose-build-swtpm        # Build SWTPM only
make compose-build-softhsm      # Build SoftHSM only
make compose-up                 # Start every service of docker-compose.yml
make compose-down               # Stop services and remove volumes
make compose-test               # Run unit tests
make compose-integration        # Run integration tests
make compose-test-integration   # Start both compose files (see below)
make compose-dev                # Development shell
make compose-logs               # View all logs
make compose-logs-swtpm         # View SWTPM logs
make compose-logs-softhsm       # View SoftHSM logs
make compose-ps                 # Show service status
make compose-clean              # Remove containers, networks and volumes
```

`make compose-test-integration` adds `docker-compose.test.yml`. Its
`integration-test` service runs `make integration-test`, which needs Docker, and
the test image has none. Use `make compose-integration` to run the tests.

### GitHub Actions Example

```yaml
name: Integration Tests

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build Docker images
        run: make compose-build

      - name: Run integration tests
        run: make compose-integration
```

## Troubleshooting

### Common Issues

1. **No answer on host port 2321**: Docker picks the host port
   - Solution: Ask for it with `docker compose port swtpm 2321`

2. **Build failures**: Network issues during git clone
   - Solution: Check internet connection, try `--no-cache`

3. **Health checks failing**: Services not ready
   - Solution: Wait longer, check logs

4. **Volume permission issues**: Cannot write to volumes
   - Solution: Services run as UID 1000, ensure proper permissions

### Debug Commands

```bash
# Check Docker system
docker system info
docker system df

# Inspect containers
docker inspect "$(docker compose ps -q swtpm)"
docker inspect "$(docker compose ps -q softhsm)"

# View detailed logs
docker compose logs --tail=100 swtpm
docker compose logs --tail=100 softhsm

# Execute commands in containers
docker compose exec swtpm /bin/sh
docker compose exec softhsm /bin/sh

# Check volumes (the prefix is the project name; with make it is go-xkms-local-root)
docker volume inspect go-xkms_swtpm-data
docker volume inspect go-xkms_softhsm-tokens
```

## Best Practices

1. **Use health checks**: Always wait for services to be healthy
2. **Use named volumes**: Persist data across restarts
3. **Use multi-stage builds**: Keep images minimal
4. **Run as non-root**: Follow least privilege principle
5. **Clean up regularly**: Remove unused volumes and images
6. **Version control**: Pin specific commits/versions
7. **Test infrastructure**: Run the manual tests above after a change

## Maintenance

### Updates

To update to newer versions:

1. Edit `test/docker/swtpm/Dockerfile` - update commit hash
2. Edit `scripts/build-softhsm.sh` - update `SOFTHSM_VERSION` and `SOFTHSM_SHA256`
3. Rebuild: `docker compose -p go-xkms-local-root build --no-cache`
4. Test: `make compose-integration`
5. Commit changes

### Monitoring

```bash
# Monitor resource usage
docker stats $(docker compose ps -q swtpm softhsm)

# View service health
watch -n 1 'docker compose ps'

# Tail logs in real-time
docker compose logs -f --tail=100
```

## References

- [SWTPM Documentation](https://github.com/stefanberger/swtpm)
- [libtpms Documentation](https://github.com/stefanberger/libtpms)
- [SoftHSM Documentation](https://github.com/softhsm/SoftHSMv2)
- [Docker Compose Documentation](https://docs.docker.com/compose/)
- [Alpine Linux Documentation](https://alpinelinux.org/about/)

## Support

For issues:
1. Check `test/docker/quickstart.md` for common problems
2. Check the service status: `make compose-ps`
3. Review logs: `make compose-logs`
4. Create GitHub issue with full logs and environment details
