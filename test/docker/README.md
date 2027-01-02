# Docker Infrastructure

Complete Docker infrastructure for SWTPM and SoftHSM testing environments.

## Overview

This directory contains Docker configurations for:
- **SWTPM**: Software TPM 2.0 simulator for testing TPM-based key operations
- **SoftHSM**: Software PKCS#11 implementation for testing HSM-based key operations

## Architecture

### SWTPM Service
- **Base Image**: Alpine 3.24
- **Build Type**: Multi-stage (builder + runtime)
- **Ports**: 2321 (TPM commands), 2322 (TPM control) in the container; Docker picks a free host port for each
- **Components**:
  - libtpms (commit: b4d81572c15b504a4e60b4b46c91d3ec0a92c79e)
  - SWTPM (commit: 665486b8179fef6eba845e8437acd2da6ae2634e)
- **Security**: Runs as non-root user (tpm:tpm, UID/GID 1000)

### SoftHSM Service
- **Base Image**: Alpine 3.24
- **Build Type**: Multi-stage (builder + runtime)
- **Version**: SoftHSM v2.7.0 (pinned in `scripts/build-softhsm.sh`)
- **Token Storage**: /tokens (persistent volume)
- **Security**: Runs as non-root user (softhsm:softhsm, UID/GID 1000)

## Usage

Run these commands from the repository root. The make targets (`make compose-up`,
`make compose-integration`) use the same `docker-compose.yml` under the project
name `go-xkms-local-root`. Plain `docker compose` takes the project name from the
folder, so it does not see a stack that make started. Add
`-p go-xkms-local-root` to reach that one.

### Build All Services

```bash
docker compose build
```

### Build Individual Services

```bash
# Build SWTPM only
docker compose build swtpm

# Build SoftHSM only
docker compose build softhsm
```

### Start Services

```bash
# Start all services
docker compose up -d

# Start specific services
docker compose up -d swtpm softhsm

# View logs
docker compose logs -f swtpm
docker compose logs -f softhsm
```

### Run Integration Tests

```bash
# Using main docker-compose.yml
docker compose run --rm integration-test

# Using test configuration
docker compose -f docker-compose.yml -f test/docker/docker-compose.test.yml up --exit-code-from integration-test integration-test

# Run specific test
docker compose run --rm integration-test go test -v -tags=integration -run TestGenerateKey_CommonRSA ./test/integration/pkcs8/...
```

`test/docker/docker-compose.test.yml` overrides the health check timing and adds a
`test-runner` service, which runs `make test`. It leaves the command of
`integration-test` as `docker-compose.yml` sets it:

```bash
go test -v -count=1 -tags=integration,pkcs11,codec_cbor,codec_json,codec_msgpack,gms_pure_go \
  ./test/integration/pkcs8 ./test/integration/crypto ./test/integration/pkcs11
```

These suites need no more than the TPM simulator and SoftHSM. The other suites
under `test/integration` need services this stack does not have. Run them with
their own make targets (`make integration-test-<feature>`). The test configuration
command above starts `integration-test` with the `swtpm` and `softhsm` services it
depends on, and exits with the status of `integration-test`.

### Development Shell

```bash
# Start interactive development shell with swtpm and softhsm
docker compose run --rm dev

# Inside the container, you have access to:
# - SWTPM at tcp://swtpm:2321
# - SoftHSM library at /usr/lib/softhsm/libsofthsm2.so
```

### Stop Services

```bash
# Stop all services
docker compose down

# Stop and remove volumes
docker compose down -v
```

## Service Configuration

### TPM Environment Variables

Set on the `integration-test` service:

- `SWTPM_HOST`: swtpm (the `crypto` suite connects to port 2321)

Set on the `dev` service:

- `TPM_DEVICE_PATH`: tcp://swtpm:2321
- `TPM_USE_SIMULATOR`: true
- `TPM_SIM_HOST`: swtpm
- `TPM_SIM_PORT`: 2321
- `TPM2TOOLS_TCTI`: mssim:host=swtpm,port=2321

### SoftHSM Environment Variables

Set on the `softhsm` service:

- `SOFTHSM2_CONF`: /home/softhsm/softhsm2.conf
- `PKCS11_LIBRARY`: /usr/local/lib/softhsm/libsofthsm2.so

Set on the `integration-test` and `dev` services:

- `SOFTHSM2_CONF`: /etc/softhsm/softhsm2.conf
- `PKCS11_LIBRARY`: /usr/lib/softhsm/libsofthsm2.so

## Volume Management

### Named Volumes

- `swtpm-data`: Persistent TPM state
- `softhsm-tokens`: Persistent PKCS#11 tokens
- `go-build-cache`: Go build cache (test configuration only)
- `go-mod-cache`: Go module cache (test configuration only)

### Inspect Volumes

```bash
# List volumes
docker volume ls

# Inspect volume (the prefix is the project name; with make it is go-xkms-local-root)
docker volume inspect go-xkms_swtpm-data
docker volume inspect go-xkms_softhsm-tokens

# Remove volumes
docker volume rm go-xkms_swtpm-data go-xkms_softhsm-tokens
```

## Health Checks

### SWTPM Health Check
- **Command**: `nc -z localhost 2321`
- **Interval**: 5s
- **Timeout**: 3s
- **Retries**: 5

### SoftHSM Health Check
- **Command**: `softhsm2-util --show-slots`
- **Interval**: 10s
- **Timeout**: 3s
- **Retries**: 3

### Check Service Health

```bash
# Check all services
docker compose ps

# Check specific service
docker inspect "$(docker compose ps -q swtpm)" --format='{{.State.Health.Status}}'
docker inspect "$(docker compose ps -q softhsm)" --format='{{.State.Health.Status}}'
```

## Troubleshooting

### SWTPM Connection Issues

```bash
# Test SWTPM connectivity
docker compose exec swtpm nc -zv localhost 2321

# View SWTPM logs
docker compose logs swtpm

# Show the host port that reaches port 2321 in the container
docker compose port swtpm 2321
```

### SoftHSM Library Issues

```bash
# Verify library exists
docker compose exec softhsm ls -la /usr/local/lib/softhsm/

# Check configuration
docker compose exec softhsm cat /home/softhsm/softhsm2.conf

# List tokens
docker compose exec softhsm softhsm2-util --show-slots
```

### Service Not Starting

```bash
# Check container logs
docker compose logs --tail=50 swtpm
docker compose logs --tail=50 softhsm

# Check container status
docker compose ps -a

# Rebuild from scratch
docker compose down -v
docker compose build --no-cache
docker compose up -d
```

### Host Ports

`docker-compose.yml` publishes 2321 and 2322 on free host ports that Docker
picks, so two stacks do not collide. Ask Compose for the current ones:

```bash
docker compose port swtpm 2321
docker compose port swtpm 2322
```

## Performance Optimization

### Image Size Optimization
- Multi-stage builds keep the build tools out of the SWTPM and SoftHSM images
- Only runtime dependencies included in final image

### Build Cache Optimization
- Layer ordering optimizes cache hits
- Dependencies installed before source code
- The `test-runner` service of the test configuration has Go build/module caches

### Network Performance
- Bridge network for container-to-container communication
- No unnecessary port exposures
- Health checks ensure services are ready before tests run

## Security Considerations

### Non-Root Users
All services run as non-root users:
- SWTPM: tpm (UID 1000)
- SoftHSM: softhsm (UID 1000)
- Test and development containers: testuser (UID 1000)

### Minimal Attack Surface
- Minimal Alpine base images
- Only necessary runtime dependencies
- No build tools in the runtime images

### Network Isolation
- Services communicate via dedicated bridge network
- No direct host access except exposed ports
- Integration tests isolated from host system

## CI/CD Integration

### GitHub Actions Example

```yaml
- name: Build Docker images
  run: make compose-build

- name: Run integration tests
  run: make compose-integration
```

## Best Practices

1. **Always use health checks**: Ensure services are ready before running tests
2. **Use named volumes**: Persist data across container restarts
3. **Layer caching**: Order Dockerfile instructions for optimal cache usage
4. **Multi-stage builds**: Keep runtime images minimal
5. **Non-root users**: Run services with least privilege
6. **Clean up**: Remove volumes when not needed to save disk space

## References

- [SWTPM GitHub](https://github.com/stefanberger/swtpm)
- [libtpms GitHub](https://github.com/stefanberger/libtpms)
- [SoftHSM GitHub](https://github.com/softhsm/SoftHSMv2)
- [Docker Compose Documentation](https://docs.docker.com/compose/)
