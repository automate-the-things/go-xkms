# Docker Quick Start Guide

Get started with SWTPM and SoftHSM testing in minutes.

## Prerequisites

- Docker Engine 20.10+
- Docker Compose v2+
- 2GB free disk space
- 4GB RAM recommended

## Quick Start

### 1. Build All Images

```bash
make compose-build
```

This builds:
- SWTPM TPM 2.0 simulator
- SoftHSM PKCS#11 library
- Test container (Go toolchain and source)

The first build compiles SWTPM and SoftHSM from source.

### 2. Start Services

```bash
make compose-up
```

This starts every service of `docker-compose.yml`:
- SWTPM on container ports 2321 (commands) and 2322 (control); Docker picks the host ports
- SoftHSM with persistent token storage
- The `integration-test`, `unit-test` and `dev` containers; the first two run their tests at once
- Network bridge for inter-container communication

To start only the two simulators: `docker compose -p go-xkms-local-root up -d swtpm softhsm`

### 3. Run Tests

```bash
# Unit tests (fast, no Docker services required)
make test

# Integration tests (requires SWTPM and SoftHSM)
make compose-integration
```

### 4. Development Shell

```bash
make compose-dev
```

Inside the container:

```bash
# Test TPM connection
timeout 3 bash -c '</dev/tcp/swtpm/2321' && echo ok

# List SoftHSM library
ls -la /usr/lib/softhsm/

# Run specific test
go test -v -tags=integration -run TestGenerateKey_CommonRSA ./test/integration/pkcs8/...

# Exit
exit
```

### 5. Stop Services

```bash
make compose-down
```

This also removes the volumes.

## Common Tasks

The make targets use the project name `go-xkms-local-root`. Plain
`docker compose` takes the project name from the folder, so the commands below
name the project to reach the stack that make started.

### View Service Logs

```bash
# All services
make compose-logs

# SWTPM only
make compose-logs-swtpm

# SoftHSM only
make compose-logs-softhsm
```

### Check Service Status

```bash
make compose-ps
```

The `swtpm` and `softhsm` services must show `(healthy)`. The `PORTS` column
shows the host ports Docker picked for 2321 and 2322.

### Rebuild Specific Service

```bash
# Rebuild SWTPM
make compose-build-swtpm

# Rebuild SoftHSM
make compose-build-softhsm
```

### Clean Everything

```bash
# Stop services and remove volumes
make compose-down

# The same, and also remove containers of services that are no longer in the file
make compose-clean
```

## Troubleshooting

### Finding the Host Port

Docker picks a free host port for 2321 and 2322, so nothing listens on
`localhost:2321`. Ask for the port:

```bash
docker compose -p go-xkms-local-root port swtpm 2321
```

### SWTPM Not Responding

```bash
# Check SWTPM health
docker inspect "$(docker compose -p go-xkms-local-root ps -q swtpm)" --format='{{.State.Health.Status}}'

# Restart SWTPM
docker compose -p go-xkms-local-root restart swtpm

# View detailed logs
docker compose -p go-xkms-local-root logs --tail=100 swtpm
```

### SoftHSM Library Not Found

```bash
# Verify library exists
docker compose -p go-xkms-local-root exec softhsm ls -la /usr/local/lib/softhsm/

# Check configuration
docker compose -p go-xkms-local-root exec softhsm cat /home/softhsm/softhsm2.conf

# Rebuild SoftHSM
make compose-build-softhsm
docker compose -p go-xkms-local-root up -d softhsm
```

### Integration Tests Failing

```bash
# Check all services are healthy
make compose-ps

# Restart services
make compose-down && make compose-up

# Wait for health checks
sleep 10

# Run tests again
make compose-integration
```

### Clean Start

If everything is broken, start fresh:

```bash
# Remove containers, networks and volumes (images stay)
make compose-clean

# Rebuild from scratch
docker compose -p go-xkms-local-root build --no-cache

# Start services
make compose-up

# Run tests
make compose-integration
```

## Performance Tips

### Speed Up Builds

```bash
# Use BuildKit for faster builds
export DOCKER_BUILDKIT=1
export COMPOSE_DOCKER_CLI_BUILD=1

# Rebuild with cache
make compose-build
```

### Reduce Build Time

- Images use multi-stage builds (already optimized)
- Only rebuild when Dockerfiles change

### Speed Up Tests

```bash
# Run specific test package
docker compose run --rm integration-test go test -v -tags=integration ./test/integration/pkcs8/...

# Run single test
docker compose run --rm integration-test go test -v -tags=integration -run TestGenerateKey_CommonRSA ./test/integration/pkcs8/...
```

## Next Steps

1. Read full documentation: `test/docker/README.md`
2. Review test examples: `test/integration/`
3. Explore Makefile targets: `make help`
4. Check project README: `README.md`

## Useful Commands

```bash
# Show all make targets
make help

# View service resource usage
docker stats $(docker compose -p go-xkms-local-root ps -q swtpm softhsm)

# Execute command in running service
docker compose -p go-xkms-local-root exec swtpm nc -zv localhost 2321
docker compose -p go-xkms-local-root exec softhsm softhsm2-util --show-slots

# Copy files from service
docker compose -p go-xkms-local-root cp softhsm:/tokens ./tokens-backup

# View network details
docker network inspect go-xkms-local-root_xkms-test

# Release this project's Docker resources (containers, networks, volumes)
make compose-clean
make clean-test-containers
```

> Do **not** reach for `docker system prune -a --volumes` here. It is
> host-global: it deletes every image and unused volume on the machine,
> including ones belonging to other projects and to CI jobs sharing the
> host. Use the project-scoped commands above instead.

## Support

- Issues: Create GitHub issue with logs and steps to reproduce
- Logs: Always include output from `make compose-logs`
- Version: Include Docker/Compose versions (`docker --version`, `docker compose version`)
