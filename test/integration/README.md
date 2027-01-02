# Integration Tests

This directory contains integration tests for the go-xkms backends, the server APIs and other features. Each backend has its own subdirectory with its own `docker-compose.yml`.

## Structure

```
test/integration/
├── README.md           # This file
├── common/             # Common test utilities
├── pkcs8/              # Software keys (PKCS#8)
├── pkcs11/             # Hardware Security Module (SoftHSM2)
├── tpm2/               # Trusted Platform Module 2.0 (simulator)
├── vtpm-instances/     # Named vTPM instances (swtpm), run as root
├── awskms/             # AWS KMS (Floci)
├── gcpkms/             # Google Cloud KMS (emulator)
├── azurekv/            # Azure Key Vault (mock client)
├── vault/              # HashiCorp Vault (Transit engine)
└── api/                # API and CLI integration tests (Unix, REST, gRPC, QUIC, MCP)
```

The tree shows the backend suites and the API suite only. The other folders hold
suites for single features (for example `storage/`, `frost/`, `fido2/`,
`cluster/`, `kubernetes/`). `make help` lists their targets. The ACME suites are
in [ACME-README.md](ACME-README.md).

Each backend directory contains:
- `*_test.go` - Integration test files
- `docker-compose.yml` - Service orchestration

The `test` container of the backend suites is built from the shared
`test/integration/Dockerfile.suite`.

## Running Tests

### Individual Backend

Run tests for a specific backend:

```bash
# From project root
make integration-test-pkcs8
make integration-test-pkcs11
make integration-test-tpm2
make integration-test-awskms
make integration-test-gcpkms
make integration-test-azurekv
make integration-test-vault
```

Or from within a backend directory. The two make targets create the Go build
cache volume and the build secret file that the compose file names:

```bash
make integration-gocache stage-gomodauth
cd test/integration/pkcs8
docker compose up --build --abort-on-container-exit
docker compose down -v
```

### All Backends

Run all backend suites and most of the feature suites:

```bash
make integration-test
```

Some suites are not part of it and have their own target, for example
`make integration-test-cluster` and `make integration-test-api-all`.

## Backend Details

The ports below are container ports. Docker picks a free host port for each.
The compose files also pass the tags `codec_cbor codec_json codec_msgpack gms_pure_go`.

### PKCS#8 (Software Keys)
- **Service**: None (pure software)
- **Purpose**: Test software-based key storage
- **Tags**: `integration pkcs8`

### PKCS#11 (SoftHSM2)
- **Service**: SoftHSM2 (software HSM emulator)
- **Purpose**: Test PKCS#11 interface with hardware security module
- **Tags**: `integration pkcs11`
- **Port**: N/A (local library)

### TPM2 (Simulator)
- **Service**: swtpm (software TPM 2.0)
- **Purpose**: Test TPM 2.0 hardware integration
- **Tags**: `integration tpm2`
- **Ports**: 2421 (command), 2422 (control)

### Named vTPM Instances (swtpm)
- **Service**: None (the suite starts its own swtpm processes in the devcontainer)
- **Purpose**: Test the vTPM Manager's named instances: encrypted state, QEMU control mode, refusal on another host boot and of a swapped older state
- **Target**: `make integration-test-vtpm-instances`
- **Root**: an instance runs as its own user, so the target compiles the suite as the normal user and runs the binary as root; a skipped test fails it

### AWS KMS (Floci)
- **Service**: Floci
- **Purpose**: Test AWS KMS cloud integration
- **Tags**: `integration awskms`
- **Port**: 4566

### GCP KMS (Floci)
- **Service**: Floci GCP (Cloud KMS emulator over gRPC/REST) + mock client for algorithms the emulator does not implement (EC P-384, RSA-PSS)
- **Purpose**: Test GCP KMS cloud integration
- **Tags**: `integration gcpkms`
- **Port**: 4588

### Live AWS KMS and GCP Cloud KMS
- **Service**: The real AWS KMS or Cloud KMS, which may charge for the requests
- **Purpose**: Sign and verify with existing ML-DSA keys; the tests create, rotate, change and delete no key
- **Targets**: `make integration-test-cloud-aws`, `make integration-test-cloud-gcp`
- **Tags**: `cloud_integration awskms`, `cloud_integration gcpkms`
- **Without the variables below**: the live test fails and names the one that is missing

| Variable | Suite | Value |
|---|---|---|
| `XKMS_CLOUD_TEST_FREE_TIER` | both | `true`: the account is a free-tier account |
| `XKMS_CLOUD_TEST_SPENDING_CEILING_USD` | both | The spending ceiling configured on the account, a positive amount |
| `XKMS_CLOUD_TEST_AWS_ACCOUNT_ID` | AWS | The account both statements are about |
| `XKMS_CLOUD_TEST_AWS_MLDSA_KEYS` | AWS | Comma-separated ML-DSA signing keys: key ID, key ARN, alias name or alias ARN |
| `XKMS_CLOUD_TEST_GCP_PROJECT_ID` | GCP | The project both statements are about |
| `XKMS_CLOUD_TEST_GCP_MLDSA_KEYS` | GCP | Comma-separated ML-DSA key versions, each the newest enabled version of its key: `projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N` |
| `GCP_PROJECT_ID` | GCP | The project the run uses |

The AWS test fails before it loads a credential when a key ARN is of another
account. It then asks AWS STS which account the credentials belong to, and fails
before the first AWS KMS call when it is not the named one. The GCP test compares
`GCP_PROJECT_ID` and the project of each key with the named project, and fails
before it loads a credential when one differs. The credentials and the AWS region come from the
provider's usual configuration.

`make test-cloud-opt-in` tests these rules with no credentials and no cloud call.

### Azure Key Vault (Mock Client)
- **Service**: None (the tests use a mock client)
- **Purpose**: Test Azure Key Vault integration
- **Tags**: `integration azurekv`
- **Port**: N/A

### HashiCorp Vault
- **Service**: Vault (dev mode)
- **Purpose**: Test Vault Transit engine integration
- **Tags**: `integration vault`
- **Port**: 8200

## Test Isolation

Each backend test runs in complete isolation:
- Own compose project, and so an own Docker network, per backend
- Separate service containers
- Independent test execution
- Automatic cleanup after tests when run with make

## Best Practices

1. **Always use `docker compose down -v`** after a manual run to clean up volumes
2. **Run tests from project root** using Make targets
3. **Check service health** before running tests
4. **Review logs** if tests fail: `docker compose logs service-name`
5. **Keep tests idempotent** - they should pass repeatedly

## Troubleshooting

### Test Failures

1. Check service health:
   ```bash
   cd test/integration/{backend}
   docker compose up -d {service}
   docker compose ps
   docker compose logs {service}
   ```

2. Verify network connectivity:
   ```bash
   docker compose run --rm test getent hosts {service}
   ```

3. Clean and rebuild:
   ```bash
   docker compose down -v
   docker compose build --no-cache
   docker compose up
   ```

### Host Ports

The backend compose files publish their ports on free host ports, so suites do
not collide. Ask Compose for the current one:
```bash
docker compose port {service} {container-port}
```

### Build Cache Issues

Rebuild the suite image without the cache:
```bash
docker compose build --no-cache test
```

Do not use `docker builder prune -a` for this. It removes the build cache of
every project on the host.

## Contributing

When adding new backend tests:

1. Create directory: `test/integration/{backend}/`
2. Add test file: `{backend}_test.go` with build tag `//go:build integration && {backend}`
3. Create `docker-compose.yml` with the service and a `test` container built from `test/integration/Dockerfile.suite`
4. Publish ports as `"0:<port>"` and set no `container_name`
5. Update root `Makefile` with `integration-test-{backend}` target
6. Add backend to the `integration-test` dependencies and to one `integration-test-shard-N`
7. Update this README

## References

- [Go Testing](https://pkg.go.dev/testing)
- [Docker Compose](https://docs.docker.com/compose/)
- [Build Tags](https://pkg.go.dev/cmd/go#hdr-Build_constraints)
