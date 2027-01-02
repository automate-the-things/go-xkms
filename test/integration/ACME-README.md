# ACME Integration Tests

Integration tests for the ACME server, the ACME client and the ACME admin plane.

## Overview

The suites are folders under `test/integration/`. Some have a make target that
starts their containers. The others are Go packages or browser tests that you
start by hand.

| Folder | What it tests | Build tags | Make target |
|---|---|---|---|
| `challenges/enroll01/`, `challenges/endorse01/` | The two TPM challenges against a running ACME server, without a TPM | `integration` | `integration-test-challenges` |
| `acme-tpm/` | Device enrolment and attestation against swtpm and a running ACME server | `integration`, `tpm2` | `integration-test-acme-tpm` |
| `acmeadmin/` | `xkmsctl acme` and `xkmsctl tenant` against a running `xkmsd` | `integration` | `integration-test-acmeadmin` |
| `rfc8555/` | RFC 8555 sections 6.2 to 8.1: nonces, errors, accounts, orders, key authorizations | none | none |
| `acme-admin/` | The admin service: tenants, tenant CA, EAB, roles, users | `integration` | none |
| `acme-multiprotocol/` | The admin adapters over REST, gRPC, QUIC, MCP and gRPC on a Unix socket | `integration`, `grpc` for the gRPC adapters | none |
| `acmeclient/` | The ACME client binary: accounts, certificates, renewal, revocation, service | `integration`; `tpm2` for the device tests | none |
| `acmeserver/` | Endpoints, admin API and web page of a running ACME server | `integration` | none |
| `challenges/dns01/`, `challenges/http01/` | The DNS-01 and HTTP-01 challenges | `integration`; `dns01_e2e` and `http01_e2e` for the end-to-end tests | none |
| `acme-client/playwright/`, `acme-server/playwright/` | The client and admin web pages in a browser | none (Playwright) | none |

## Running Tests

### With Docker

Run these from the repository root:

```bash
make integration-test-challenges   # enroll-01 and endorse-01, no TPM
make integration-test-acme-tpm     # ACME server and swtpm
make integration-test-acmeadmin    # xkmsctl against xkmsd over REST, gRPC, QUIC and MCP
```

`make integration-test` includes `integration-test-challenges`. It does not
include the other two.

Each target removes its containers and volumes when it ends.

### Without Docker

The `rfc8555` package needs no server and no build tag:

```bash
go test -v ./test/integration/rfc8555/...

# Run a specific test
go test -v ./test/integration/rfc8555/ -run TestNonce_ReplayRejected
```

### Against a Running Server

These packages read the address of the server from the environment.

`acmeserver`:

- `ACME_SERVER_BASE_URL`: base URL of the ACME server (default `https://localhost:8443`)
- `ACME_ADMIN_BASE_URL`: base URL of the admin API (default `https://localhost:9443`)
- `ACME_SERVER_CA_FILE`: CA certificate that signed the server certificate

`acmeclient`:

- `ACME_CLIENT_BIN`: path of the client binary, built from `cmd/acme-client`
- `ACME_SERVER_URL`: ACME directory URL (default `https://localhost:8443/directory`)
- `ACME_TEST_EMAIL`, `ACME_TEST_DOMAIN`: account and certificate values

`acme-multiprotocol`:

- `TRUSTED_CA_ADMIN_API_ENABLED`: must be `true`
- `TRUSTED_CA_REST_URL`: REST address
- `TRUSTED_CA_GRPC_ADDR`, `TRUSTED_CA_QUIC_ADDR`, `TRUSTED_CA_MCP_ADDR`, `TRUSTED_CA_GRPC_UNIX_PATH`: a protocol is tested only when its variable is set
- `TRUSTED_CA_TLS_CERT`, `TRUSTED_CA_TLS_KEY`, `TRUSTED_CA_TLS_CA`: TLS files

```bash
go test -v -tags=integration ./test/integration/acmeserver/...
```

### DNS-01 and HTTP-01 End-to-End Stacks

`challenges/dns01/docker-compose.dns01.yml` and
`challenges/http01/docker-compose.http01.yml` build from Dockerfiles in a
separate `go-trusted-ca` checkout. This repository does not contain those files,
so the two stacks do not build from this repository alone.

## Test Infrastructure

| File | Services |
|---|---|
| `challenges/docker-compose.yml` | `acme-server`, `test` |
| `acme-tpm/docker-compose.yml` | `tpm-simulator`, `acme-server`, `test` |
| `acmeadmin/docker-compose.yml` | `xkmsd`, `test` |

The `acme-server` service of the first two runs `xkmsd` with
`acme-tpm/config.acme-tpm.yaml`. `acme-tpm/certgen` writes its TLS certificate
before the start.

## Debugging

The make targets remove the stack when they end. To keep it, start it by hand.
The build secret file must exist first:

```bash
make stage-gomodauth
cd test/integration/challenges
docker compose up -d --build acme-server
docker compose logs -f acme-server

# Run the tests
docker compose run --build --rm test

# Clean up
docker compose down -v
```

## Contributing

1. Put a test in the folder of the suite it belongs to.
2. Give a test that needs a service the `integration` build tag.
3. Follow the [integration test conventions](ACME-CLAUDE.md).
4. Update this page when a folder, target or variable changes.

## References

- [CA implementation](../../pkg/ca/ca.go)
- [Integration tests](README.md)
- [ACME RFC 8555](https://www.rfc-editor.org/rfc/rfc8555)
- [TCG TPM 2.0 Keys for Device Identity](https://trustedcomputinggroup.org/resource/tpm-2-0-keys-for-device-identity-and-attestation/)
