# Integration Tests

End-to-end integration tests for all go-xkms interfaces.

## Overview

This directory contains comprehensive integration tests that verify the complete functionality of the xkms across all interfaces:

- **REST API** - HTTP/HTTPS endpoints
- **gRPC API** - gRPC service calls
- **QUIC** - HTTP/3 endpoints
- **Unix socket** - Local socket the CLI uses by default
- **CLI** - Command-line interface
- **MCP** - Model Context Protocol (JSON-RPC)

## Test Structure

```
test/integration/api/
├── docker-compose.yml    # Test environment services
├── testutil.go           # Shared test utilities and helpers
├── config.test.yaml      # Configuration of the test server
├── scripts/              # Server start and test certificate scripts
├── rest_test.go          # REST API integration tests
├── grpc_test.go          # gRPC API integration tests (build tag grpc)
├── quic_test.go          # QUIC/HTTP3 integration tests
├── cli_*test.go          # CLI integration tests
├── mcp_*test.go          # MCP integration tests
├── *_parity_test.go      # Same operation on every protocol
├── webauthn_test.go      # WebAuthn endpoint tests
├── e2e_test.go           # Cross-interface end-to-end tests (build tag grpc)
├── commands/             # CLI command matrix and its runner
├── unix/ rest/ grpc/ quic/  # The command matrix on one protocol each
└── README.md             # This file
```

## Running Tests

### All API Integration Tests

```bash
make integration-test-api
```

This runs the full API integration test suite in Docker with all required services (SoftHSM, SWTPM).

The run does not set the build tag `grpc`, so it leaves out `grpc_test.go` and
`e2e_test.go`. The package `grpc/` needs no such tag and runs.

One protocol at a time, in the same Docker stack:

```bash
make integration-test-api-unix
make integration-test-api-rest
make integration-test-api-grpc
make integration-test-api-quic
make integration-test-api-mcp
make integration-test-api-frost
make integration-test-api-parity
```

### Individual Test Suites

These commands need a running server and the environment variables listed under
[Test Configuration](#test-configuration).

```bash
# REST API tests only
go test -v -tags=integration ./test/integration/api -run TestREST

# gRPC tests only
go test -v -tags=integration,grpc ./test/integration/api -run TestGRPC

# CLI tests only
go test -v -tags=integration ./test/integration/api -run TestCLI

# MCP tests only
go test -v -tags=integration ./test/integration/api -run TestMCP

# Cross-interface E2E tests
go test -v -tags=integration,grpc ./test/integration/api -run TestE2E
```

## Test Coverage

### REST API Tests
- Health check endpoint
- List backends
- Generate key (RSA, ECDSA, Ed25519)
- List keys
- Get key
- Sign data
- Verify signature
- Delete key
- Error handling

### gRPC API Tests
- Health check RPC
- List backends RPC
- Get backend info RPC
- Generate key RPC
- List keys RPC
- Get key RPC
- Sign data RPC
- Verify signature RPC
- Delete key RPC
- Error handling

### CLI Tests
- Version command
- Backend commands (list, info)
- Key generation commands
- List keys command
- Get key command
- Sign data command
- Verify signature command
- Delete key command
- Error handling

### MCP Tests
- JSON-RPC health check
- List backends via MCP
- Generate key via MCP
- List keys via MCP
- Sign/verify via MCP
- Batch requests and notifications
- Error handling

### E2E Tests
- Create key via REST, use via gRPC
- Create key via gRPC, sign via REST
- Concurrent access and several key types
- Workflow: Generate → List → Sign → Verify → Delete

## Test Environment

The tests use Docker Compose to set up a complete test environment with:

- **xkms-server** - The xkms server with all protocols enabled
- **swtpm** - TPM 2.0 simulator for TPM backend tests
- **softhsm** - SoftHSM image; the server itself loads SoftHSM2 in its own container
- **integration-tests** - Builds `xkmsctl` and runs the tests

The stack publishes no port on the host. The containers reach each other by
service name.

## Requirements

- Docker and Docker Compose
- Go 1.27.5+ (see `go.mod`), only for runs outside Docker
- `make` for build automation

## Test Configuration

Each test creates its resources under unique identifiers.

Environment variables:
- `KEYSTORE_UNIX_SOCKET` - Unix socket path (default: /var/run/xkms/xkms.sock)
- `KEYSTORE_REST_URL` - REST API base URL (default: http://localhost:8443)
- `KEYSTORE_GRPC_ADDR` - gRPC server address (default: localhost:9443)
- `KEYSTORE_QUIC_URL` - QUIC base URL (default: https://localhost:9443)
- `KEYSTORE_CLI_BIN` - Path to CLI binary (default: build/bin/xkmsctl)
- `KEYSTORE_MCP_ADDR` - MCP server address (default: localhost:9444)
- `KEYSTORE_TLS_CA` - CA certificate that signed the server certificate (default: /etc/xkms/certs/ca.crt)
- `KEYSTORE_TLS_CERT`, `KEYSTORE_TLS_KEY` - Client certificate and key the tests authenticate with (no default)

## Writing New Tests

When adding new integration tests:

1. Use build tag `//go:build integration`
2. Use shared helpers from `testutil.go`
3. Ensure cleanup with `defer` or `t.Cleanup()`
4. Use unique test identifiers to avoid conflicts
5. Fail the test when the server is not available
6. Add meaningful error messages

Example:
```go
//go:build integration

package integration

import (
    "net/http"
    "testing"
)

func TestNewFeature(t *testing.T) {
    cfg := LoadTestConfig()
    if !isServerAvailable(t, cfg) {
        t.Fatal("Server required for integration tests")
    }

    client := NewRESTClient(cfg.RESTBaseURL)
    keyID := generateUniqueID("test-key")

    resp, err := client.doRequest("POST", "/api/v1/keys", map[string]interface{}{
        "key_id":    keyID,
        "backend":   "software",
        "key_type":  "ed25519",
        "algorithm": "ed25519",
    })
    assertNoError(t, err, "Generate key request failed")
    defer resp.Body.Close()
    assertEqual(t, http.StatusCreated, resp.StatusCode, "Unexpected status code")

    t.Cleanup(func() {
        delResp, _ := client.doRequest("DELETE", "/api/v1/keys/"+keyID+"?backend=software", nil)
        if delResp != nil {
            delResp.Body.Close()
        }
    })

    // Test implementation
}
```

## Troubleshooting

### Server not starting
- Start the stack and read its logs: `make integration-test-api-up`, then `make integration-test-api-logs`
- Check TLS certificates are generated
- Remove the stack and its volumes: `make integration-test-api-down`

### Tests timing out
- Check the health status of the `xkms-server` container with `docker ps`
- A probe of a server that does not answer tries for 30 seconds before the test fails

### Random failures
- Ensure proper cleanup between tests
- Verify idempotent test design
