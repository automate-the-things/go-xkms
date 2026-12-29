# TPM2 Integration Tests

This directory contains comprehensive integration tests for the TPM 2.0 backend, including session encryption verification through packet capture.

## Test Files

### Core Integration Tests

- **`tpm2_integration_test.go`** - Main TPM2 integration tests
  - Connection, capabilities and random numbers
  - Primary keys (RSA-2048, ECDSA P-256 and P-384) and key hierarchy
  - Seal and unseal
  - Signing and verification (RSA, ECDSA)
  - NV RAM, PCR, hash, session and time operations
  - Concurrent operations

- **`tpm2_cert_integration_test.go`** - Certificate storage tests
  - Hardware-backed certificate storage (TPM NV RAM)
  - Certificate chains, size limits and capacity
  - Error handling and certificate lifecycle

- **`tpm2_wrapper_test.go`**, **`crypto_ops_test.go`** - Hash, key creation, signing, RSA encryption and quotes through `pkg/tpm2`
- **`capabilities_test.go`**, **`random_capabilities_test.go`** - TPM properties, curves and random source
- **`nv_test.go`** - NV index definition, reads and writes
- **`policy_session_test.go`**, **`session_password_test.go`** - Policy, nonce, HMAC and key sessions
- **`eventlog_pcr_test.go`** - Event log parsing and PCR calculation
- **`simulator_stall_test.go`** - A stalled simulator does not block a test forever
- **`tpm2_test.go`** - Simulator connection and environment variables

### Attestation and Device Identity Tests

- **`attestation_quote_test.go`**, **`attestation_extended_test.go`**, **`quote_extended_test.go`** - Quotes and credential activation
- **`create_idevid_test.go`**, **`idevid_csr_test.go`**, **`idevid_extended_test.go`** - IDevID keys and TCG CSRs
- **`peergate_qrdb_node_test.go`** - Attested-caller gate with a go-qrdb node
- **`idevid/`** - IDevID tests with their own build tag (`idevid`)
- **`tpm_operations/`** - TPM operation tests with their own build tag (`tpmops`)

### Session Encryption Tests

- **`capture_test.go`** - Session encryption verification
  - Packet capture of TPM traffic
  - Encryption flag detection
  - Plaintext data leak detection
  - Encrypted vs unencrypted comparison

- **`capture.go`** - Packet capture infrastructure
  - Custom transport wrapper for traffic interception
  - TPM packet parsing (headers, session areas)
  - Encryption analysis utilities

- **`capture_helper.go`** - Test setup utilities
  - TPM test environment provisioning

- **`capture_helper_test.go`** - `setupTPM2WithCapture`
  - Capture transport injection

## Test Execution

### Run All TPM2 Tests

```bash
make integration-test-tpm2
```

### Run Encryption Verification Tests Only

```bash
make test-tpm2-encryption
```

This runs `run_capture_tests.sh`, which selects `TestTPMSessionEncryption`. The other
two capture tests run with `make integration-test-tpm2`.

### Run the Attested-Caller Gate Tests Only

```bash
make integration-test-peergate
```

### Run Locally (with TPM simulator)

```bash
# Start TPM simulator separately
docker compose -f test/integration/tpm2/docker-compose.yml up -d tpm-simulator

# Show the host port (compose publishes a random one)
docker compose -f test/integration/tpm2/docker-compose.yml port tpm-simulator 2421

# Set environment
export TPM2_SIMULATOR_HOST=localhost
export TPM2_SIMULATOR_PORT=<published port>

# Run tests
make test-tpm2-encryption-local
```

### Manual Test Execution

The `test` service needs the external Go cache volume `go-xkms-gocache-latest`
(`docker volume create go-xkms-gocache-latest`) and the file that `make stage-gomodauth` writes. The make targets above prepare what they need.

```bash
# Start simulator
cd test/integration/tpm2
docker compose up -d tpm-simulator

# Wait for simulator
sleep 3

# Run all tests
docker compose run --rm test

# Run encryption tests only
docker compose run --rm test sh /app/test/integration/tpm2/run_capture_tests.sh

# Cleanup
docker compose down -v
```

## Test Environment

### Docker Compose Services

- **`tpm-simulator`** - SWTPM TCP-based TPM 2.0 simulator
  - Port: 2421 (TPM commands)
  - Port: 2422 (Control channel)
  - Both are published on random host ports
  - State: Ephemeral (fresh state per test run)

- **`test`** - Test runner container
  - Base: golang:1.27.5
  - Includes: tcpdump, tpm2-tools for debugging
  - Working directory: `/app`

### Environment Variables

- `TPM2_SIMULATOR_HOST` - TPM simulator hostname (default: `tpm-simulator`)
- `TPM2_SIMULATOR_PORT` - TPM simulator port (default: 2421)
- `TPM_DEVICE` - Hardware TPM device path (default: /dev/tpmrm0), read by `tpm2_cert_integration_test.go` only

Without the simulator variables, `tpm2_cert_integration_test.go` uses the embedded
simulator, then the hardware device.

## Test Configuration

### TPM Config

The TPM2 backend (`pkg/backend/tpm2`) reaches the simulator with this configuration. The
tests here mostly build a `Config` of `pkg/tpm2` instead; see `capture_helper_test.go`.

```go
&tpm2.Config{
    CN:            "test-keystore-srk",
    SRKHandle:     0x81000001,
    UseSimulator:  true,
    SimulatorHost: "tpm-simulator",
    SimulatorPort: 2421,
}
```

Session encryption is always on; there is no configuration switch for it.

### Key Attributes

Common test key attributes:

```go
&types.KeyAttributes{
    CN:           "test-key-name",
    KeyType:      types.KeyTypeTLS,
    StoreType:    types.StoreTPM2,
    KeyAlgorithm: x509.RSA,
    RSAAttributes: &types.RSAAttributes{
        KeySize: 2048,
    },
}
```

## Encryption Test Details

### Test Coverage

1. **`TestTPMSessionEncryption`**
   - Verifies encryption flags in session commands
   - Validates no plaintext sensitive data leaks

2. **`TestTPMMultipleOperationsEncryption`**
   - Seals and unseals, checking every captured packet for plaintext

3. **`TestTPMPacketParsing`**
   - Exercises the capture's command and response header parsing

Session encryption is unconditional, so there is no unencrypted baseline to
compare against. The unit-level counterpart, which asserts that specific PINs
and sealed secrets never appear on the bus, is
`pkg/tpm2/session_encryption_simulator_test.go`.

### Analysis Metrics

Each test reports:
- **Total Packets**: Command and response count
- **Session Commands**: Commands with session area
- **Encrypted Sessions**: Sessions with encryption flags
- **Plaintext Detections**: Sensitive patterns found (should be 0)
- **Encryption Rate**: Percentage of encrypted sessions

### Expected Output

```
TPM Traffic Analysis:
  Total Packets: 15
  Commands: 8 (Session: 6, Encrypted: 6)
  Responses: 7 (Session: 6)
  Plaintext Detections: 0
  Encryption Rate: 100.0%
```

## Debugging

### View TPM Simulator Logs

```bash
docker compose logs -f tpm-simulator
```

### Capture Packets to File

Modify capture test to save packets:

```go
packets := capture.GetPackets()
f, _ := os.Create("tpm-traffic.bin")
defer f.Close()
for _, pkt := range packets {
    f.Write(pkt.Data)
}
```

### Use tcpdump (for network simulator)

```bash
# In test container
tcpdump -i any -w /tmp/tpm2.pcap port 2421
```

## Troubleshooting

### TPM Resource Exhaustion

**Symptom**: `TPM_RC_MEMORY` errors

**Solution**: Tests properly flush transient handles. If errors persist:
- Restart TPM simulator
- Check for leaked handles in test code

### Connection Refused

**Symptom**: Cannot connect to TPM simulator

**Solutions**:
1. Check simulator is running: `docker compose ps`
2. Verify port forwarding: `docker compose port tpm-simulator 2421`
3. Wait longer for simulator startup (increase sleep time)

### Tests Hang

**Symptom**: Test execution freezes

**Possible Causes**:
- TPM simulator crashed
- Deadlock in transport layer
- Timeout too long

**Solution**:
- Check simulator logs
- Kill and restart: `docker compose down -v && docker compose up -d tpm-simulator`

### False Test Failures

**Symptom**: Intermittent test failures

**Causes**:
- Race conditions in packet capture
- TPM simulator timing issues
- Resource cleanup incomplete

**Solutions**:
- Use `t.Cleanup()` for resource cleanup
- Add synchronization in capture code
- Increase timeouts if needed

## CI/CD Integration

### GitHub Actions Example

```yaml
name: TPM2 Tests

on: [push, pull_request]

jobs:
  tpm2-encryption:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Run TPM2 Encryption Tests
        run: make test-tpm2-encryption
```

## Test Requirements

### Build Tags

- `integration` - Needed by every test here
- `tpm2` - Also needed by `simulator_stall_test.go`
- `idevid` - Also needed by the tests in `idevid/`
- `tpmops` - Also needed by the tests in `tpm_operations/`

### Dependencies

Runtime dependencies (in Docker):
- golang:1.27.5 or later
- TPM 2.0 simulator (SWTPM)
- netcat (for connectivity checks)

Go dependencies (see go.mod):
- `github.com/google/go-tpm`
- `github.com/google/go-tpm-tools`
- `github.com/stretchr/testify`

## Contributing

When adding new TPM2 tests:

1. **Use build tags**: `//go:build integration`
2. **Follow naming**: `TestTPM*` for main tests
3. **Use helpers**: `setupTPM2WithCapture()` for encryption tests
4. **Clean up**: Always use `defer cleanup()` or `t.Cleanup()`
5. **Document**: Add test purpose in comments
6. **Assertions**: Use testify assertions for clarity

### Test Template

```go
//go:build integration

package integration

import (
    "testing"
    "github.com/stretchr/testify/require"
)

func TestTPMNewFeature(t *testing.T) {
    // Setup
    tpmInstance, capture, cleanup := setupTPM2WithCapture(t)
    defer cleanup()

    // Test logic
    _, err := tpmInstance.RandomBytes(32)

    // Assertions
    require.NoError(t, err)
    require.NotEmpty(t, capture.GetPackets())
}
```

## Documentation

Comprehensive documentation available:
- [TPM2 Session Encryption](../../../docs/tpm2/engineering.md#bus-protection)
- [Certificate Authority User Guide](../../../docs/certificate-authority/user.md)

## License

See [LICENSE](../../../LICENSE) file for project licensing.

---

**Maintained by**: go-xkms project
**Last Updated**: 2026-12-27
