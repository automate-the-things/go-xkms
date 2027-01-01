# Storage Integration Tests

Comprehensive integration tests for go-xkms storage packages.

## Overview

This directory contains end-to-end integration tests for all storage implementations:

- **File Storage**: File-based persistent storage with filesystem operations
- **Memory Storage**: In-memory storage with high-performance characteristics
- **Hardware Storage**: Hardware-backed certificate storage for PKCS#11 and TPM2

## Test Coverage

### File Storage (`pkg/storage/file`)
- ✅ Basic CRUD operations (Create, Read, Update, Delete)
- ✅ Multiple keys and nested path structures
- ✅ Concurrent read/write operations (50 goroutines)
- ✅ Prefix scans
- ✅ Large value handling (10MB)
- ✅ Key helper functions (`storage.SaveKey`, `storage.GetKey`, `storage.ListKeys`)
- ✅ Certificate helper functions (`storage.SaveCertParsed`, `storage.GetCertParsed`, `storage.ListCerts`)
- ✅ Error handling and edge cases

### Memory Storage (`storage.New()` in `pkg/storage`)
- ✅ Basic CRUD operations
- ✅ High-volume operations (1000 keys)
- ✅ Prefix filtering, listing and scans
- ✅ Concurrent access safety (100 goroutines)
- ✅ Concurrent read/write stress testing (50 readers, 10 writers)
- ✅ Large value handling (50MB)
- ✅ Data isolation and immutability
- ✅ Memory leak verification
- ✅ Key and certificate helper functions

### Hardware Storage (`pkg/storage/hardware`)
- ✅ Hybrid storage mode (hardware + external)
- ✅ Automatic fallback on capacity exhaustion
- ✅ Certificate chain support
- ✅ Concurrent hardware operations
- ✅ Capacity reporting and monitoring
- ✅ List and update operations
- ✅ Error handling for hardware errors
- ✅ Closed storage behavior
- ✅ Hybrid list merging
- ✅ Dual-storage delete operations

## Running Tests

### Run All Storage Integration Tests
```bash
make integration-test-storage
```

### Run Specific Storage Tests

#### File Storage Only
```bash
make integration-test-storage-file
```

#### Memory Storage Only
```bash
make integration-test-storage-memory
```

#### Hardware Storage with PKCS#11
```bash
make integration-test-storage-hardware-pkcs11
```

#### Hardware Storage with TPM2
```bash
make integration-test-storage-hardware-tpm2
```

`make integration-test-storage-hardware` runs the PKCS#11 and the TPM2 tests.

#### Real Hardware
```bash
# A real PKCS#11 token (TestRealPKCS11Hardware)
make integration-test-hw-storage-pkcs11 PKCS11_LIB=/path/to/module.so PKCS11_PIN=<pin>

# A real TPM at /dev/tpmrm0 or /dev/tpm0 (TestRealTPM2Hardware)
make integration-test-hw-storage-tpm2
```

### Run Locally (Without Docker)

#### File and Memory Storage
```bash
go test -v -tags=integration ./test/integration/storage/... \
  -run 'TestFileStorage|TestMemoryStorage'
```

#### Hardware Storage (requires SoftHSM or TPM device)
```bash
# With PKCS#11/SoftHSM
# The token must have the label test-token and the user PIN 1234.
# PKCS11_LIB is optional; the default is /usr/lib/softhsm/libsofthsm2.so.
export SOFTHSM2_CONF=/path/to/softhsm2.conf
go test -v -tags='integration,pkcs11' ./test/integration/storage/... \
  -run 'TestHardwareStorage'

# With TPM2
# Compose publishes the simulator on a random host port. This command shows it:
#   docker compose -f test/integration/storage/docker-compose.yml port tpm-simulator 2321
export TPM2_SIMULATOR_HOST=localhost
export TPM2_SIMULATOR_PORT=<published port>
go test -v -tags=integration ./test/integration/storage/... \
  -run 'TestHardwareStorage'
```

If `TPM2_SIMULATOR_HOST` or `TPM2_SIMULATOR_PORT` is not set, the TPM2 tests open
`/dev/tpmrm0` or `/dev/tpm0`. The hardware tests fail when no device is available.

## Code Coverage

Generate coverage reports for storage packages:

```bash
# File storage
make coverage-file-storage

# Memory storage
make coverage-memory-storage

# Hardware storage
make coverage-hardware-storage

# All storage packages
make coverage-storage
```

## Test Architecture

### Test Organization
```
test/integration/storage/
├── README.md                                          # This file
├── Makefile                                           # Hardware coverage target
├── docker-compose.yml                                 # Docker test environment
├── softhsm2.conf                                      # SoftHSM configuration
├── helpers_test.go                                    # Shared test helpers
├── file_storage_integration_test.go                   # File storage tests
├── memory_storage_integration_test.go                 # Memory storage tests
├── hardware_storage_integration_test.go               # Hardware storage tests
├── hardware_storage_integration_pkcs11_test.go        # PKCS#11 setup (tag pkcs11)
├── hardware_storage_integration_nopkcs11_test.go      # Stand-in without the pkcs11 tag
├── hardware_storage_integration_tpm2_test.go          # TPM2 setup
├── hardware_storage_hw_integration_pkcs11_test.go     # Real PKCS#11 token test
└── hardware_storage_hw_integration_tpm2_test.go       # Real TPM test
```

### Test Patterns

#### Concurrent Safety Testing
Each storage type has concurrent access tests to verify thread safety:
- Multiple goroutines performing simultaneous reads
- Multiple goroutines performing simultaneous writes
- Mixed concurrent read/write operations
- 50 goroutines (file), 100 goroutines (memory), 3 goroutines (PKCS#11) or 1 (TPM2)

#### Error Handling
Comprehensive error case coverage:
- Non-existent key/certificate retrieval
- Invalid input validation
- Closed storage operations
- Hardware capacity limitations
- Concurrent operation conflicts

#### Performance Testing
Tests include performance characteristics:
- Large value handling (10MB - 50MB)
- High-volume operations (1000 items)
- Sustained concurrent load testing
- Memory leak detection

## Hardware Storage Test Environment

### PKCS#11 (SoftHSM)
The Docker Compose environment includes SoftHSM for PKCS#11 testing:
- Pre-initialized token: `test-token`
- SO-PIN: `1234`
- User PIN: `1234`

The tests find the token by its label, not by a slot number.

### TPM2 Simulator
The swtpm simulator provides a software TPM for testing:
- Simulated TPM 2.0 device
- Port 2321 (commands) and 2322 (control) inside the compose network, random ports on the host
- Full TPM command set support

## Requirements

### Software Dependencies
- Go, in the version that `go.mod` names
- Docker & Docker Compose
- Build tools (gcc, make)

### Optional (for local testing)
- SoftHSM2 (for PKCS#11 tests)
- SWTPM (for TPM2 tests)
- TPM2-TSS libraries

## Troubleshooting

### SoftHSM Tests Failing
```bash
# Verify SoftHSM is installed
softhsm2-util --show-slots

# Create the token in a free slot
softhsm2-util --init-token --free --label test-token --so-pin 1234 --pin 1234
```

### TPM2 Tests Failing
```bash
cd test/integration/storage

# Check TPM simulator is running
docker compose ps tpm-simulator

# View simulator logs
docker compose logs tpm-simulator

# Restart simulator
docker compose restart tpm-simulator
```

### Permission Errors
```bash
# SoftHSM token directory
sudo mkdir -p /var/lib/softhsm/tokens
sudo chmod 1777 /var/lib/softhsm/tokens
```

## Contributing

When adding new storage implementations or tests:

1. Follow existing test patterns for consistency
2. Ensure 90%+ code coverage
3. Include concurrent access tests
4. Test error handling thoroughly
5. Document any special requirements
6. Update this README with new test cases

## License

Copyright (c) 2025 Jeremy Hahn
SPDX-License-Identifier: AGPL-3.0-only
