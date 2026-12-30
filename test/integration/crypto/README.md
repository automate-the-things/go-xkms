# Crypto Package Integration Tests

Comprehensive integration tests for the go-xkms crypto packages.

## Overview

This test suite provides end-to-end integration testing for these cryptographic packages:

- **pkg/crypto/aead** - AEAD auto-selection, nonce tracking, bytes tracking (94.5% coverage)
- **pkg/crypto/chacha20poly1305** - ChaCha20-Poly1305 and XChaCha20-Poly1305 AEAD (90.4% coverage)
- **pkg/crypto/ecies** - ECIES public key encryption (90.3% coverage)
- **pkg/crypto/ecdh** - ECDH key agreement for P-256/P-384/P-521 (91.1% coverage)
- **pkg/crypto/x25519** - X25519 Diffie-Hellman key agreement (91.7% coverage)
- **pkg/crypto/rand** - Random number resolver: software, TPM2, PKCS#11 and automatic mode
- **pkg/crypto/wrapping** - Key wrapping with RSA-OAEP and RSA-AES-KeyWrap (SHA-1 and SHA-256)

## Build Tags

- `integration`

## Running Tests

### Run All Crypto Integration Tests
```bash
go test -v -tags=integration ./test/integration/crypto/...
```

### Run Tests for Specific Package
```bash
# AEAD selection, nonce tracker and bytes tracker tests
go test -v -tags=integration ./test/integration/crypto/... -run 'TestAEAD|TestNonceTracker|TestBytesTracker'

# ChaCha20-Poly1305 and XChaCha20-Poly1305 tests
go test -v -tags=integration ./test/integration/crypto/... -run 'TestX?ChaCha20Poly1305'

# ECIES tests
go test -v -tags=integration ./test/integration/crypto/... -run TestECIES

# ECDH tests
go test -v -tags=integration ./test/integration/crypto/... -run TestECDH

# X25519 tests
go test -v -tags=integration ./test/integration/crypto/... -run TestX25519

# Random number tests (in the devcontainer)
make integration-test-crypto-rand

# Only the hardware random number tests
make integration-test-rand-hardware

# Key wrapping tests (in the devcontainer)
make integration-test-crypto-wrapping
```

The TPM2 tests of `pkg/crypto/rand` connect to a software TPM at the host in `SWTPM_HOST` (default `swtpm`), port 2321.
The PKCS#11 tests load the library in `PKCS11_LIBRARY` (default `/usr/lib/softhsm/libsofthsm2.so`) and use the PIN in `PKCS11_PIN` (default `1234`).
They need the `pkcs11` build tag; without it the PKCS#11 source is not compiled.
`TestRandPKCS11HardwareIntegration` finds its token by the label `xkms-test`, in whatever slot SoftHSM gave it. When `PKCS11_LIBRARY` is set in a build with the `pkcs11` tag, it fails if the library or the token does not open. Otherwise it logs a message and passes.
`TestRandTPM2HardwareIntegration` logs a message and passes when the TPM is missing.

### Check Coverage
These commands run the tests inside each package, not this suite.
```bash
# Individual package coverage
go test -tags=integration ./pkg/crypto/aead/... -cover
go test -tags=integration ./pkg/crypto/chacha20poly1305/... -cover
go test -tags=integration ./pkg/crypto/ecies/... -cover
go test -tags=integration ./pkg/crypto/ecdh/... -cover
go test -tags=integration ./pkg/crypto/x25519/... -cover
```

### Run Benchmarks
```bash
go test -v -tags=integration -bench=. -benchmem ./test/integration/crypto/...
```

## Test Coverage Details

### AEAD Package (94.5% coverage)
- Algorithm auto-selection (AES-GCM vs ChaCha20-Poly1305)
- Hardware capability detection (AES-NI) and FIPS mode
- JWE ↔ Backend algorithm conversion
- Algorithm identification
- Nonce tracker (uniqueness, reuse detection)
- Bytes tracker (usage limits, rotation warnings)
- Concurrent access safety
- Enable/disable tracking

### ChaCha20-Poly1305 Package (90.4% coverage)
- Standard ChaCha20-Poly1305 (12-byte nonce)
- XChaCha20-Poly1305 (24-byte nonce)
- Encryption/decryption operations
- Custom nonce support
- Additional authenticated data (AAD)
- Authentication tag verification
- Tampering detection
- Large data handling
- Multiple encryption uniqueness

### ECIES Package (90.3% coverage)
- P-256, P-384, P-521 curve support
- Ephemeral key generation
- ECDH + HKDF + AES-256-GCM
- Additional authenticated data
- Multiple recipients
- Encryption uniqueness
- Tampering detection
- Invalid input handling
- Cross-curve incompatibility
- Binary data support

### ECDH Package (91.1% coverage)
- P-256, P-384, P-521 curve support
- Shared secret derivation
- HKDF-SHA256 key derivation
- Key separation (different purposes)
- Salt handling
- Curve mismatch detection
- Multi-party key agreement
- Deterministic derivation
- Various key lengths (1-256 bytes)

### X25519 Package (91.7% coverage)
- Key generation (32-byte keys)
- Shared secret derivation
- HKDF-SHA256 key derivation
- Key uniqueness
- Key separation
- Salt and info handling
- Key parsing (import/export)
- Multi-party key agreement
- Deterministic operations
- Various key lengths (1-1024 bytes)

### Rand Package
- Software, automatic, TPM2 and PKCS#11 modes, and the fallback mode
- Request sizes from zero to 10 MB
- Statistical, entropy, pattern and uniqueness checks
- Concurrent access
- Hardware reliability and performance

### Wrapping Package
- RSA-OAEP and RSA-AES-KeyWrap with SHA-1 and SHA-256
- Several RSA key sizes and payload sizes
- Algorithm mismatch and wrong key errors
- Key rotation and concurrent wrapping

## Test Organization

### Real-World Scenarios
- End-to-end encryption/decryption flows
- Key agreement between multiple parties
- ECIES public key encryption workflows
- AEAD auto-selection based on hardware

### Error Handling
- Invalid inputs (nil, wrong sizes, wrong types)
- Tampering detection
- Authentication failures
- Curve mismatches
- Nonce reuse detection

### Edge Cases
- Empty plaintexts
- Large data (up to 10 MB)
- Binary data patterns
- Self-agreement scenarios
- Concurrent access

### Interoperability
- Multiple curves (P-256, P-384, P-521, X25519)
- Standard and extended nonces
- JWE algorithm compatibility
- Key separation with HKDF

## Performance Testing

Benchmarks are included for critical operations:
- ChaCha20-Poly1305 encrypt/decrypt
- ECIES encrypt/decrypt (by curve)
- ECDH shared secret derivation (by curve)
- HKDF key derivation
- X25519 key generation and agreement

## Test Design Principles

1. **Fast Execution**: The tests run in memory; only the hardware random number tests talk to a TPM or a PKCS#11 library
2. **No Host Modifications**: Tests never modify the host system
3. **Real-World Scenarios**: Tests reflect actual usage patterns
4. **Concurrent Safety**: Tests verify thread-safe operations
5. **Standards Compliance**: Tests verify adherence to RFCs and NIST standards

## Conventions

- Build tag: `//go:build integration`
- Package: `crypto_test` (black-box testing)
- Test functions: `TestPackageName_FeatureName`; the rand and wrapping tests are named `TestRand...Integration` and `TestWrap...Integration`
- Benchmark functions: `BenchmarkPackageName_FeatureName`
- Use `testify/require` for setup, `testify/assert` for assertions
- All tests must be meaningful and provide regression protection
