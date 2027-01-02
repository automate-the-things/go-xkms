# Quantum Cryptography Examples

Examples demonstrating post-quantum cryptographic operations using the quantum backend.

## Prerequisites

Quantum support requires:
- Go 1.27.5 or later, the version in `go.mod` (`crypto/mldsa` and `crypto/mlkem` are in the standard library)

No external C libraries, CGO, or special build tags are required. Quantum cryptography is always compiled in.

## Quick Start

### Docker (Recommended)

```bash
# Run quantum integration tests
make integration-test-quantum
```

### Local Build

```bash
# Build example (no special flags needed)
cd examples/quantum/basic-usage
go build -o quantum-demo main.go

# Run
./quantum-demo
```

## Examples

### basic-usage/

Comprehensive demonstration of:
- ML-DSA signing (NIST FIPS 204)
- ML-KEM key encapsulation (NIST FIPS 203)
- crypto.Signer interface usage
- Key persistence
- Use through the xkms keystore API

**Run:**
```bash
cd basic-usage
go run main.go
```

**Expected Output:**
```
=== Quantum Cryptography Examples ===

1. Generating ML-DSA-44 key...
   ✓ ML-DSA-44 key generated: mldsa44-signing-key
   Public key: 1312 bytes, Signature: ~2420 bytes

2. Signing with ML-DSA-44...
   ✓ Message signed (2420 bytes)
   ✓ Signature verified successfully

3. Generating ML-DSA-65 key (recommended)...
   ✓ ML-DSA-65 key generated: mldsa65-signing-key
   Public key: 1952 bytes, Signature: ~3309 bytes

4. Generating ML-KEM-768 key...
   ✓ ML-KEM-768 key generated: mlkem768-encryption-key
   Public key: 1184 bytes, Ciphertext: 1088 bytes, Shared secret: 32 bytes

5. Performing key encapsulation...
   ✓ Encapsulation complete
   Ciphertext: 1088 bytes
   Shared secret: 32 bytes (256-bit AES key)
   ✓ Decapsulation complete
   ✓ Shared secrets match - secure channel established

...
```

### encryption/

Encrypts data with ML-KEM-768 and AES-256-GCM:
- Encryption and decryption, with and without additional authenticated data (AAD)
- Several messages, a sender/receiver exchange and a 1 MB payload

**Run:**
```bash
cd encryption
go run main.go
```

## Supported Algorithms

### ML-DSA (Digital Signatures)

| Algorithm | Public Key | Signature | Security Level |
|-----------|-----------|-----------|----------------|
| ML-DSA-44 | 1312 bytes | 2420 bytes | NIST Level 2 (AES-128) |
| ML-DSA-65 | 1952 bytes | 3309 bytes | NIST Level 3 (AES-192) ⭐ |
| ML-DSA-87 | 2592 bytes | 4627 bytes | NIST Level 5 (AES-256) |

⭐ Recommended for general use

### ML-KEM (Key Encapsulation)

| Algorithm | Public Key | Ciphertext | Shared Secret | Security Level |
|-----------|-----------|------------|---------------|----------------|
| ML-KEM-768 | 1184 bytes | 1088 bytes | 32 bytes | NIST Level 3 (AES-192) ⭐ |
| ML-KEM-1024 | 1568 bytes | 1568 bytes | 32 bytes | NIST Level 5 (AES-256) |

ML-KEM is implemented via Go's standard library `crypto/mlkem` package. ML-KEM-512 is not supported.

⭐ Recommended for general use

## Integration Patterns

### Same API as Traditional Backends

```go
// Traditional ECDSA
ecdsaAttrs := &types.KeyAttributes{
    CN:            "ecdsa-key",
    KeyType:       types.KeyTypeSigning,
    StoreType:     types.StoreSoftware,
    KeyAlgorithm:  x509.ECDSA,
    ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
    Password:      password, // required unless the backend's config sets AllowPlaintextKeys
}

// Quantum ML-DSA (same pattern!)
quantumAttrs := &types.KeyAttributes{
    CN:        "quantum-key",
    KeyType:   types.KeyTypeSigning,
    StoreType: types.StoreQuantum,
    QuantumAttributes: &types.QuantumAttributes{
        Algorithm: types.QuantumAlgorithmMLDSA65,
    },
}

// Both backends have the same API
key1, _ := pkcs8Backend.GenerateKey(ctx, ecdsaAttrs)
key2, _ := quantumBackend.GenerateKey(ctx, quantumAttrs)
```

### Standard crypto.Signer Interface

```go
signer, _ := quantumBackend.Signer(ctx, quantumAttrs)

// ML-DSA signs the whole message, not a digest: pass crypto.Hash(0).
// Options that name a hash, such as crypto.SHA256, are refused.
signature, _ := signer.Sign(rand.Reader, message, crypto.Hash(0))
```

### Multi-Backend Architecture

```go
// Initialize multiple backends
pkcs8Backend, _ := pkcs8.NewBackend(&pkcs8.Config{KeyStorage: keyStorage})
quantumBackend, _ := quantum.New(quantumStorage)

// Give each one certificate storage
pkcs8Keys, _ := xkms.New(&xkms.BackendConfig{Backend: pkcs8Backend, CertStorage: certStorage})
quantumKeys, _ := xkms.New(&xkms.BackendConfig{Backend: quantumBackend, CertStorage: certStorage})

// Use the same service
err := xkms.Initialize(&xkms.ServiceConfig{
    Backends:       map[string]xkms.Backend{"pkcs8": pkcs8Keys, "quantum": quantumKeys},
    DefaultBackend: "pkcs8",
})

// Select a backend by name
backend, _ := xkms.GetBackend("quantum")
```

## Security Considerations

1. **Quantum Resistance**: ML-DSA and ML-KEM are designed to resist attacks from quantum computers
2. **NIST Standards**: Both are NIST-standardized (FIPS 203, FIPS 204)
3. **Hybrid Security**: Can be combined with classical algorithms for defense-in-depth
4. **Size Trade-offs**: Larger keys/signatures than classical algorithms (20-40x)

## Use Cases

- **TLS/PKI**: Quantum-safe certificates and TLS connections
- **Code Signing**: Future-proof software signatures
- **IoT Security**: Secure device authentication
- **Hybrid PKI**: Dual classical+quantum signatures
- **Long-term Archives**: Documents that must remain secure for decades

## Further Reading

- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)
- [Go crypto/mldsa (ML-DSA)](https://pkg.go.dev/crypto/mldsa)
- [Go crypto/mlkem (ML-KEM)](https://pkg.go.dev/crypto/mlkem)
- [Quantum Backend Documentation](../../docs/post-quantum/user.md)
