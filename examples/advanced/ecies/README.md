# ECIES (Elliptic Curve Integrated Encryption Scheme) Examples

This directory contains comprehensive examples of using ECIES for public key encryption with elliptic curves.

## What is ECIES?

ECIES is a hybrid encryption scheme that combines:

1. **ECDH (Elliptic Curve Diffie-Hellman)** - Key agreement between sender and recipient
2. **HKDF (HMAC-based KDF)** - Key derivation from the shared secret
3. **AES-256-GCM** - Authenticated encryption for the actual data
4. **MAC** - Authentication tag ensures message integrity and authenticity

### ECIES Design

```
Encryption Process:
1. Generate ephemeral EC key pair on recipient's curve
2. Perform ECDH between ephemeral private key and recipient's public key
3. Derive AES-256 key using HKDF from shared secret
4. Encrypt plaintext using AES-256-GCM
5. Return: [ephemeral_public_key || nonce || tag || ciphertext]

Decryption Process:
1. Extract ephemeral public key from ciphertext
2. Perform ECDH between recipient's private key and ephemeral public key
3. Derive AES-256 key using HKDF from shared secret (same derivation)
4. Decrypt ciphertext using AES-256-GCM
5. Return plaintext
```

## Examples

### 1. Basic ECIES (`basic/main.go`)

Demonstrates fundamental ECIES operations:
- Basic encryption and decryption
- Using different elliptic curves (P-256, P-384, P-521)
- Handling messages of various sizes

**Run:**
```bash
go run examples/advanced/ecies/basic/main.go
```

**Output:**
```
=== ECIES Basic Example ===
Example 1: Basic Encryption and Decryption
==========================================
Original message:     Hello, ECIES! This is a secret message.
Message size:         39 bytes
Ciphertext size:      132 bytes
Overhead:             93 bytes (ephemeral key + nonce + tag)
Decrypted message:    Hello, ECIES! This is a secret message.
Decryption successful: true
```

### 2. Direct Keys and Two-Party Exchange (`with-backend/main.go`)

Generates its keys with `ecdsa.GenerateKey`; it does not open a go-xkms backend. For keys held by a
backend, see [Pattern 4](#pattern-4-backend-managed-encryption). It demonstrates:
- Encryption and decryption with an ECDSA key pair
- Two-party encrypted communication
- Additional Authenticated Data (AAD) usage

**Run:**
```bash
go run examples/advanced/ecies/with-backend/main.go
```

**Output:**
```
=== ECIES with Backend-Managed Keys ===
Example 1: Direct ECDSA Key Generation for ECIES
===============================================

1. Generating ECDSA key pair (P-256)...
   Generated ECDSA key (P-256)

2. Encrypting message with ECIES...
   Original: Sensitive data for ECIES encryption (35 bytes)
   Ciphertext size: 128 bytes

3. Decrypting with private key...
   Decrypted: Sensitive data for ECIES encryption
   Success: true
```

## Key Concepts

### Ephemeral Keys

ECIES uses a different ephemeral key pair for each encryption. This provides:
- **Non-deterministic encryption** - Same plaintext produces different ciphertexts
- **A separate AES key for each message** - The key is derived from that message's ephemeral key

### Elliptic Curves

Supported curves with their security levels and key sizes:

| Curve | Bits | Public Key Size | Use Case |
|-------|------|-----------------|----------|
| P-256 | 128-bit security | 65 bytes | Standard web/IoT |
| P-384 | 192-bit security | 97 bytes | High security requirements |
| P-521 | 256-bit security | 133 bytes | Government/military grade |

### Ciphertext Structure

The encrypted output has a specific structure:

```
[Ephemeral Public Key || Nonce || Tag || Ciphertext]
```

- **Ephemeral Public Key**: Uncompressed EC point (65/97/133 bytes for P-256/P-384/P-521)
- **Nonce**: 12 bytes (GCM standard)
- **Tag**: 16 bytes (GCM authentication tag)
- **Ciphertext**: Encrypted message (same size as plaintext)

**Total overhead: 93-161 bytes** depending on curve

### Additional Authenticated Data (AAD)

ECIES supports AAD to authenticate metadata without encrypting it:

```go
// Encrypt with AAD
ciphertext, _ := ecies.Encrypt(rand.Reader, pubKey, message, []byte("context-info"))

// Decrypt with same AAD (must match!)
plaintext, _ := ecies.Decrypt(privKey, ciphertext, []byte("context-info"))

// Decrypt with different AAD fails
_, err := ecies.Decrypt(privKey, ciphertext, []byte("wrong-context"))
// Error: decryption failed (authentication error)
```

## Use Cases

### 1. End-to-End Encryption
Encrypt messages for specific recipients who hold the private key:
- Email encryption
- Chat applications
- Messaging systems

### 2. Document Encryption
Encrypt sensitive documents that only specific parties can access:
- Medical records
- Financial documents
- Classified information

### 3. Key Exchange
Use ECIES to securely transmit symmetric keys:
- Session key establishment
- Protocol initialization
- Key distribution

### 4. Multi-Party Communication
Enable secure communication in group settings:
- Each participant has a public/private key pair
- Senders encrypt to each recipient's public key
- Recipients decrypt with their private key

## Security Properties

### Strengths

1. **Authenticated Encryption** - AES-256-GCM provides both confidentiality and authenticity
2. **Per-Message Keys** - Each message is encrypted under its own derived AES key
3. **IND-CPA Secure** - Non-deterministic encryption
4. **Standard Curves** - NIST P-256/384/521 are standardized and well-analyzed
5. **Key Derivation** - HKDF is a modern, tested KDF

### Limitations

1. **Computational Cost** - Requires ECDH computation on every encryption
2. **Ciphertext Expansion** - 93-161 bytes of overhead per message
3. **Single Recipient** - Not suitable for broadcast (use symmetric encryption instead)
4. **No Key Recovery** - Lost private key = permanently inaccessible data

## Performance Characteristics

Run the package benchmarks to measure your hardware:

```bash
go test ./pkg/crypto/ecies -run '^$' -bench . -benchmem
```

P-256 is the fastest of the three curves and P-521 is the slowest.

## API Reference

### Encrypt

```go
func Encrypt(random io.Reader, publicKey *ecdsa.PublicKey,
             plaintext, aad []byte) ([]byte, error)
```

Encrypts plaintext using ECIES with the recipient's public key.

**Parameters:**
- `random`: Must not be nil; pass `rand.Reader`
- `publicKey`: Recipient's ECDSA public key
- `plaintext`: Data to encrypt (cannot be nil, may be empty)
- `aad`: Additional authenticated data (optional, can be nil)

**Returns:** Encrypted data or error

### Decrypt

```go
func Decrypt(privateKey *ecdsa.PrivateKey, ciphertext, aad []byte) ([]byte, error)
```

Decrypts ECIES ciphertext using the recipient's private key.

**Parameters:**
- `privateKey`: Recipient's ECDSA private key
- `ciphertext`: Encrypted data from Encrypt()
- `aad`: Additional authenticated data (must match encryption)

**Returns:** Decrypted plaintext or error

## Common Patterns

### Pattern 1: Simple Message Encryption

```go
// Sender
ciphertext, err := ecies.Encrypt(rand.Reader, recipientPub, message, nil)

// Recipient
plaintext, err := ecies.Decrypt(recipientPriv, ciphertext, nil)
```

### Pattern 2: Context-Authenticated Encryption

```go
// Sender - encrypt transaction details
context := []byte("transaction-" + transactionID)
ciphertext, err := ecies.Encrypt(rand.Reader, recipientPub, message, context)

// Recipient - decrypt and verify context
plaintext, err := ecies.Decrypt(recipientPriv, ciphertext, context)
```

### Pattern 3: Key Wrapping

```go
// Wrap a symmetric key with ECIES
symmetricKey := make([]byte, 32) // AES-256 key
ciphertext, err := ecies.Encrypt(rand.Reader, recipientPub, symmetricKey, nil)

// Unwrap
unwrappedKey, err := ecies.Decrypt(recipientPriv, ciphertext, nil)
```

### Pattern 4: Backend-Managed Encryption

```go
ctx := context.Background()

// Create a software backend; storage.New() keeps the keys in memory
backend, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})

attrs := &types.KeyAttributes{
	CN:            "recipient",
	KeyType:       types.KeyTypeEncryption,
	StoreType:     types.StoreSoftware,
	KeyAlgorithm:  x509.ECDSA,
	ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
}

// Generate and store the key
key, err := backend.GenerateKey(ctx, attrs)

// Encrypt using the public key
pubKey := &key.(*ecdsa.PrivateKey).PublicKey
ciphertext, err := ecies.Encrypt(rand.Reader, pubKey, message, nil)

// Decrypt using the stored private key
stored, err := backend.GetKey(ctx, attrs)
plaintext, err := ecies.Decrypt(stored.(*ecdsa.PrivateKey), ciphertext, nil)
```

## Comparison: ECIES vs RSA-OAEP

| Aspect | ECIES | RSA-OAEP |
|--------|-------|----------|
| Key Size | 256-521 bits | 2048-4096 bits |
| Public Key Size | 65-133 bytes | 256-512 bytes |
| Ciphertext Size | Plaintext + 93-161 bytes | 256-512 bytes (the modulus size) |
| Encryption Speed | Fast | Fast |
| Decryption Speed | Fast | Slower |
| Computational Cost | Moderate | High |
| Post-Quantum Safe | No | No |
| Standardization | SECG/NIST | PKCS#1 |

**ECIES is preferred for:**
- IoT and embedded systems (smaller keys)
- High-frequency decryption (faster private key operation)
- Mobile applications (lower computational cost)

**RSA-OAEP is preferred for:**
- Compatibility with existing systems

## Testing and Validation

The tests and benchmarks are in the package, not in the examples. Run the tests with `make test-ecies`.

See `pkg/crypto/ecies/ecies_test.go` for extensive test coverage including:
- All supported curves
- Various message sizes
- AAD validation
- Error conditions
- Corrupted ciphertext handling
- Stress testing

## Troubleshooting

### "failed to parse ephemeral public key"
- Ciphertext is corrupted
- The private key is on a different curve than the one used for encryption
- Ciphertext size mismatch

### "decryption failed (authentication error)"
- Wrong AAD provided to Decrypt
- Ciphertext has been tampered with
- Wrong private key for decryption

### "ciphertext too short"
- Invalid ciphertext format
- Truncated ciphertext
- Random data passed as ciphertext

## References

- [NIST FIPS 186-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf) - Digital Signature Standard
- [SEC 2: Recommended Elliptic Curve Domain Parameters](https://www.secg.org/sec2-v0.3.pdf)
- [RFC 5869 - HMAC-based Extract-and-Expand Key Derivation Function](https://tools.ietf.org/html/rfc5869)
- [NIST SP 800-38D - GALOIS/COUNTER MODE](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)
