# go-xkms

[![Go Version](https://img.shields.io/badge/Go-1.27.5-blue.svg)](https://golang.org)
[![AGPL-3.0 License](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Commercial License](https://img.shields.io/badge/license-Commercial-green.svg)](LICENSE-COMMERCIAL.md)

A secure cryptographic key and certificate management solution for on-prem, hybrid, and/or cloud.

## Features at a Glance

- **Pluggable Backends**: Software, PKCS#11, TPM2, AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault, Phone
- **Complete Key Management**: Generate, store, retrieve, rotate, and delete keys (RSA, ECDSA, Ed25519, AES)
- **Symmetric Encryption**: AES-GCM (128/192/256-bit) with AEAD safety support across all backends
- **Certificate Operations**: Full X.509 certificate lifecycle including chains and CRL support
- **Crypto Operations**: Sign, verify, encrypt, decrypt with standard Go interfaces
- **Thread-Safe**: Safe for concurrent operations with proper synchronization
- **Well-Tested**: unit and integration suites, with a CI coverage gate
- **Pluggable Architecture**: Easy to add custom backends and storage implementations
- **Unified Service API**: Simple API that abstracts backend complexity

## Overview

**go-xkms** provides a unified interface for managing cryptographic keys and certificates across multiple backend types, from simple file-based storage to hardware security modules and cloud KMS services.

### Core Focus

- **Keys**: Generate, store, retrieve, rotate cryptographic keys
- **Certificates**: Manage X.509 certificates, chains, and CRLs
- **Backends**: Pluggable storage (PKCS#8, PKCS#11, TPM2, Cloud KMS)
- **Standards**: PKCS#8, PEM, X.509, CRL formats

### Design Principles

- **Clean Architecture**: Clear separation of concerns, interface-based design
- **Unified Service API**: Single API for all backends - no leaky abstractions
- **Thread-Safe**: Safe for concurrent operations
- **Well-Tested**: unit and integration suites, with a CI coverage gate

---

## Features

### Key Management

- **Asymmetric Keys**: RSA (2048/3072/4096), ECDSA (P-256/P-384/P-521), Ed25519
- **Symmetric Keys**: AES-GCM (128/192/256-bit) with authenticated encryption
- **Storage**: Secure storage with optional password encryption
- **Operations**: Sign, verify, encrypt, decrypt (both asymmetric and symmetric)
- **Rotation**: Rotation adds a new current key version and keeps every older version enabled, so existing signatures and ciphertext still verify and decrypt; an older version is disabled or retired (its key deleted) only on request
- **Multiple Backends**: PKCS#8, AES, PKCS#11 (HSM), TPM2, AWS/GCP/Azure KMS, Vault

### Certificate Management

- **CRUD Operations**: Store, retrieve, delete certificates
- **Certificate Chains**: Build and validate certificate chains
- **CRL Support**: Certificate Revocation List management
- **Validation**: Certificate verification with configurable options
- **Revocation Checking**: Check if certificates are revoked
- **Hardware Storage**: Native PKCS#11 HSM and TPM2 NV RAM certificate storage
- **Hybrid Mode**: Automatic failover between hardware and external storage

### Cryptographic Operations

- **Signing**: All asymmetric key types with multiple hash algorithms
- **Verification**: Multi-algorithm signature verification
- **Asymmetric Encryption**: RSA encryption with PKCS1v15, PSS and OAEP padding
- **Symmetric Encryption**: AES-GCM authenticated encryption with additional data (AEAD)
- **TLS Integration**: Easy TLS certificate configuration
- **Standard Interfaces**: Implements `crypto.Signer` and `crypto.Decrypter`

### Backend Support

True backends support **all three** operation types: asymmetric, symmetric, and sealing.

| Backend | Asymmetric | Symmetric | Sealing | Description |
|---------|:----------:|:---------:|:-------:|-------------|
| **Software** | ✓ | ✓ | ✓ | File-based keys using PKCS#8 + AES/ChaCha20 |
| **PKCS#11** | ✓ | ✓ | ✓ | Hardware Security Modules |
| **TPM2** | ✓ | ✓ | ✓ | Trusted Platform Module |
| **AWS KMS** | ✓ | ✓ | ✓ | Amazon Key Management Service |
| **GCP KMS** | ✓ | ✓ | ✓ | Google Cloud KMS |
| **Azure Key Vault** | ✓ | ✓ | ✓ | Azure Key Vault |
| **HashiCorp Vault** | ✓ | ✓ | ✓ | Vault Transit Engine |

### Convenience Libraries

Building blocks and specialized cryptographic libraries:

| Package | Purpose | Operations |
|---------|---------|------------|
| **PKCS#8** | Asymmetric key operations | RSA, ECDSA, Ed25519, X25519 |
| **AES** | Symmetric encryption | AES-GCM (128/192/256-bit) |
| **Quantum** | Post-quantum cryptography | ML-KEM key encapsulation, ML-DSA signatures |
| **Threshold** | Secret sharing | Shamir's Secret Sharing, threshold signatures |
| **DKEK** | Device Key Encryption Key | Backend-agnostic key wrapping with Shamir's Secret Sharing |

---

## Client Interfaces

go-xkms provides **5 client interfaces** for accessing key and certificate operations:

| Interface | Protocol | Coverage | Status | Use Case |
|-----------|----------|----------|--------|----------|
| **REST** | HTTP/HTTPS | 100% (17/17) | Complete | Web services, language-agnostic |
| **gRPC** | gRPC/Protobuf | 100% (17/17) | Complete | High-performance RPC |
| **QUIC** | HTTP/3 over QUIC | 100% (17/17) | Complete | Low-latency, UDP-based |
| **CLI** | Command-line | 100% (17/17) | Complete | Interactive, scripts |
| **MCP** | JSON-RPC | 100% (17/17) | Complete | Model Context Protocol |

All interfaces expose the complete KeyStore API for keys and certificates — each transport is served from the same `Servicer` interface (`pkg/api/transport/servicer.go`), which is what keeps them in step. See [docs/architecture/api-specifications.md](docs/architecture/api-specifications.md) for per-protocol method coverage.

### Interface Examples

**CLI (Command Line):**
```bash
# Key Management (the key ID is positional)
xkmsctl key generate my-key --key-algorithm rsa --key-size 2048
xkmsctl key generate signing-key --key-algorithm ecdsa --curve P-256
xkmsctl key generate ed-key --key-algorithm ed25519
xkmsctl key list
xkmsctl key get my-key
xkmsctl key delete my-key
xkmsctl key rotate my-key

# Certificate Management
xkmsctl cert list
xkmsctl cert get my-key
xkmsctl cert delete my-key

# Admin Management (--method fido2 is the default; mtls is also supported)
xkmsctl admin status
xkmsctl admin create admin@example.com --display-name "Admin"
xkmsctl admin create admin@example.com --method mtls --cert-file client.pem
xkmsctl admin list
xkmsctl admin get admin@example.com
xkmsctl admin disable admin@example.com
xkmsctl admin enable admin@example.com

# FIDO2 Operations (external hardware security keys)
xkmsctl fido2 list-devices   # List connected security keys
xkmsctl fido2 info           # Show device information

# Backend Information
xkmsctl backends list          # List available backends
xkmsctl backends info software # Show one backend's capabilities
```

**REST API:**

The REST port is TLS, so these are `https`. `-k` accepts a development root; a
real deployment passes `--cacert`. Every `/api/v1` route requires
authentication — supply a bearer token or a client certificate. Only `/health*`
and the discovery endpoints are public.

```bash
# Generate a key
curl -k -X POST https://localhost:8443/api/v1/keys \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"key_id": "my-key", "key_type": "rsa", "key_size": 2048}'

# List keys
curl -k -H "Authorization: Bearer $TOKEN" https://localhost:8443/api/v1/keys

# Get a key's public info
curl -k -H "Authorization: Bearer $TOKEN" https://localhost:8443/api/v1/keys/my-key

# Sign data
curl -k -X POST https://localhost:8443/api/v1/keys/my-key/sign \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"data": "SGVsbG8gV29ybGQ=", "hash": "sha256"}'

# Health check -- at the root, not under /api/v1, and needs no auth
curl -k https://localhost:8443/health
```

**gRPC:**
```go
import pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"

conn, _ := grpc.Dial("localhost:9443", grpc.WithInsecure())
client := pb.NewXKMSServiceClient(conn)

// Generate key
resp, _ := client.GenerateKey(ctx, &pb.GenerateKeyRequest{
    KeyId:   "my-key",
    KeyType: pb.KeyType_KEY_TYPE_RSA,
    KeySize: 2048,
})

// List keys
keys, _ := client.ListKeys(ctx, &pb.ListKeysRequest{})
```

**MCP (Model Context Protocol - for AI assistants):**
```json
{"jsonrpc": "2.0", "method": "xkms.generateKey",
 "params": {"key_id": "my-key", "key_type": "rsa", "key_size": 2048}, "id": 1}

{"jsonrpc": "2.0", "method": "xkms.listKeys", "params": {}, "id": 2}

{"jsonrpc": "2.0", "method": "xkms.sign",
 "params": {"key_id": "my-key", "data": "base64data", "hash": "sha256"}, "id": 3}
```

**QUIC (HTTP/3 - low latency UDP-based):**
```bash
# Same REST API over QUIC/HTTP3 (8444/udp)
curl -k --http3 -H "Authorization: Bearer $TOKEN" https://localhost:8444/api/v1/keys

# Health check -- at the root, not under /api/v1
curl -k --http3 https://localhost:8444/health
```

---

## Installation

### As a Library

```bash
go get github.com/jeremyhahn/go-xkms
```

### As a Server

```bash
# Build the CLI (pure Go, no CGO)
make build-cli

# Build the server (uses a Docker builder image for the CGO dependencies)
make build-server

# Copy binaries to system path
sudo cp bin/xkmsd bin/xkmsctl /usr/bin/
```

`make build-server` builds inside a container because the daemon links CGO
dependencies. `make build-local` builds everything on the host instead, if you
have the development packages installed.

See [deploy/README.md](deploy/README.md) for systemd and OpenRC service installation.

---

## Server Quick Start

**xkmsd refuses to start with an insecure configuration.** Before serving, it
checks `config.ComplianceGaps()` and exits if encryption-at-rest, TLS,
authentication or a CA is missing — there is no override flag. The config below
satisfies all four. Nothing needs provisioning up front: the embedded CA mints
the daemon's own TLS certificate on first start.

### 1. Write a Configuration File

Save this as `xkmsd.yaml`. It is the shipped development configuration
([configs/xkmsd-dev.yaml](configs/xkmsd-dev.yaml)) with REST enabled, and it
starts as-is:

```yaml
server:
  host: "127.0.0.1"
  rest_port: 8443
  grpc_port: 9443
  quic_port: 8444
  mcp_port: 8445

protocols:
  unix: true      # xkmsctl's default transport
  rest: true      # needed for the curl check in step 4
  grpc: false
  quic: false
  mcp: false

unix:                       # the node's TLS listener, behind its auth chain
  socket_path: "xkms-data/xkms.sock"

# --- the four settings the compliance gate requires ---

tls:
  enabled: true

auth:
  enabled: true
  type: "adaptive"          # must not be "", "none" or "noop"

barrier:
  enabled: true
  strategy: "passphrase"   # never auto-unseals from configuration; see below

# Embedded certificate authority. On first start xkmsd creates this root,
# issues its own TLS server certificate from it, and persists both under
# storage.path. A development root -- do not trust it anywhere.
ca:
  identity:
    - subject:
        cn: "xkms Development Root CA"
        organization: "go-xkms"
      valid: 10
      keys:
        - algorithm: "ECDSA"
          ecc:
            curve: "P-256"
          hash: "SHA-256"
          key_type: "CA"
      keystore-type: "software"
      is-root: true
  selected-ca: 0
  default-validity-days: 365

# --- storage and backends ---

storage:
  backend: "file"
  path: "xkms-data/storage"

default_backend: "software"

backends:
  software:
    enabled: true
    path: "xkms-data/keys"

logging:
  level: "info"
  format: "text"
```

There is no config-sourced boot-time barrier secret: a software strategy
(passphrase/shamir) never auto-unseals from configuration, matching
go-qrdb's own `SealConfig`, which carries no such field either. `xkmsd init`
provisions the barrier; after every restart an operator unseals the node
through go-qrdb's own barrier surface (xkms does not re-expose it). For unattended auto-unseal,
configure a hardware seal strategy instead (`barrier.strategy: "tpm2"` or
`"pkcs11"`).

### 2. Provision the Deployment

`xkmsd init` performs the whole bootstrap ceremony in one call — barrier,
credentials, and the administrator identity. Both PINs are required:

```bash
xkmsd init --config xkmsd.yaml \
  --so-pin "$SO_PIN" \
  --user-pin "$USER_PIN" \
  --hostname localhost
```

It reports the SPKI pin of the server certificate, which is what clients use to
pin their first connection. The default `--barrier-strategy` is `passphrase`;
`shamir` (with `--shares` and `--threshold`), `tpm2`, `pkcs11` and the cloud KMS
strategies are also available. The default login factor for the administrator is
`mtls` — pass `--admin-factor` to enroll something else, such as a FIDO2
security key.

The canonical `XKMS_*` environment variables (`XKMS_SO_PIN`, `XKMS_USER_PIN`,
`XKMS_BARRIER_STRATEGY`, …) are equivalent to the flags. Run
`xkmsd init --help` for the full list.

### 3. Start the Server

```bash
# Direct execution
xkmsd --config xkmsd.yaml

# Or via systemd (after installing service files)
sudo systemctl start xkmsd
```

`--config` defaults to `/etc/xkms/xkmsd.yaml` when not given. If the daemon
exits immediately, read the `gaps` field in the error — each entry names the
exact configuration key to turn on.

### 4. Verify the Server is Running

```bash
# Health check. The endpoint is /health at the root, not under /api/v1,
# and the port is TLS -- so https, and -k to accept the development root.
curl -k https://localhost:8443/health

# Kubernetes-style probes are also served, unauthenticated
curl -k https://localhost:8443/health/ready

# List keys via CLI (defaults to the unix transport and xkms-data/xkms.sock,
# so run this from the same directory as the config)
xkmsctl key list

# Generate a test key. The key ID is positional.
xkmsctl key generate test-key --key-algorithm rsa --key-size 2048
```

---

## Quick Start (Library Usage)

go-xkms provides two API patterns depending on your use case:

| API | Function | Use Case |
|-----|----------|----------|
| **`xkms.New()`** | Creates a single KeyStore instance | Libraries, embedded use, explicit resource management |
| **`xkms.Initialize()`** | Sets up global service with multiple backends | Server applications, multi-backend scenarios |

### Pattern 1: Direct KeyStore (Recommended for Libraries)

Use `xkms.New()` when you need a single keystore instance with explicit lifecycle management:

```go
package main

import (
    "crypto"
    "crypto/rand"
    "log"

    "github.com/jeremyhahn/go-xkms/pkg/backend/software"
    "github.com/jeremyhahn/go-xkms/pkg/xkms"
    "github.com/jeremyhahn/go-xkms/pkg/storage/file"
    "github.com/jeremyhahn/go-xkms/pkg/types"
)

func main() {
    // 1. Create storage backends
    keyStorage, err := file.New("./keys")
    if err != nil {
        log.Fatal(err)
    }
    certStorage, err := file.New("./certs")
    if err != nil {
        log.Fatal(err)
    }

    // 2. Create the software backend (supports all operations: keys, encryption, sealing)
    backend, err := software.NewBackend(&software.Config{
        KeyStorage: keyStorage,
    })
    if err != nil {
        log.Fatal(err)
    }
    defer backend.Close()

    // 3. Create the KeyStore
    ks, err := xkms.New(&xkms.Config{
        Backend:     backend,
        CertStorage: certStorage,
    })
    if err != nil {
        log.Fatal(err)
    }
    defer ks.Close()

    // 4. Generate a key
    attrs := &types.KeyAttributes{
        CN:        "my-signing-key",
        KeyType:   types.KeyTypeSigning,
        StoreType: types.StoreSoftware,
        RSAAttributes: &types.RSAAttributes{
            KeySize: 2048,
        },
    }

    key, err := ks.GenerateRSA(attrs)
    if err != nil {
        log.Fatal(err)
    }

    // 5. Use the key for signing
    signer, err := ks.Signer(attrs)
    if err != nil {
        log.Fatal(err)
    }

    data := []byte("Hello, World!")
    signature, err := signer.Sign(rand.Reader, data, crypto.SHA256)
    if err != nil {
        log.Fatal(err)
    }

    log.Printf("Generated signature: %x...", signature[:16])
}
```

### Pattern 2: Global Service (Recommended for Servers)

Use `xkms.Initialize()` for server applications that need multiple backends with global access:

```go
package main

import (
    "crypto"
    "log"

    "github.com/jeremyhahn/go-xkms/pkg/backend/software"
    "github.com/jeremyhahn/go-xkms/pkg/xkms"
    "github.com/jeremyhahn/go-xkms/pkg/storage/file"
    "github.com/jeremyhahn/go-xkms/pkg/types"
)

func main() {
    // 1. Create storage and backend
    keyStorage, _ := file.New("./keys")
    certStorage, _ := file.New("./certs")

    // Software backend supports asymmetric keys, symmetric encryption, and sealing
    softwareBackend, _ := software.NewBackend(&software.Config{KeyStorage: keyStorage})
    softwareKS, _ := xkms.New(&xkms.Config{
        Backend:     softwareBackend,
        CertStorage: certStorage,
    })

    // 2. Initialize the global service
    err := xkms.Initialize(&xkms.ServiceConfig{
        Backends: map[string]xkms.KeyStore{
            "software": softwareKS,
        },
        DefaultBackend: "software",
    })
    if err != nil {
        log.Fatal(err)
    }
    defer xkms.Close()

    // 3. Use global functions - keys are referenced as "backend:keyid" or just "keyid" for default
    attrs := &types.KeyAttributes{
        CN:        "server-key",
        KeyType:   types.KeyTypeSigning,
        StoreType: types.StoreSoftware,
        RSAAttributes: &types.RSAAttributes{KeySize: 2048},
    }

    _, err = xkms.GenerateKey(attrs)
    if err != nil {
        log.Fatal(err)
    }

    // Sign using the global service
    signature, err := xkms.Sign("server-key", []byte("data"), &xkms.SignOptions{
        Hash: crypto.SHA256,
    })
    if err != nil {
        log.Fatal(err)
    }

    log.Printf("Signature: %x...", signature[:16])

    // List available backends
    backends := xkms.Backends()
    log.Printf("Available backends: %v", backends)
}
```

### Symmetric Encryption Example

```go
package main

import (
    "log"

    "github.com/jeremyhahn/go-xkms/pkg/backend/software"
    "github.com/jeremyhahn/go-xkms/pkg/xkms"
    "github.com/jeremyhahn/go-xkms/pkg/storage/file"
    "github.com/jeremyhahn/go-xkms/pkg/types"
)

func main() {
    // Setup - software backend supports both asymmetric and symmetric operations
    keyStorage, _ := file.New("./keys")
    certStorage, _ := file.New("./certs")
    backend, _ := software.NewBackend(&software.Config{KeyStorage: keyStorage})
    defer backend.Close()

    ks, _ := xkms.New(&xkms.Config{
        Backend:     backend,
        CertStorage: certStorage,
    })
    defer ks.Close()

    // Generate AES-256-GCM key
    attrs := &types.KeyAttributes{
        CN:                 "encryption-key",
        KeyType:            types.KeyTypeEncryption,
        StoreType:          types.StoreSoftware,
        SymmetricAlgorithm: types.SymmetricAES256GCM,
    }

    _, err := ks.GenerateSymmetricKey(attrs)
    if err != nil {
        log.Fatal(err)
    }

    // Encrypt data
    encrypter, err := ks.SymmetricEncrypter(attrs)
    if err != nil {
        log.Fatal(err)
    }

    plaintext := []byte("sensitive data")
    ciphertext, err := encrypter.Encrypt(plaintext, nil)
    if err != nil {
        log.Fatal(err)
    }

    // Decrypt data
    decrypted, err := encrypter.Decrypt(ciphertext, nil)
    if err != nil {
        log.Fatal(err)
    }

    log.Printf("Decrypted: %s", decrypted)
}
```

For more examples, see the [examples/](examples/) directory and [go-xkey/docs/usage/getting-started.md](https://github.com/automate-the-things/go-xkey/blob/main/docs/usage/getting-started.md).

---

## xKMS Service API

The `xkms` package provides a simplified service API that abstracts backend complexity. After initialization, you can use simple function calls without managing KeyStore instances directly.

### Service Functions Overview

```go
import "github.com/jeremyhahn/go-xkms/pkg/xkms"

// Initialization
xkms.Initialize(config)     // Initialize with backends
xkms.IsInitialized()        // Check if initialized
xkms.Close()                // Close all backends
xkms.Reset()                // Reset for testing

// Backend Access
xkms.GetBackend("pkcs8")    // Get specific backend
xkms.DefaultBackend()       // Get default backend
xkms.Backends()             // List all backend names

// Key Operations (use key references like "my-key" or "backend:my-key")
xkms.GenerateKey(attrs)              // Generate key on default backend
xkms.GenerateKeyWithBackend("tpm2", attrs)  // Generate on specific backend
xkms.KeyByID("my-key")               // Get key by ID
xkms.DeleteKey("my-key")             // Delete key
xkms.RotateKey("my-key")             // Rotate key
xkms.ListKeys()                      // List all keys
xkms.ListKeys("pkcs8")               // List keys from specific backend

// Crypto Operations
xkms.Signer("my-key")                // Get crypto.Signer
xkms.Decrypter("my-key")             // Get crypto.Decrypter
xkms.Sign("my-key", data, opts)      // Sign data
xkms.Verify("my-key", data, sig, opts)  // Verify signature

// Symmetric Encryption
xkms.GenerateSymmetricKey("aes", attrs)  // Generate symmetric key
xkms.GetSymmetricKey("my-aes-key")       // Get symmetric key
xkms.Encrypt("my-aes-key", data, opts)   // Encrypt data
xkms.Decrypt("my-aes-key", encrypted, opts)  // Decrypt data

// Certificate Operations
xkms.SaveCertificate("my-key", cert)
xkms.Certificate("my-key")
xkms.DeleteCertificate("my-key")
xkms.ListCertificates()
xkms.SaveCertificateChain("my-key", chain)
xkms.CertificateChain("my-key")
xkms.CertificateExists("my-key")

// TLS Operations
xkms.GetTLSCertificate("my-key")     // Get tls.Certificate

// Sealing Operations (hardware-backed encryption)
xkms.Seal(ctx, data, opts)           // Seal with default backend
xkms.SealWithBackend(ctx, "tpm2", data, opts)
xkms.Unseal(ctx, sealed, opts)       // Unseal data
xkms.CanSeal()                       // Check if sealing supported

// Import/Export Operations
xkms.GetImportParameters(backend, attrs, algorithm)
xkms.WrapKey(backend, keyMaterial, params)
xkms.UnwrapKey(backend, wrapped, params)
xkms.ImportKey(backend, attrs, wrapped)
xkms.ExportKey("my-key", algorithm)
xkms.CopyKey("source:my-key", "dest-backend", attrs)
```

### Key Reference Format

Keys can be referenced in two formats:
- `"my-key"` - Uses the default backend
- `"backend:my-key"` - Uses a specific backend (e.g., `"tpm2:signing-key"`)

### Complete Example: Key Generation and Signing

```go
package main

import (
    "crypto"
    "crypto/x509"
    "log"

    "github.com/jeremyhahn/go-xkms/pkg/backend/software"
    "github.com/jeremyhahn/go-xkms/pkg/xkms"
    "github.com/jeremyhahn/go-xkms/pkg/storage/file"
    "github.com/jeremyhahn/go-xkms/pkg/types"
)

func main() {
    // 1. Setup storage and backend
    keyStorage, _ := file.New("./keys")
    certStorage, _ := file.New("./certs")
    backend, _ := software.NewBackend(&software.Config{KeyStorage: keyStorage})

    ks, _ := xkms.New(&xkms.Config{
        Backend:     backend,
        CertStorage: certStorage,
    })

    // 2. Initialize global service (for server applications)
    err := xkms.Initialize(&xkms.ServiceConfig{
        Backends:       map[string]xkms.KeyStore{"software": ks},
        DefaultBackend: "software",
    })
    if err != nil {
        log.Fatal(err)
    }
    defer xkms.Close()

    // 3. Generate an RSA key
    attrs := &types.KeyAttributes{
        CN:           "my-signing-key",
        KeyType:      types.KeyTypeSigning,
        StoreType:    types.StoreSoftware,
        KeyAlgorithm: x509.RSA,
        RSAAttributes: &types.RSAAttributes{
            KeySize: 2048,
        },
    }

    key, err := xkms.GenerateKey(attrs)
    if err != nil {
        log.Fatal(err)
    }
    log.Printf("Generated key: %T", key)

    // 4. Sign some data
    data := []byte("Hello, World!")
    signature, err := xkms.Sign("my-signing-key", data, &xkms.SignOptions{
        Hash: crypto.SHA256,
    })
    if err != nil {
        log.Fatal(err)
    }
    log.Printf("Signature: %x", signature[:16])

    // 5. Verify the signature
    err = xkms.Verify("my-signing-key", data, signature, &types.VerifyOpts{
        Hash: crypto.SHA256,
    })
    if err != nil {
        log.Fatal("Verification failed:", err)
    }
    log.Println("Signature verified!")
}
```

### Certificate Management

```go
// Store a certificate
cert := &x509.Certificate{...}
if err := ks.SaveCert("example.com", cert); err != nil {
    log.Fatal(err)
}

// Retrieve a certificate
cert, err := ks.GetCert("example.com")
if err != nil {
    log.Fatal(err)
}

// Store a certificate chain
chain := []*x509.Certificate{leafCert, intermediateCert, rootCert}
if err := ks.SaveCertChain("example.com", chain); err != nil {
    log.Fatal(err)
}
```

---

## Architecture

### Package Structure

```
go-xkms/
├── pkg/
│   ├── storage/           # Storage interfaces
│   │   ├── file/          # File-based storage
│   │   └── memory/        # In-memory storage
│   │
│   ├── backend/           # Backend interface & types
│   │   ├── pkcs8/         # PKCS#8 file backend
│   │   ├── pkcs11/        # HSM backend
│   │   ├── awskms/        # AWS KMS backend
│   │   ├── gcpkms/        # GCP KMS backend
│   │   ├── azurekv/       # Azure Key Vault backend
│   │   └── vault/         # HashiCorp Vault backend
│   │
│   ├── tpm2/              # TPM2 implementation
│   │
│   ├── encoding/          # PKCS#8 & PEM encoding
│   ├── verification/      # Signature verification
│   ├── signing/           # Enhanced signer
│   ├── opaque/            # OpaqueKey wrapper
│   ├── dkek/              # Device Key Encryption Key
│   │
│   ├── xkms/              # Composite KeyStore
│   └── certstore/         # Certificate Store
│
├── examples/              # Usage examples
└── test/
    └── integration/       # Integration test suite
```

### Design Pattern

```
┌─────────────┐
│  KeyStore   │  Composite:
│             │  - Backend (keys)
│             │  - CertStorage (certificates)
└──────┬──────┘
       │
       ├──────> Backend Interface
       │        ├── PKCS#8 (file-based)
       │        ├── PKCS#11 (HSM)
       │        ├── TPM2
       │        ├── Cloud KMS (AWS/GCP/Azure)
       |        ├── HashiCorp Vault
       │        └── Custom implementation
       │
       └──────> CertificateStorage Interface
                ├── File storage
                ├── Memory Storage
                └── Custom adapters (interface compatible with go-objstore)
```

---


## Examples

The `examples/` directory contains comprehensive usage examples:

- **basic/** - Key generation and storage
- **signing/** - Signing and verification
- **certificates/** - CA creation, certificate issuance, chain management
- **tls/** - TLS server and client setup
- **advanced/** - Key rotation, concurrent operations

See [examples/README.md](examples/README.md) for details.

---

## Security Considerations

### Password Protection

PKCS#8 backend supports password-protected key storage:

```go
attrs.Password = []byte("secure-password")
key, err := ks.GenerateRSA(attrs)
```

### Hardware-Backed Keys

For production environments, use HSM or TPM backends:

```go
// PKCS#11 (HSM)
backend, err := pkcs11.New(&pkcs11.Config{
    Library: "/usr/lib/softhsm/libsofthsm2.so",
    // ...
})

// TPM2
backend, err := tpm2.New(&tpm2.Config{
    Device: "/dev/tpmrm0",
    // ...
})
```

### Cloud KMS

For cloud deployments:

```go
// AWS KMS
backend, err := awskms.New(&awskms.Config{
    Region: "us-east-1",
    // ...
})

// GCP KMS
backend, err := gcpkms.New(&gcpkms.Config{
    ProjectID: "my-project",
    // ...
})

// Azure Key Vault
backend, err := azurekv.New(&azurekv.Config{
    VaultURL: "https://my-vault.vault.azure.net/",
    // ...
})

// HashiCorp Vault
backend, err := vault.New(&vault.Config{
    Address: "https://vault.example.com:8200",
    // ...
})
```

---

## Documentation

### API Documentation

Full API documentation is available via GoDoc:

```bash
go doc github.com/jeremyhahn/go-xkms/pkg/xkms
go doc github.com/jeremyhahn/go-xkms/pkg/backend
go doc github.com/jeremyhahn/go-xkms/pkg/certstore
```

### Detailed Guides

Comprehensive documentation is available in the [docs/](docs/) directory:

- [Getting Started Guide](https://github.com/automate-the-things/go-xkey/blob/main/docs/usage/getting-started.md) - Step-by-step guide to using go-xkms
- [Certificate Authority](docs/certificate-authority/architecture.md) - CA module, certificate lifecycle, and ACME
- [Hardware Certificate Storage](docs/certificate-authority/engineering.md#hardware-certificate-storage--pkgstoragehardware) - Storing certificates in PKCS#11 and TPM2 modules
- [Backend Guide](docs/crypto-backends/) - Backend-specific configuration and usage
- [Datastore](docs/datastore/) - Storage interfaces and abstraction layer
- [Testing Guide](docs/testing/) - Running tests and writing new tests
- [Build toggles](docs/crypto-backends/engineering.md#build-toggles) - Build tags and compilation options

### Core Interfaces

**KeyStore** - Main interface for key and certificate operations:
```go
type KeyStore interface {
    // Key operations
    GenerateRSA(attrs *backend.KeyAttributes) (crypto.PrivateKey, error)
    GenerateECDSA(attrs *backend.KeyAttributes) (crypto.PrivateKey, error)
    GenerateEd25519(attrs *backend.KeyAttributes) (crypto.PrivateKey, error)
    GetKey(attrs *backend.KeyAttributes) (crypto.PrivateKey, error)
    DeleteKey(attrs *backend.KeyAttributes) error
    RotateKey(attrs *backend.KeyAttributes) (crypto.PrivateKey, error)

    // Certificate operations
    SaveCert(cn string, cert *x509.Certificate) error
    GetCert(cn string) (*x509.Certificate, error)
    DeleteCert(cn string) error

    // Crypto operations
    Signer(attrs *backend.KeyAttributes) (crypto.Signer, error)
    Decrypter(attrs *backend.KeyAttributes) (crypto.Decrypter, error)
}
```

**Backend** - Interface for key storage backends:
```go
type Backend interface {
    Type() StoreType
    Capabilities() Capabilities
    GenerateKey(attrs *KeyAttributes) (crypto.PrivateKey, error)
    GetKey(attrs *KeyAttributes) (crypto.PrivateKey, error)
    DeleteKey(attrs *KeyAttributes) error
    Signer(attrs *KeyAttributes) (crypto.Signer, error)
    Decrypter(attrs *KeyAttributes) (crypto.Decrypter, error)
    Close() error
}
```

---

## Contributing

This library focuses on cryptographic key and certificate management. Features outside this scope (like event systems, secrets management, or server infrastructure) should be implemented in consuming applications.

### Development Setup

```bash
# Clone the repository
git clone https://github.com/jeremyhahn/go-xkms
cd go-xkms

# Install dependencies
go mod download

# Run unit tests
go test ./pkg/... -cover

# Run integration tests
go test -tags=integration ./test/integration/... -v
```

---

## License

[![AGPL-3.0](https://www.gnu.org/graphics/agplv3-155x51.png)](https://www.gnu.org/licenses/agpl-3.0.html)

go-xkms is available under a **dual-license model**:

### Option 1: GNU Affero General Public License v3.0 (AGPL-3.0)

The open-source version of go-xkms is licensed under the [AGPL-3.0](LICENSE).

**What does this mean?**

- ✓ Free to use, modify, and distribute
- ✓ Perfect for open-source projects
- ⚠️ If you modify and deploy as a network service (SaaS), you **must** disclose your source code
- ⚠️ Derivative works must also be licensed under AGPL-3.0

The AGPL-3.0 requires that if you modify this software and provide it as a service over a network (including SaaS deployments), you must make your modified source code available under the same license.

### Option 2: Commercial License

If you wish to use go-xkms in proprietary software without the source disclosure requirements of AGPL-3.0, a commercial license is available from **Automate The Things, LLC**.

**Commercial License Benefits:**

- ✓ Use in closed-source applications
- ✓ No source code disclosure requirements
- ✓ Modify and keep changes private
- ✓ Professional support and SLA options
- ✓ Custom development available
- ✓ Legal protections and indemnification

**Contact for Commercial Licensing:**

For pricing and commercial licensing inquiries:

licensing@automatethethings.com
<br/>
https://automatethethings.com

See [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md) for more details.

### Choosing the Right License

| Use Case | Recommended License |
|----------|-------------------|
| Open-source projects | AGPL-3.0 |
| Internal use with source disclosure | AGPL-3.0 |
| SaaS/Cloud services (open-source) | AGPL-3.0 |
| Proprietary SaaS products | Commercial |
| Closed-source applications | Commercial |
| Embedded in commercial products | Commercial |
| Need professional support | Commercial |

---

**Copyright (c) 2025 Automate The Things, LLC. All rights reserved.**


## Support

Please consider supporting this project for ongoing success and sustainability. I'm a passionate open source contributor making a professional living creating free, secure, scalable, robust, enterprise grade, distributed systems and cloud native solutions.

I'm also available for international consulting opportunities. Please let me know how I can assist you or your organization in achieving your desired security posture and technology goals.

https://github.com/sponsors/jeremyhahn

https://www.linkedin.com/in/jeremyhahn
