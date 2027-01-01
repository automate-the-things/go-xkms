# go-xkms

[![Go Version][go-badge]][go-site]
[![AGPL-3.0 License][agpl-badge]](LICENSE)
[![Commercial License][commercial-badge]](LICENSE-COMMERCIAL.md)

A secure cryptographic key and certificate management solution for on-prem, hybrid, and/or cloud.

## Features at a Glance

- **Pluggable Backends**: Software, PKCS#11, TPM2, AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault, Phone
- **Complete Key Management**: Generate, store, retrieve, rotate, and delete keys (RSA, ECDSA, Ed25519, AES), with key versions, key state and cross-backend copy
- **Symmetric Encryption**: AES-GCM (128/192/256-bit) and ChaCha20-Poly1305, with the AEAD safety tracker on every backend
- **Certificate Authority**: X.509 certificate lifecycle including chains, CRLs and ACME
- **Crypto Operations**: Sign, verify, encrypt, decrypt with standard Go interfaces
- **Post-Quantum**: ML-KEM key encapsulation and ML-DSA signatures
- **Threshold Signing**: RFC 9591 FROST (`-tags frost`)
- **Attestation**: RFC 9334 evidence, TPM2 quotes, DICE device identity, attested peers
- **Multi-Tenancy**: per-tenant isolation and tenant-scoped keys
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
- **Symmetric Keys**: AES-GCM (128/192/256-bit) and ChaCha20-Poly1305 with authenticated encryption
- **Storage**: Secure storage with optional password encryption
- **Operations**: Sign, verify, encrypt, decrypt (both asymmetric and symmetric)
- **Rotation**: Rotation adds a new current key version and keeps every older version enabled, so existing signatures and ciphertext still verify and decrypt; an older version is disabled or retired (its key deleted) only on request
- **Key State**: Keys are enabled, disabled, revoked or pending deletion, with deletion protection and a per-tenant key quota
- **Multiple Backends**: Software (PKCS#8 + AES/ChaCha20), PKCS#11 (HSM), TPM2, AWS/GCP/Azure KMS, Vault

See [docs/key-management/](docs/key-management/) and [docs/symmetric-aead/](docs/symmetric-aead/).

### Certificate Management

- **CRUD Operations**: Store, retrieve, delete certificates
- **Certificate Chains**: Build and validate certificate chains
- **CRL Support**: Certificate Revocation List management
- **Validation**: Certificate verification with configurable options
- **Revocation Checking**: Check if certificates are revoked
- **Hardware Storage**: Native PKCS#11 HSM and TPM2 NV RAM certificate storage
- **Hybrid Mode**: Automatic failover between hardware and external storage

See [docs/certificate-authority/](docs/certificate-authority/).

### Cryptographic Operations

- **Signing**: All asymmetric key types with multiple hash algorithms. RSA keys sign with PKCS#1 v1.5 by default, or with RSA-PSS on request. RSA-PSS uses the signing hash for both the digest and MGF1. The salt length defaults to the largest salt that fits the key (`rsa.PSSSaltLengthAuto`).
- **Verification**: Multi-algorithm signature verification
- **Asymmetric Encryption**: RSA encryption with PKCS#1 v1.5 or OAEP padding
- **Symmetric Encryption**: AES-GCM authenticated encryption with additional data (AEAD)
- **TLS Integration**: Easy TLS certificate configuration
- **Standard Interfaces**: Implements `crypto.Signer` and `crypto.Decrypter`

### Backend Support

True backends support **all three** operation types: asymmetric, symmetric, and sealing.
Each backend except Software and TPM2 compiles in only under its build tag
(`pkcs11`, `awskms`, `gcpkms`, `azurekv`, `vault`); see
[Build toggles](docs/crypto-backends/engineering.md#build-toggles).

| Backend | Asymmetric | Symmetric | Sealing | Description |
|---------|:----------:|:---------:|:-------:|-------------|
| **Software** | ✓ | ✓ | ✓ | File-based keys using PKCS#8 + AES/ChaCha20 |
| **PKCS#11** | ✓ | ✓ | ✓ | Hardware Security Modules |
| **TPM2** | ✓ | ✓ | ✓ | Trusted Platform Module |
| **AWS KMS** | ✓ | ✓ | ✓ | Amazon Key Management Service |
| **GCP KMS** | ✓ | ✓ | ✓ | Google Cloud KMS |
| **Azure Key Vault** | ✓ | ✓ | ✓ | Azure Key Vault |
| **HashiCorp Vault** | ✓ | ✓ | ✓ | Vault Transit Engine |

### Key Providers

Partial key providers (`pkg/keyprovider`) that the backends are composed from:

| Package | Purpose | Operations |
|---------|---------|------------|
| **`pkcs8`** | Asymmetric key storage | RSA, ECDSA, Ed25519 |
| **`symmetric`** | Symmetric encryption | AES-GCM (128/192/256-bit), ChaCha20-Poly1305 |
| **`quantum`** | Post-quantum cryptography | ML-KEM key encapsulation, ML-DSA signatures |
| **`frost`** | Threshold signatures | RFC 9591 FROST (`-tags frost`) |
| **`dispersal`** | Object key wrapping | Block-key wrapping under a hardware manifest key, crypto-shredding |

### More Shipped Features

Each links to its documentation:

- [Init ceremony](docs/init-ceremony/) and [daemon configuration](docs/xkmsd-configuration/)
- [Sealing and barrier](docs/sealing-and-barrier/), [TPM policies](docs/tpm-policies/), [backend credentials](docs/backend-credentials/)
- [Datastore](docs/datastore/), [clustering](docs/clustering/) (`-tags raft`), [multi-tenancy](docs/multi-tenancy/), [RBAC](docs/rbac/)
- [TPM2](docs/tpm2/), [attestation evidence](docs/attestation-evidence/), [attested peers](docs/attested-peer/), [DICE device identity](docs/dice-device-identity/), [device registry](docs/device-registry/)
- [PKCS#11 client backend](docs/pkcs11-backend/) and the [PKCS#11 provider module](docs/pkcs11-provider-module/) (`cmd/pkcs11-module`)
- [PIV smartcards](docs/piv-smartcard/), [FIDO2 CTAP2](docs/fido2-ctap2/), [WebAuthn](docs/webauthn/), [auth factors](docs/auth-factors/), [user onboarding](docs/user-onboarding/)
- [SSH keys](docs/ssh-keys/), [SSH sessions](docs/ssh-sessions/), [SSH agent sessions](docs/ssh-agent-sessions/)
- [Signing](docs/signing/), [sign server](docs/sign-server/), [escrow](docs/escrow/), [LUKS](docs/luks/), [LUKS key release](docs/luks-key-release/)
- [Password vault](docs/password-vault/), [PIN management](docs/pin-management/), [platform secrets](docs/platform-secrets/), [OIDC credentials](docs/oidc-credentials/)
- [Trust bootstrap](docs/trust-bootstrap/), [audit log](docs/audit-log/), [observability](docs/observability/), [web console](docs/web-console/), [host embedding](docs/host-embedding/)

---

## Client Interfaces

go-xkms serves the same operations over **six client interfaces**:

| Interface | Protocol | Default port | Use Case |
|-----------|----------|--------------|----------|
| **Unix socket** | TLS over a unix socket | `xkms-data/xkms.sock` | Local administration; `xkmsctl`'s default |
| **REST** | HTTPS | 8443/tcp | Web services, language-agnostic |
| **gRPC** | gRPC/Protobuf over TLS | 9443/tcp | High-performance RPC |
| **QUIC** | HTTP/3 over QUIC | 8443/udp (the REST port) | Low-latency, UDP-based; on with REST unless `rest.http3` is `false` |
| **MCP** | JSON-RPC over HTTPS, at `/mcp` | 9444/tcp | Model Context Protocol |
| **CLI** | `xkmsctl` | — | Interactive, scripts |

Every transport is served from the same `XKMSServicer` interface (`pkg/api/transport/servicer.go`), which is what keeps them in step. See [docs/architecture/api.md](docs/architecture/api.md) for per-protocol method coverage.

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
# fido2 needs --email. It prints a one-time link; "xkmsctl user invite redeem"
# redeems it and enrolls the first credential.
xkmsctl admin create alice --email alice@example.com --display-name "Alice"
xkmsctl admin create bob --method mtls --cert-file client.pem
xkmsctl admin list
xkmsctl admin get bob
xkmsctl admin disable bob
xkmsctl admin enable bob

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
and the discovery endpoints are public. The key routes need the backend name.

```bash
# Generate a key
curl -k -X POST https://localhost:8443/api/v1/keys \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"key_id": "my-key", "backend": "software", "key_type": "signing", "algorithm": "rsa", "key_size": 2048}'

# List keys
curl -k -H "Authorization: Bearer $TOKEN" "https://localhost:8443/api/v1/keys?backend=software"

# Get a key's public info
curl -k -H "Authorization: Bearer $TOKEN" "https://localhost:8443/api/v1/keys/my-key?backend=software"

# Sign data
curl -k -X POST "https://localhost:8443/api/v1/keys/my-key/sign?backend=software" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"data": "SGVsbG8gV29ybGQ=", "hash": "sha256"}'

# Health check -- at the root, not under /api/v1, and needs no auth
curl -k https://localhost:8443/health
```

**gRPC:**

The gRPC port is TLS and authenticated like REST.

```go
import (
    "crypto/tls"

    "google.golang.org/grpc"
    "google.golang.org/grpc/credentials"

    pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
)

creds := credentials.NewTLS(&tls.Config{RootCAs: caPool})
conn, _ := grpc.NewClient("localhost:9443", grpc.WithTransportCredentials(creds))
client := pb.NewKeystoreServiceClient(conn)

// Generate key
resp, _ := client.GenerateKey(ctx, &pb.GenerateKeyRequest{
    KeyId:     "my-key",
    Backend:   "software",
    KeyType:   "signing",
    Algorithm: "rsa",
    KeySize:   2048,
})

// List keys
keys, _ := client.ListKeys(ctx, &pb.ListKeysRequest{Backend: "software"})
```

**MCP (Model Context Protocol - for AI assistants):**

The endpoint is `https://localhost:9444/mcp`, authenticated like REST. After
the MCP `initialize` handshake, each operation is a `tools/call`. Later
requests carry the `Mcp-Session-Id` header that `initialize` returned.

```json
{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
 "params": {"name": "xkms_v1_KeystoreService_GenerateKey",
            "arguments": {"keyId": "my-key", "backend": "software", "keyType": "signing", "algorithm": "rsa", "keySize": 2048}}}

{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
 "params": {"name": "xkms_v1_KeystoreService_ListKeys", "arguments": {"backend": "software"}}}

{"jsonrpc": "2.0", "id": 3, "method": "tools/call",
 "params": {"name": "xkms_v1_KeystoreService_Sign",
            "arguments": {"keyId": "my-key", "backend": "software", "data": "SGVsbG8gV29ybGQ=", "hash": "sha256"}}}
```

**QUIC (HTTP/3 - low latency UDP-based):**
```bash
# Same REST API over QUIC/HTTP3, on the REST port number (8443/udp)
curl -k --http3 -H "Authorization: Bearer $TOKEN" "https://localhost:8443/api/v1/keys?backend=software"

# Health check -- at the root, not under /api/v1
curl -k --http3 https://localhost:8443/health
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
sudo cp build/bin/xkmsd build/bin/xkmsctl /usr/bin/
```

`make build-server` builds inside a container because the daemon links CGO
dependencies. With the native development packages installed on the host,
`XKMS_NATIVE_BUILD=1 make build-server` builds in place instead.
`make build-local` builds the CLI and the `libxkms` shared library.

Each release also carries prebuilt Linux binaries for amd64 and arm64. The ones
whose names end in `-fips` are the FIPS artifacts:
Built on the Go Cryptographic Module v1.26.0, NIST certificate 5581, run in its approved mode.
See [FIPS release artifacts](docs/fips/engineering.md#fips-release-artifacts).

See [deploy/README.md](deploy/README.md) for systemd and OpenRC service installation.

---

## Server Quick Start

**xkmsd refuses to start with an insecure configuration.** Before serving, it
checks `config.ComplianceGaps()` and exits if encryption-at-rest, TLS,
authentication or a CA is missing, or if CORS allows every origin — there is
no override flag. The config below satisfies all of them. Nothing needs
provisioning up front: the embedded CA mints the daemon's own TLS certificate
on first start.

### 1. Write a Configuration File

Save this as `xkmsd.yaml`. It is a trimmed copy of the shipped development
configuration ([configs/xkmsd-dev.yaml](configs/xkmsd-dev.yaml)) with REST
enabled and `info` logging, and it starts as-is:

```yaml
server:
  host: "127.0.0.1"
  rest_port: 8443
  grpc_port: 9443
  mcp_port: 9444

protocols:
  unix: true      # xkmsctl's default transport
  rest: true      # needed to unseal and for the curl checks below
  grpc: false
  mcp: false

unix:                       # the node's TLS listener, behind its auth chain
  socket_path: "xkms-data/xkms.sock"

# --- the settings the compliance gate requires ---

tls:
  enabled: true
  client_auth: verify
  server_cn: localhost

auth:
  enabled: true
  type: "composite"         # must not be "", "none" or "noop"

barrier:
  enabled: true
  strategy: "passphrase"   # never auto-unseals from configuration; see below

# Embedded certificate authority. On first start xkmsd creates this root,
# issues its own TLS server certificate from it, and persists both in the
# datastore. A development root -- do not trust it anywhere.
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
          key-type: "CA"
      keystore-type: "software"
      is-root: true
  selected-ca: 0
  default-validity-days: 365

# --- datastore and backends ---

datastore:
  engine: "file"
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

`xkmsd init` bootstraps the administrator in one call — the CA's public
artifacts, the node's first boot, and the administrator's login factors. The
Security Officer PIN is required:

```bash
xkmsd init --config xkmsd.yaml \
  --so-pin "$SO_PIN"
```

It writes the administrator's client certificate and key, `admin-cert.pem` and
`admin-key.pem`, to the datastore path (`--data-dir` names another directory).
It also writes `ca-bundle.pem` and `spki-pin.txt` there and reports them: the
CA bundle and SPKI pin of the CA that signed the administrator's client
certificate. These two serve client authentication only and do not verify the
server: its certificate comes from the embedded CA, whose bundle the daemon
writes to `unified-tls/ca-bundle.pem` under the datastore path.
[The user guide](docs/init-ceremony/user.md) shows how clients get the
server's own pin. The default `--barrier-strategy` is `passphrase`;
`pkcs11`, `tpm2`, `awskms`, `gcpkms`, `azurekv` and `vault` are also
available. Holder enrolment and Shamir custody are go-qrdb's own ceremony, run
against the node. The default login factor for the administrator is `mtls` —
pass `--admin-factor fido2` to enroll a FIDO2 security key
(`--passkey-device` and `--passkey-pin-stdin` select and unlock it). A security
key needs `webauthn.rp_id` in the configuration.

The canonical `XKMS_*` environment variables (`XKMS_SO_PIN`,
`XKMS_BARRIER_STRATEGY`) are equivalent to the flags. Run `xkmsd init --help` for the full list.

### 3. Start the Server

```bash
# Direct execution
xkmsd --config xkmsd.yaml

# Or via systemd (after installing service files)
sudo systemctl start xkmsd
```

`--config` defaults to `/etc/xkms/xkmsd.yaml` when not given; `XKMS_CONFIG`,
when set, overrides it. If the daemon
exits immediately, read the `gaps` field in the error — each entry names the
exact configuration key to turn on.

### 4. Unseal the Server

With the `passphrase` strategy the server starts sealed. `/health` answers 503
and the key API is not served until an operator unseals it. The passphrase is
the Security Officer PIN given to `xkmsd init`:

```bash
curl --cacert xkms-data/storage/unified-tls/cert.pem \
  -X POST https://localhost:8443/v1/barrier/unseal \
  -H "Content-Type: application/json" \
  -d "{\"secret\": \"$(printf '%s' "$SO_PIN" | base64 -w0)\"}"
```

A successful unseal answers 204. Repeat it after every restart.

### 5. Verify the Server is Running

```bash
# Health check. The endpoint is /health at the root, not under /api/v1,
# and the port is TLS -- so https, and -k to accept the development root.
curl -k https://localhost:8443/health

# Kubernetes-style probes are also served, unauthenticated
curl -k https://localhost:8443/health/ready

# List keys via CLI over the unix socket, as the administrator. Run this from
# the directory the server runs in. The socket path must be absolute.
ADMIN=(--server "$PWD/xkms-data/xkms.sock"
  --tls-cert xkms-data/storage/admin-cert.pem
  --tls-key xkms-data/storage/admin-key.pem
  --tls-ca xkms-data/storage/unified-tls/ca-bundle.pem)
xkmsctl "${ADMIN[@]}" key list

# Generate a test key. The key ID is positional.
xkmsctl "${ADMIN[@]}" key generate test-key --key-algorithm rsa --key-size 2048
```

---

## Quick Start (Library Usage)

go-xkms provides two API patterns depending on your use case:

| API | Function | Use Case |
|-----|----------|----------|
| **`xkms.New()`** | Creates a single `xkms.Backend` instance | Libraries, embedded use, explicit resource management |
| **`xkms.Initialize()`** | Sets up global service with multiple backends | Server applications, multi-backend scenarios |

Every operation takes a `context.Context`.

### Pattern 1: Direct Backend (Recommended for Libraries)

Use `xkms.New()` when you need a single instance with explicit lifecycle management:

```go
package main

import (
    "context"
    "crypto"
    "crypto/rand"
    "crypto/sha256"
    "crypto/x509"
    "log"

    "github.com/jeremyhahn/go-xkms/pkg/backend/software"
    "github.com/jeremyhahn/go-xkms/pkg/storage/file"
    "github.com/jeremyhahn/go-xkms/pkg/types"
    "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func main() {
    ctx := context.Background()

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

    // 3. Compose it with certificate storage
    ks, err := xkms.New(&xkms.BackendConfig{
        Backend:     backend,
        CertStorage: certStorage,
    })
    if err != nil {
        log.Fatal(err)
    }
    defer ks.Close() // closes the backend and the certificate storage

    // 4. Generate a key
    attrs := &types.KeyAttributes{
        CN:           "my-signing-key",
        KeyType:      types.KeyTypeSigning,
        StoreType:    types.StoreSoftware,
        KeyAlgorithm: x509.RSA,
        RSAAttributes: &types.RSAAttributes{
            KeySize: 2048,
        },
    }

    if _, err := ks.GenerateRSA(ctx, attrs); err != nil {
        log.Fatal(err)
    }

    // 5. Use the key for signing
    signer, err := ks.Signer(ctx, attrs)
    if err != nil {
        log.Fatal(err)
    }

    digest := sha256.Sum256([]byte("Hello, World!"))
    signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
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
    "context"
    "crypto"
    "crypto/x509"
    "log"

    qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
    "github.com/jeremyhahn/go-xkms/pkg/backend/software"
    "github.com/jeremyhahn/go-xkms/pkg/storage/file"
    "github.com/jeremyhahn/go-xkms/pkg/types"
    "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func main() {
    ctx := context.Background()

    // 1. Create storage and backend
    keyStorage, _ := file.New("./keys")
    certStorage, _ := file.New("./certs")

    // Software backend supports asymmetric keys, symmetric encryption, and sealing
    softwareBackend, _ := software.NewBackend(&software.Config{KeyStorage: keyStorage})
    softwareKS, _ := xkms.New(&xkms.BackendConfig{
        Backend:     softwareBackend,
        CertStorage: certStorage,
    })

    // 2. Initialize the global service
    err := xkms.Initialize(&xkms.ServiceConfig{
        Backends: map[string]xkms.Backend{
            "software": softwareKS,
        },
        DefaultBackend: "software",
        // Every key use is audited. Without a sink every key use is refused.
        // NewAuditFileLogger(path) writes to a file instead.
        KeyUseAudit: qrdbsdk.NewAuditRingBuffer(1024),
    })
    if err != nil {
        log.Fatal(err)
    }
    defer xkms.Close()

    // 3. Use global functions - keys are referenced as "backend:::keyid" or just "keyid" for default
    attrs := &types.KeyAttributes{
        CN:            "server-key",
        KeyType:       types.KeyTypeSigning,
        StoreType:     types.StoreSoftware,
        KeyAlgorithm:  x509.RSA,
        RSAAttributes: &types.RSAAttributes{KeySize: 2048},
    }

    if _, err := xkms.GenerateKey(ctx, attrs); err != nil {
        log.Fatal(err)
    }

    // Sign using the global service
    signature, err := xkms.Sign(ctx, "server-key", []byte("data"), &xkms.SignOptions{
        Hash: crypto.SHA256,
    })
    if err != nil {
        log.Fatal(err)
    }

    log.Printf("Signature: %x...", signature[:16])

    // List available backends
    log.Printf("Available backends: %v", xkms.Backends())
}
```

### Symmetric Encryption Example

Symmetric keys live on the key provider: the software backend is a
`types.SymmetricKeyProvider`.

```go
package main

import (
    "context"
    "log"

    "github.com/jeremyhahn/go-xkms/pkg/backend/software"
    "github.com/jeremyhahn/go-xkms/pkg/storage/file"
    "github.com/jeremyhahn/go-xkms/pkg/types"
)

func main() {
    ctx := context.Background()

    keyStorage, _ := file.New("./keys")
    backend, _ := software.NewBackend(&software.Config{KeyStorage: keyStorage})
    defer backend.Close()

    // Generate AES-256-GCM key
    attrs := &types.KeyAttributes{
        CN:                 "encryption-key",
        KeyType:            types.KeyTypeEncryption,
        StoreType:          types.StoreSoftware,
        SymmetricAlgorithm: types.SymmetricAES256GCM,
    }

    if _, err := backend.GenerateSymmetricKey(ctx, attrs); err != nil {
        log.Fatal(err)
    }

    // Encrypt data
    encrypter, err := backend.SymmetricEncrypter(ctx, attrs)
    if err != nil {
        log.Fatal(err)
    }

    ciphertext, err := encrypter.Encrypt([]byte("sensitive data"), nil)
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

For more examples, see the [examples/](examples/) directory.

---

## xKMS Service API

The `xkms` package provides a simplified service API that abstracts backend complexity. After initialization, you can use simple function calls without managing backend instances directly.

### Service Functions Overview

```go
import "github.com/jeremyhahn/go-xkms/pkg/xkms"

// Initialization
xkms.Initialize(config)     // Initialize with backends
xkms.IsInitialized()        // Check if initialized
xkms.Close()                // Close all backends
xkms.Reset()                // Reset for testing

// Backend Access
xkms.GetBackend("software") // Get specific backend
xkms.DefaultBackend()       // Get default backend
xkms.Backends()             // List all backend names

// Key Operations (key references like "my-key" or "backend:::my-key")
xkms.GenerateKey(ctx, attrs)                        // Generate key on default backend
xkms.GenerateKeyWithBackend(ctx, "tpm2", attrs)     // Generate on specific backend
xkms.KeyByID(ctx, "my-key")                         // Get key by ID
xkms.DeleteKey(ctx, attrs)                          // Delete key
xkms.RotateKey(ctx, "my-key")                       // Rotate key
xkms.ListKeys(ctx)                                  // List all keys
xkms.ListKeys(ctx, "software")                      // List keys from specific backend

// Crypto Operations
xkms.Signer(ctx, attrs)                             // Get crypto.Signer
xkms.Decrypter(ctx, attrs)                          // Get crypto.Decrypter
xkms.Sign(ctx, "my-key", data, opts)                // Sign data
xkms.Verify(ctx, "my-key", data, sig, opts)         // Verify signature

// Symmetric Encryption
xkms.GenerateSymmetricKey(ctx, "software", attrs)   // Generate symmetric key
xkms.GetSymmetricKey(ctx, "my-aes-key")             // Get symmetric key
xkms.Encrypt(ctx, "my-aes-key", data, opts)         // Encrypt data
xkms.Decrypt(ctx, "my-aes-key", encrypted, opts)    // Decrypt data

// Certificate Operations (addressed by the key's attributes)
xkms.SaveCertificate(ctx, attrs, cert)
xkms.Certificate(ctx, attrs)
xkms.DeleteCertificate(ctx, attrs)
xkms.ListCertificates(ctx)
xkms.SaveCertificateChain(ctx, attrs, chain)
xkms.CertificateChain(ctx, attrs)
xkms.CertificateExists(ctx, attrs)

// TLS Operations
xkms.TLSCertificate(ctx, attrs)                     // Get tls.Certificate
xkms.TLSCertificateByID(ctx, "my-key")

// Sealing Operations (hardware-backed encryption)
xkms.Seal(ctx, data, opts)                          // Seal with default backend
xkms.SealWithBackend(ctx, "tpm2", data, opts)
xkms.Unseal(ctx, sealed, opts)                      // Unseal data
xkms.CanSeal()                                      // Check if sealing supported

// Import/Export Operations
xkms.GetImportParameters(ctx, backendName, attrs, algorithm)
xkms.WrapKey(ctx, backendName, keyMaterial, params)
xkms.UnwrapKey(ctx, backendName, wrapped, params)
xkms.ImportKey(ctx, backendName, attrs, wrapped)
xkms.ExportKey(ctx, "my-key", algorithm)
xkms.CopyKey(ctx, "software:::my-key", "dest-backend", attrs)
```

### Key Reference Format

Keys can be referenced in two formats:
- `"my-key"` - Uses the default backend
- `"backend:type:algo:my-key"` - Uses a specific backend. The ID has exactly four parts. Type and algo may be empty (e.g., `"tpm2:::signing-key"`). The backend part is a backend type such as `software`, `pkcs11` or `tpm2`, so the backend must be registered under that name.

### Complete Example: Key Generation and Signing

```go
package main

import (
    "context"
    "crypto"
    "crypto/x509"
    "log"

    qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
    "github.com/jeremyhahn/go-xkms/pkg/backend/software"
    "github.com/jeremyhahn/go-xkms/pkg/storage/file"
    "github.com/jeremyhahn/go-xkms/pkg/types"
    "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func main() {
    ctx := context.Background()

    // 1. Setup storage and backend
    keyStorage, _ := file.New("./keys")
    certStorage, _ := file.New("./certs")
    backend, _ := software.NewBackend(&software.Config{KeyStorage: keyStorage})

    ks, _ := xkms.New(&xkms.BackendConfig{
        Backend:     backend,
        CertStorage: certStorage,
    })

    // 2. Initialize global service (for server applications)
    err := xkms.Initialize(&xkms.ServiceConfig{
        Backends:       map[string]xkms.Backend{"software": ks},
        DefaultBackend: "software",
        KeyUseAudit:    qrdbsdk.NewAuditRingBuffer(1024), // required for key use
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

    key, err := xkms.GenerateKey(ctx, attrs)
    if err != nil {
        log.Fatal(err)
    }
    log.Printf("Generated key: %T", key)

    // 4. Sign some data
    data := []byte("Hello, World!")
    signature, err := xkms.Sign(ctx, "my-signing-key", data, &xkms.SignOptions{
        Hash: crypto.SHA256,
    })
    if err != nil {
        log.Fatal(err)
    }
    log.Printf("Signature: %x", signature[:16])

    // 5. Verify the signature
    err = xkms.Verify(ctx, "my-signing-key", data, signature, &types.VerifyOpts{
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
if err := ks.SaveCert(ctx, "example.com", cert); err != nil {
    log.Fatal(err)
}

// Retrieve a certificate
cert, err := ks.GetCert(ctx, "example.com")
if err != nil {
    log.Fatal(err)
}

// Store a certificate chain
chain := []*x509.Certificate{leafCert, intermediateCert, rootCert}
if err := ks.SaveCertChain(ctx, "example.com", chain); err != nil {
    log.Fatal(err)
}
```

---

## Architecture

### Package Structure

Main packages (not every package is listed):

```
go-xkms/
├── cmd/
│   ├── xkmsd/             # Server daemon (and `xkmsd init`)
│   ├── xkmsctl/           # CLI
│   ├── pkcs11-module/     # Cryptoki provider presenting xkms as a token
│   ├── acme-client/       # ACME client
│   ├── xkms-kubernetes-kms/ # Kubernetes KMS plugin
│   └── xkms-kubernetes-signer/ # Kubernetes service-account token signer
│
├── pkg/
│   ├── storage/           # Storage interfaces, in-memory storage
│   │   ├── file/          # File-based storage
│   │   └── hardware/      # PKCS#11 / TPM2 certificate storage, hybrid mode
│   │
│   ├── backend/           # Backend errors & shared types
│   │   ├── software/      # Software backend (PKCS#8 + AES/ChaCha20)
│   │   ├── pkcs11/        # HSM backend
│   │   ├── tpm2/          # TPM2 backend
│   │   ├── awskms/        # AWS KMS backend
│   │   ├── gcpkms/        # GCP KMS backend
│   │   ├── azurekv/       # Azure Key Vault backend
│   │   ├── vault/         # HashiCorp Vault backend
│   │   └── phone/         # Phone FIDO2 key backend
│   │
│   ├── keyprovider/       # pkcs8, symmetric, quantum, frost, dispersal
│   ├── tpm2/              # TPM2 implementation
│   ├── ca/                # Certificate authority
│   ├── acme/              # ACME
│   ├── api/               # REST, gRPC, QUIC, MCP transports
│   │
│   ├── encoding/          # PKCS#8 & PEM encoding
│   ├── signing/           # Enhanced signer
│   ├── opaque/            # OpaqueKey wrapper
│   │
│   ├── xkms/              # Composite backend and global service
│   └── certstore/         # Certificate Store
│
├── sdk/go/                # Go SDK
├── examples/              # Usage examples
└── test/
    └── integration/       # Integration test suite
```

### Design Pattern

```
┌──────────────┐
│ xkms.Backend │  Composite:
│              │  - KeyProvider (keys)
│              │  - CertStorage (certificates)
└──────┬───────┘
       │
       ├──────> KeyProvider Interface
       │        ├── Software (PKCS#8, file-based)
       │        ├── PKCS#11 (HSM)
       │        ├── TPM2
       │        ├── Cloud KMS (AWS/GCP/Azure)
       |        ├── HashiCorp Vault
       │        └── Custom implementation
       │
       └──────> storage.Backend (certificates)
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
- **symmetric-encryption/** - AES and cloud KMS encryption
- **quantum/** - Post-quantum key usage and encryption
- **attestation/** - Basic attestation
- **webauthn/** - WebAuthn server
- **advanced/** - Key rotation, concurrent operations
- **config/** - Server configuration files per transport

See [examples/README.md](examples/README.md) for details.

---

## Security Considerations

### Password Protection

The software backend supports password-protected key storage:

```go
password, err := types.NewPasswordFromString("secure-password")
if err != nil {
    log.Fatal(err)
}
attrs.Password = password
key, err := ks.GenerateRSA(ctx, attrs)
```

### Hardware-Backed Keys

For production environments, use HSM or TPM backends (PKCS#11 needs `-tags pkcs11`):

```go
// PKCS#11 (HSM)
backend, err := pkcs11.NewBackend(&pkcs11.Config{
    Library: "/usr/lib/softhsm/libsofthsm2.so",
    // ...
})

// TPM2
backend, err := tpm2.NewBackend(&tpm2.Config{
    Device: "/dev/tpmrm0",
    // ...
})
```

### Cloud KMS

For cloud deployments (each under its build tag: `awskms`, `gcpkms`, `azurekv`, `vault`):

```go
// AWS KMS
backend, err := awskms.NewBackend(&awskms.Config{
    Region: "us-east-1",
    // ...
})

// GCP KMS
backend, err := gcpkms.NewBackend(ctx, &gcpkms.Config{
    ProjectID: "my-project",
    // ...
})

// Azure Key Vault
backend, err := azurekv.NewBackend(&azurekv.Config{
    VaultURL: "https://my-vault.vault.azure.net/",
    // ...
})

// HashiCorp Vault
backend, err := vault.NewBackend(&vault.Config{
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

Comprehensive documentation is available in the [docs/](docs/) directory, one directory per feature of [docs/SPEC.md](docs/SPEC.md):

- [Architecture](docs/architecture/architecture.md) - Overview of the system and its API surfaces
- [Certificate Authority](docs/certificate-authority/architecture.md) - CA module, certificate lifecycle, and ACME
- [Hardware Certificate Storage](docs/certificate-authority/engineering.md#hardware-certificate-storage--pkgstoragehardware) - Storing certificates in PKCS#11 and TPM2 modules
- [Backend Guide](docs/crypto-backends/) - Backend-specific configuration and usage
- [Datastore](docs/datastore/) - Storage interfaces and abstraction layer
- [Testing Guide](docs/testing/) - Running tests and writing new tests
- [Build toggles](docs/crypto-backends/engineering.md#build-toggles) - Build tags and compilation options

### Core Interfaces

**`xkms.Backend`** - Main interface for key and certificate operations (abridged):
```go
type Backend interface {
    // Key operations
    GenerateRSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error)
    GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error)
    GenerateEd25519(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error)
    GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error)
    DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error
    ListKeys(ctx context.Context) ([]*types.KeyAttributes, error)
    RotateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error)

    // Crypto operations
    Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error)
    Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error)

    // Certificate operations
    SaveCert(ctx context.Context, keyID string, cert *x509.Certificate) error
    GetCert(ctx context.Context, keyID string) (*x509.Certificate, error)
    DeleteCert(ctx context.Context, keyID string) error
    SaveCertChain(ctx context.Context, keyID string, chain []*x509.Certificate) error
    GetCertChain(ctx context.Context, keyID string) ([]*x509.Certificate, error)

    // TLS, unified key IDs, sealing
    GetTLSCertificate(ctx context.Context, keyID string, attrs *types.KeyAttributes) (tls.Certificate, error)
    GetSignerByID(ctx context.Context, keyID string) (crypto.Signer, error)
    Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error)
    Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error)

    Type() types.StoreType
    KeyProvider() types.KeyProvider
    Close() error
}
```

**`types.KeyProvider`** - the interface each backend implements (`pkg/types`);
`software.NewBackend` returns a `types.SymmetricKeyProvider`, which adds
`GenerateSymmetricKey`, `GetSymmetricKey` and `SymmetricEncrypter`.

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
make test

# Run one feature's integration tests (Docker), e.g. the software backend
make integration-test-software

# Run every integration suite
make integration-test
```

---

## License

[![AGPL-3.0][agpl-logo]][agpl-text]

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

### The open specification of the attestation manifest

One folder has a licence of its own: [`pkg/attestation/manifestspec/`](pkg/attestation/manifestspec/README.md), the open specification of the attestation manifest, is under the [Apache License 2.0](pkg/attestation/manifestspec/LICENSE). Everything else in this repository is under the licences above.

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

[go-badge]: https://img.shields.io/badge/Go-1.27.5-blue.svg
[go-site]: https://golang.org
[agpl-badge]: https://img.shields.io/badge/license-AGPL--3.0-blue.svg
[commercial-badge]: https://img.shields.io/badge/license-Commercial-green.svg
[agpl-logo]: https://www.gnu.org/graphics/agplv3-155x51.png
[agpl-text]: https://www.gnu.org/licenses/agpl-3.0.html
