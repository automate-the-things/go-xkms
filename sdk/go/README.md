# go-xkms SDK

Go SDK for the go-xkms Key Management System.

## Installation

```bash
go get github.com/jeremyhahn/go-xkms/sdk/go
```

## Quick Start

```go
package main

import (
    "context"
    "fmt"
    "log"

    xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

func main() {
    // Create a client for xkmsd's Unix socket (gRPC over TLS)
    client, err := xkms.NewFromURL("unix:///path/to/xkms.sock")
    if err != nil {
        log.Fatal(err)
    }
    defer client.Close()

    ctx := context.Background()

    // Connect to the server
    if err := client.Connect(ctx); err != nil {
        log.Fatal(err)
    }

    // Check health
    health, err := client.Health(ctx)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("Server status: %s (version: %s)\n", health.Status, health.Version)

    // Generate a key
    resp, err := client.GenerateKey(ctx, &xkms.GenerateKeyRequest{
        KeyID:   "my-signing-key",
        Backend: "software",
        KeyType: "EC",
        Curve:   "P-256",
    })
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("Generated key: %s\n", resp.KeyID)

    // Sign data
    signResp, err := client.Sign(ctx, &xkms.SignRequest{
        Backend: "software",
        KeyID:   "my-signing-key",
        Data:    []byte("Hello, World!"),
        Hash:    "SHA256",
    })
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("Signature: %x\n", signResp.Signature)
}
```

## Supported Protocols

| Protocol | Scheme | Description |
|----------|--------|-------------|
| Unix Socket | `unix://` | Default, gRPC over TLS, fastest for local |
| gRPC | `grpc://`, `grpcs://` | High-performance RPC |
| REST | `http://`, `https://` | HTTP/HTTPS REST API |
| QUIC | `quic://` | HTTP/3 over QUIC |
| MCP | `mcp://`, `mcps://` | Model Context Protocol over Streamable HTTP |
| Embedded | N/A | Direct in-process calls |

## Protocol Examples

### Unix Socket (Default)

xkmsd's socket is the qrdb node's TLS listener: dial it with TLS and a
client certificate (or a session JWT). `NewFromURL("unix://...")` turns
TLS on.

```go
client, _ := xkms.New(&xkms.BackendConfig{
    Protocol:    xkms.ProtocolUnix,
    Address:     "/path/to/xkms.sock",
    TLSEnabled:  true,
    TLSCAFile:   "/etc/xkms/ca.pem",
    TLSCertFile: "/etc/xkms/client.pem",
    TLSKeyFile:  "/etc/xkms/client.key",
})
```

### REST API

```go
client, _ := xkms.New(&xkms.BackendConfig{
    Protocol:   xkms.ProtocolREST,
    Address:    "https://localhost:8443",
    TLSEnabled: true,
})
// or
client, _ := xkms.NewFromURL("https://localhost:8443")
```

### gRPC

```go
client, _ := xkms.New(&xkms.BackendConfig{
    Protocol:   xkms.ProtocolGRPC,
    Address:    "localhost:9443",
    TLSEnabled: true,
})
// or
client, _ := xkms.NewFromURL("grpcs://localhost:9443")
```

### QUIC

```go
client, _ := xkms.New(&xkms.BackendConfig{
    Protocol: xkms.ProtocolQUIC,
    Address:  "localhost:8444",
})
// or
client, _ := xkms.NewFromURL("quic://localhost:8444")
```

### Embedded (In-Process)

```go
import (
    xkms "github.com/jeremyhahn/go-xkms/sdk/go"
    "github.com/jeremyhahn/go-xkms/sdk/go/auth"
)

service := myXKMSService // implements XKMSServicer
client, _ := xkms.NewEmbedded(service)

// No transport authenticates an in-process call, so the caller names itself.
ctx := auth.WithIdentity(context.Background(), &auth.Identity{
    Subject:  "my-app",
    TenantID: "tenant-1",
})
resp, err := client.GenerateKey(ctx, &xkms.GenerateKeyRequest{
    KeyID:     "my-key",
    Backend:   "software",
    KeyType:   "signing",
    Algorithm: "EC",
    Curve:     "P-256",
})
```

The client carries no identity of its own, whether it comes from `NewEmbedded`
or `NewEmbeddedClient`: bind one on the context of each call. A key, certificate
or other tenant operation called without one is refused with
`ErrUnauthenticated` of `github.com/jeremyhahn/go-xkms/pkg/auth`, which
`errors.Is` matches. Set `TenantID` to the caller's tenant: an empty one is
read as the system tenant, which is the platform scope.

## TLS Configuration

### Recommended: SPKI Pin (Trust-on-First-Use)

```go
// Use WithSPKIPin for trust-on-first-use without requiring a CA certificate.
// Obtain the pin via: xkmsctl bootstrap spki show-pin --cert-file <server certificate>
client, _ := xkms.NewWithOptions(
    xkms.WithProtocol(xkms.ProtocolREST),
    xkms.WithAddress("https://localhost:8443"),
    xkms.WithSPKIPin("abc123def456..."),
)
```

### Recommended: CA Certificate

```go
client, _ := xkms.New(&xkms.BackendConfig{
    Protocol:   xkms.ProtocolREST,
    Address:    "https://localhost:8443",
    TLSEnabled: true,
    TLSCAFile:  "/path/to/ca.pem",
})
```

### mTLS (Mutual TLS)

```go
client, _ := xkms.New(&xkms.BackendConfig{
    Protocol:   xkms.ProtocolREST,
    Address:    "https://localhost:8443",
    TLSEnabled: true,
    TLSCAFile:  "/path/to/ca.pem",
    TLSCertFile: "/path/to/client.pem",
    TLSKeyFile:  "/path/to/client-key.pem",
})
```


## Supported Backends

| Backend | Type | Description |
|---------|------|-------------|
| `software` | Software | Asymmetric (PKCS#8) and symmetric keys held in software |
| `pkcs11` | Hardware | HSM/Smart card via PKCS#11 |
| `tpm2` | Hardware | TPM 2.0 module |
| `awskms` | Cloud | AWS Key Management Service |
| `gcpkms` | Cloud | Google Cloud KMS |
| `azurekv` | Cloud | Azure Key Vault |
| `vault` | Software | HashiCorp Vault |
| `quantum` | Software | Post-quantum (ML-DSA, ML-KEM) |
| `frost` | Software | FROST signatures (RFC 9591) |

The server answers for a backend only when its build includes it. `software`
and `tpm2` are always compiled in. The others need the build tag of the same
name: `pkcs11`, `awskms`, `gcpkms`, `azurekv`, `vault`, `quantum`, `frost`.

## API Coverage

The client covers these groups of operations, among others:

### Lifecycle
- `Connect()` - Establish connection
- `Close()` - Close connection
- `Health()` - Check server health

### Backends
- `ListBackends()` - List available backends
- `GetBackend()` - Get backend information

### Keys
- `GenerateKey()` - Generate a new key
- `ListKeys()` - List keys in a backend
- `GetKey()` - Get key information
- `DeleteKey()` - Delete a key
- `RotateKey()` - Rotate a key

### Cryptographic Operations
- `Sign()` - Sign data
- `Verify()` - Verify signature
- `Encrypt()` - Encrypt data (symmetric)
- `Decrypt()` - Decrypt data (symmetric)
- `EncryptAsym()` - Encrypt data (asymmetric)

### Certificates
- `GetCertificate()` - Get certificate
- `SaveCertificate()` - Save certificate
- `DeleteCertificate()` - Delete certificate
- `CertificateExists()` - Check if certificate exists
- `ListCertificates()` - List certificates
- `SaveCertificateChain()` - Save certificate chain
- `GetCertificateChain()` - Get certificate chain
- `GetTLSCertificate()` - Get a certificate and its chain by key ID (the private key stays in its backend)

### Import/Export
- `ImportKey()` - Import a key
- `ExportKey()` - Export a key
- `GetImportParameters()` - Get import parameters
- `WrapKey()` - Wrap key material
- `UnwrapKey()` - Unwrap key material
- `CopyKey()` - Copy key between backends

### Key Versioning
- `ListKeyVersions()` - List key versions
- `EnableKeyVersion()` - Enable a version
- `DisableKeyVersion()` - Disable a version
- `EnableAllKeyVersions()` - Enable all versions
- `DisableAllKeyVersions()` - Disable all versions

### Sealing (TPM2/Hardware)
- `Seal()` - Seal data
- `Unseal()` - Unseal data
- `CanSeal()` - Check sealing capability

### Measurement register (package `sdk/go/register`)
One interface a launch is measured into, whatever the platform. Backends are registered by class; `tpm` (a PCR of a TPM device) is the one available today. The class and the boundary come from the backend and cannot be set.
- `NewRegistry()`, `Registry.Register()`, `Registry.Open()` - Register backends and open a register by class; an unknown class is `ErrUnknownClass`
- `NewTPMBackend()` - The `tpm` backend over a `TPM2`; the register is PCR 0 to 15, in the bank the attestation key quotes
- `Register.Extend()` - Hash data and extend it into the register
- `Register.Read()` - Read the register's value
- `Register.Evidence()` - Signed evidence over a nonce, with the values it binds and the event log

### PIV (Personal Identity Verification)
- `ListPIVSlots()` - List all PIV slots and their status
- `GetPIVCertificate()` - Get certificate from a PIV slot
- `StorePIVCertificate()` - Store a certificate in a PIV slot
- `DeletePIVCertificate()` - Delete certificate from a PIV slot
- `GeneratePIVKey()` - Generate a key pair in a PIV slot
- `ImportPIVCertificate()` - Import a certificate into a PIV slot
- `ExportPIVCertificate()` - Export certificate from a PIV slot
- `GeneratePIVCSR()` - Generate a CSR for a PIV slot key

### PIN Management
- `SetSOPIN()` - Set the Security Officer PIN
- `SetUserPIN()` - Set the user PIN (requires SO PIN)
- `ChangeSOPIN()` - Change the Security Officer PIN
- `ChangeUserPIN()` - Change the user PIN
- `VerifySOPIN()` - Verify the Security Officer PIN
- `VerifyUserPIN()` - Verify the user PIN
- `GetLockoutStatus()` - Get PIN lockout status
- `ResetLockout()` - Reset lockout counter (requires SO PIN)

## Usage Examples

### PIV Operations

```go
// Generate a PIV key and get a CSR
resp, err := client.GeneratePIVKey(ctx, &xkms.GeneratePIVKeyRequest{
    Backend:   "pkcs11",
    Slot:      "9a",
    Algorithm: "ecdsap256",
    Subject:   "CN=My PIV Key",
})

// Generate a CSR for CA signing
csrResp, err := client.GeneratePIVCSR(ctx, &xkms.GeneratePIVCSRRequest{
    Backend: "pkcs11",
    Slot:    "9a",
    Subject: "CN=My PIV Key,O=My Org",
})

// List all PIV slots
slots, err := client.ListPIVSlots(ctx, &xkms.ListPIVSlotsRequest{
    Backend: "pkcs11",
})
```

### PIN Management

```go
// Set SO PIN (first-time setup, no current SO PIN)
err := client.SetSOPIN(ctx, &xkms.SetSOPINRequest{
    NewSOPIN: "123456",
})

// Set user PIN (requires SO PIN)
err = client.SetUserPIN(ctx, &xkms.SetUserPINRequest{
    SOPIN:      "123456",
    NewUserPIN: "654321",
})

// Verify user PIN
err = client.VerifyUserPIN(ctx, &xkms.VerifyUserPINRequest{
    UserPIN: "654321",
})

// Check lockout status
lockout, err := client.GetLockoutStatus(ctx)
fmt.Printf("Locked: %v, Attempts: %d/%d\n", lockout.IsLocked, lockout.FailedAttempts, lockout.MaxAttempts)
```

## Error Handling

Each transport package has its own `ErrNotConnected`. For a REST client:

```go
import "github.com/jeremyhahn/go-xkms/sdk/go/transport/rest"

resp, err := client.GetKey(ctx, "software", "my-key")
if err != nil {
    if errors.Is(err, rest.ErrNotConnected) {
        // The client is not connected
    }
    // Handle other errors
}
```

The REST transport returns an error response of the server as a message with
the server's text. It does not match `xkms.ErrKeyNotFound`.

## License

Dual-licensed under AGPL-3.0 and Commercial License.
