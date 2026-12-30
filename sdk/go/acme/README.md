# Trusted CA Go SDK

Official Go SDK for the Trusted CA ACME RFC-8555 compliant Certificate Authority.

## Installation

```bash
go get github.com/jeremyhahn/go-xkms/sdk/go
```

## Quick Start

```go
package main

import (
    "context"
    "log"

    trustedca "github.com/jeremyhahn/go-xkms/sdk/go/acme"
)

func main() {
    // Create client via Unix socket (recommended for local)
    client, err := trustedca.NewClient("/var/run/trusted-ca.sock",
        trustedca.WithUnix("/var/run/trusted-ca.sock"),
    )
    if err != nil {
        log.Fatal(err)
    }
    defer client.Close()

    ctx := context.Background()

    // Get ACME directory
    dir, err := client.Directory().Get(ctx, &trustedca.GetDirectoryRequest{})
    if err != nil {
        log.Fatal(err)
    }
    log.Printf("ACME Directory: %+v", dir.Directory)
}
```

The SDK sends a request body as plain JSON. It does not sign a request as a JWS,
which RFC 8555 requires for ACME POST requests.

## Connection Options

An `http://` or `https://` address selects REST. Any other address needs a
transport option: `NewClient` refuses it without one.

### Unix Socket (Recommended for Local)

```go
client, err := trustedca.NewClient("/var/run/trusted-ca.sock",
    trustedca.WithUnix("/var/run/trusted-ca.sock"),
)
```

### HTTPS with mTLS

An `https://` address selects REST. An address with no scheme and no transport
option selects gRPC, which `NewClient` refuses.

```go
client, err := trustedca.NewClient("https://acme.example.com:443",
    trustedca.WithTLS(trustedca.TLSConfig{
        CertFile:   "client.crt",
        KeyFile:    "client.key",
        CAFile:     "ca.crt",
        ServerName: "acme.example.com",
    }),
)
```

### REST Transport

```go
client, err := trustedca.NewClient("https://acme.example.com:8443",
    trustedca.WithREST(),
    trustedca.WithTLS(trustedca.TLSConfig{
        CertFile: "client.crt",
        KeyFile:  "client.key",
        CAFile:   "ca.crt",
    }),
)
```

### QUIC Transport

```go
client, err := trustedca.NewClient("acme.example.com:9444",
    trustedca.WithQUIC(),
    trustedca.WithTLS(trustedca.TLSConfig{
        CertFile: "client.crt",
        KeyFile:  "client.key",
        CAFile:   "ca.crt",
    }),
)
```

### Embedded (In-Process)

```go
// For testing or embedded scenarios
client, err := trustedca.NewClient("embedded://local",
    trustedca.WithEmbedded(acmeService),
)
```

## Available Services

| Service | Description |
|---------|-------------|
| `Account()` | ACME account operations (create, get, update, deactivate, key change) |
| `Order()` | Certificate order operations (create, get, list, finalize) |
| `Authorization()` | Authorization operations (get, deactivate) |
| `Challenge()` | Challenge operations (get, respond) |
| `Certificate()` | Certificate operations (get, revoke) |
| `Directory()` | ACME directory operations |
| `Nonce()` | Nonce generation |
| `Admin()` | Admin API operations |
| `Workflow()` | Combined ACME workflows |

## Configuration Options

```go
client, err := trustedca.NewClient("https://acme.example.com:443",
    // TLS configuration
    trustedca.WithTLS(trustedca.TLSConfig{
        CertFile:   "client.crt",
        KeyFile:    "client.key",
        CAFile:     "ca.crt",
        ServerName: "acme.example.com",
    }),

    // Timeouts
    trustedca.WithTimeout(30*time.Second),
    trustedca.WithKeepalive(10*time.Second, 5*time.Second),

    // Retry configuration (REST only)
    trustedca.WithRetry(3, 100*time.Millisecond),
    trustedca.WithMaxRetryBackoff(30*time.Second),

    // Connection pooling (gRPC only)
    trustedca.WithConnectionPool(10, 100),

    // Logger (stored; no transport writes to it)
    trustedca.WithLogger(slog.Default()),
)
```

## Error Handling

The SDK provides typed errors for programmatic error handling:

```go
import (
    "errors"

    caerrors "github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
)

account, err := client.Account().Create(ctx, req)
if err != nil {
    // Check for specific ACME errors
    if caerrors.IsACMEBadNonce(err) {
        // Retry with fresh nonce
    }
    if caerrors.IsACMERateLimited(err) {
        // Back off and retry later
    }
    if caerrors.IsRetryable(err) {
        // General retryable error
    }

    // Get error details
    var caErr *caerrors.CAError
    if errors.As(err, &caErr) {
        log.Printf("Operation: %s, Code: %s, Message: %s",
            caErr.Op, caErr.Code, caErr.Message)
    }
}
```

## Multi-Protocol Support

The SDK supports multiple transport protocols:

| Protocol | Option | Use Case |
|----------|--------|----------|
| REST | `WithREST()` | Web clients, external systems |
| QUIC | `WithQUIC()` | Low-latency, mobile clients |
| Unix | `WithUnix(path)` | Local IPC, CLI |
| MCP | `WithMCP()` | AI/LLM integration |
| Embedded | `WithEmbedded(service)` | Testing, embedded scenarios |

The SDK has no default ports: give the port in the address. gRPC carries only
the Admin API, not ACME. `NewClient` refuses the gRPC transport.

## Development

Run these in `sdk/go`:

```bash
# Run unit tests
make test

# Run linter
make lint

# Run the tests with coverage
make test-coverage
```

## License

Dual-licensed under AGPL-3.0 and Commercial License.
See [LICENSE](../../../LICENSE) for details.
