# Metrics Package

The metrics package provides comprehensive Prometheus instrumentation for the go-xkms server, enabling detailed monitoring of operations, performance, resource usage, and health.

## Overview

The metrics package exposes:

- **Operational metrics**: Track xkms operations (generate, sign, encrypt, etc.)
- **Performance metrics**: Monitor request latency and throughput
- **Error tracking**: Record and categorize errors by type
- **Resource metrics**: Monitor goroutines, memory, and GC statistics
- **Protocol metrics**: Track HTTP and gRPC request patterns
- **Health metrics**: Monitor backend availability and system health

## Components

### Core Metrics (`metrics.go`)

Defines all Prometheus metrics and provides helper functions for recording events:

- **OperationsTotal**: Counter tracking xkms operations by type, backend, and status
- **OperationDuration**: Histogram tracking operation latency
- **ErrorsTotal**: Counter tracking errors by operation, backend, and error type
- **HTTPRequestsTotal/Duration**: HTTP request metrics
- **GRPCRequestsTotal/Duration**: gRPC request metrics
- **ActiveConnections**: Gauge tracking HTTP requests and gRPC calls in progress, and open connections of the standalone unix server
- **Goroutines**: Current number of goroutines
- **MemoryAllocBytes**: Current allocated heap memory
- **MemorySysBytes**: Total memory obtained from OS
- **GCPauseTotalSeconds**: Cumulative GC pause time
- **KeysTotal**: Number of keys per backend
- **CertsTotal**: Number of certificates per backend
- **BackendHealthy**: Backend health status (0=unhealthy, 1=healthy)
- **ServerUptime**: Server uptime in seconds
- **KeysRotationOverdue**: Number of keys past their scheduled rotation that the last rotation tick did not rotate
- **AuditWriteFailuresTotal**: Counter of informational audit events that failed to persist, by operation

### Middleware (`middleware.go`)

Records the request metrics of HTTP and gRPC services:

- **HTTPMiddleware**: Chi router middleware for REST API
- **GRPCUnaryServerInterceptor**: gRPC unary RPC interceptor
- **GRPCStreamServerInterceptor**: gRPC streaming RPC interceptor
- **ConnectionTracker**: Manual connection tracking for protocols without middleware support

### Resource Collector (`collector.go`)

Periodically collects system resource metrics:

- **ResourceCollector**: Goroutine-based collector with configurable interval
- Collects goroutine count, memory usage, GC statistics, and uptime
- Graceful shutdown support via context cancellation

## Usage

### Basic Setup

`xkmsd` initializes the package when it starts with metrics enabled, and disables collection otherwise:

```go
// In pkg/server/server.go
if s.config.Metrics.Enabled {
    if err := s.initializeMetrics(); err != nil {
        return err
    }
}
```

The metrics endpoint is exposed at the configured path and port. The configuration has no default for them: set both.

### Recording Operations

Use `RecordOperation` to track xkms operations:

```go
import "github.com/jeremyhahn/go-xkms/pkg/metrics"

start := time.Now()
err := keystore.Generate(ctx, params)
duration := time.Since(start).Seconds()

if err != nil {
    metrics.RecordOperation(metrics.OpGenerate, "pkcs8", metrics.StatusError, duration)
    metrics.RecordError(metrics.OpGenerate, "pkcs8", "generation_failed")
} else {
    metrics.RecordOperation(metrics.OpGenerate, "pkcs8", metrics.StatusSuccess, duration)
}
```

### HTTP Middleware

The standalone REST server (`pkg/api/rest`) installs the middleware on its router:

```go
import "github.com/jeremyhahn/go-xkms/pkg/metrics"

router := chi.NewRouter()
router.Use(metrics.HTTPMiddleware)
```

This tracks:
- Request duration
- Status codes
- Requests in progress (`xkms_active_connections{protocol="http"}`)

### gRPC Interceptors

The standalone gRPC server (`pkg/api/grpc`) installs the interceptors in its chain:

```go
import "github.com/jeremyhahn/go-xkms/pkg/metrics"

opts := []grpc.ServerOption{
    grpc.UnaryInterceptor(metrics.GRPCUnaryServerInterceptor()),
    grpc.StreamInterceptor(metrics.GRPCStreamServerInterceptor()),
}
```

### Unified Server

The unified server `xkmsd` runs is built by go-qrdb, which takes no middleware
or interceptor from its host. The service modules (`pkg/apimodule`) put
`HTTPMiddleware` and `GRPCUnaryServerInterceptor` around the routes and the
gRPC methods they register, so a request is counted once. What is tracked:

| Transport | Requests, durations | `xkms_active_connections` |
|---|---|---|
| REST over TCP and HTTP/3 (API, admin routes, web UIs) | yes | requests in progress |
| Network gRPC (`KeystoreService`, `AdminService`) | yes | calls in progress |
| gRPC over the unix socket | no | no |
| MCP | no | no |
| QUIC | no | no |

QUIC and MCP connections are not counted. Neither are HTTP requests the server
refuses before the handler (for example `401` and `403`), its own routes such
as `/health`, and the REST routes it derives from the gRPC methods. See
`docs/observability/user.md`.

### Resource Collection

The resource collector starts with the server when metrics are enabled:

```go
import "github.com/jeremyhahn/go-xkms/pkg/metrics"

// Starts collector in background
collector := metrics.StartResourceCollector(ctx, 30*time.Second)

// Collector stops when context is cancelled
```

### Manual Connection Tracking

For a listener with no per-request middleware. The standalone unix server
uses it through a `grpc.StatsHandler` (`pkg/api/unix/grpc_server.go`):

```go
import "github.com/jeremyhahn/go-xkms/pkg/metrics"

tracker := metrics.NewConnectionTracker(metrics.ProtocolUnix)
defer tracker.Close()

// Handle connection...
```

## Configuration

Metrics are configured in the server configuration file:

```yaml
metrics:
  enabled: true
  port: 9090
  path: /metrics
```

## Available Metrics

### Operation Metrics

```
xkms_operations_total{operation="generate",backend="pkcs8",status="success"} 42
xkms_operation_duration_seconds_bucket{operation="generate",backend="pkcs8",le="0.005"} 38
```

### HTTP Metrics

```
xkms_http_requests_total{method="GET",status_code="200"} 156
xkms_http_request_duration_seconds_bucket{method="GET",le="0.1"} 152
```

### gRPC Metrics

```
xkms_grpc_requests_total{method="/xkms.v1.KeystoreService/GenerateKey",status_code="OK"} 89
xkms_grpc_request_duration_seconds_bucket{method="/xkms.v1.KeystoreService/GenerateKey",le="0.1"} 85
```

### Resource Metrics

```
xkms_goroutines 47
xkms_memory_alloc_bytes 8388608
xkms_memory_sys_bytes 75497472
xkms_gc_pause_total_seconds 0.00234
xkms_server_uptime_seconds 3600
```

### Connection Metrics

The `http` and `grpc` values are requests in progress, not open sockets.

```
xkms_active_connections{protocol="http"} 5
xkms_active_connections{protocol="grpc"} 2
```

### Backend Metrics

```
xkms_keys_total{backend="pkcs8"} 15
xkms_certs_total{backend="pkcs8"} 8
xkms_backend_healthy{backend="pkcs8"} 1
```

## Operation Constants

The package defines constants for common operations:

- `OpGenerate`: Key generation
- `OpStore`: Certificate save
- `OpGet`: Key/certificate/CA read
- `OpDelete`: Key/certificate deletion
- `OpList`: Key/certificate listing
- `OpSign`: Signing operation (crypto sign, CA CSR signing)
- `OpVerify`: Signature verification
- `OpEncrypt`: Encryption operation
- `OpDecrypt`: Decryption operation
- `OpExport`: Key export (BYOK wrapped export)
- `OpImport`: Key import (BYOK wrapped import)
- `OpRotate`: Key rotation
- `OpHealthCheck`: Per-backend health probe
- `OpIssueCert`: CA certificate issuance
- `OpRevokeCert`: CA certificate revocation
- `OpGenerateCRL`: CA CRL generation
- `OpCopyKey`: Key copy between backends
- `OpWrapKey`: Wrap key material the caller supplies
- `OpUnwrapKey`: Unwrap previously wrapped key material
- `OpWrapKeyByID`: Wrap a server-side key under a server-side wrapping key
- `OpUnwrapKeyByID`: Unwrap and import a server-side key
- `OpExportKeyMaterial`: Export of the raw bytes of an exportable symmetric key
- `OpGetImportParameters`: Wrapping-key parameters of a BYOK import
- `OpDeriveKey`: KDF-based key derivation
- `OpDeriveKeyECDH`: ECDH key agreement plus KDF
- `OpAttestKey`: Hardware attestation of a key

Every name above has a real caller at the `XKMSService` boundary
(`pkg/xkms`) — see `docs/observability/engineering.md` for the
operation-to-servicer-method mapping.

## Protocol Constants

- `ProtocolHTTP`: HTTP/REST
- `ProtocolGRPC`: gRPC
- `ProtocolQUIC`: QUIC/HTTP3 (defined; not currently wired -- see
  `docs/observability/architecture.md`)
- `ProtocolMCP`: MCP JSON-RPC (defined; not currently wired -- see
  `docs/observability/architecture.md`)
- `ProtocolUnix`: Unix domain socket (local IPC), standalone unix server only

## Label Constants

- `LabelOperation`: Operation type label
- `LabelBackend`: Backend identifier label
- `LabelStatus`: Operation status label
- `LabelErrorType`: Error type label
- `LabelProtocol`: Protocol label
- `LabelMethod`: HTTP/gRPC method label
- `LabelStatusCode`: HTTP/gRPC status code label

## Enabling/Disabling Metrics

Metrics collection can be toggled at runtime:

```go
metrics.Disable() // Stop collecting metrics
metrics.Enable()  // Resume collecting metrics
if metrics.IsEnabled() {
    // ...
}
```

`xkmsd` calls `Disable` when `metrics.enabled` is false. The switch belongs to
the process, not to one server.

## Performance

The metrics package is designed for minimal performance impact:

- Zero allocations for most metric updates
- Lock-free atomic operations where possible
- Efficient Prometheus client implementation

## Testing

The package has unit tests and benchmarks:

```bash
# Run tests
go test ./pkg/metrics/...

# Run tests with race detector
go test -race ./pkg/metrics/...

# Run benchmarks
go test -bench=. ./pkg/metrics/...

# Check coverage
go test -coverprofile=coverage.out ./pkg/metrics/...
go tool cover -func=coverage.out
```

## Querying Metrics

### Prometheus Queries

Track error rate:
```promql
rate(xkms_errors_total[5m])
```

Operation latency p95:
```promql
histogram_quantile(0.95, rate(xkms_operation_duration_seconds_bucket[5m]))
```

Request rate by protocol:
```promql
sum(rate(xkms_http_requests_total[5m])) + sum(rate(xkms_grpc_requests_total[5m]))
```

## Best Practices

1. **Always record both success and error operations**: This provides complete visibility
2. **Use meaningful error types**: Makes debugging easier (e.g., "key_not_found" vs "error")
3. **Set backend health metrics**: Helps identify infrastructure issues
4. **Monitor p95/p99 latencies**: Better indicators of user experience than averages
5. **Alert on error rate increases**: Set up alerts for sustained error rate increases
6. **Track resource trends**: Monitor goroutines and memory for resource leaks

## Integration with Observability Stack

The metrics package integrates seamlessly with standard observability tools:

- **Prometheus**: Native Prometheus exposition format
- **Grafana**: Query the metrics through a Prometheus data source. The dashboard in `deploy/grafana/dashboard.json` shows the ACME server's metrics, not the metrics of this package
- **Alertmanager**: Use Prometheus alerts with xkms metrics

## Thread Safety

All metrics operations are thread-safe and designed for concurrent use from multiple goroutines. The package uses:

- Atomic operations for enable/disable state
- Prometheus client's built-in synchronization
- Lock-free algorithms where possible
