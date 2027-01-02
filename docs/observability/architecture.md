# Observability — Architecture

> **Status: NORMATIVE** · Feature: `observability` · Repo: `go-xkms` · Last verified: 2026-12-27

## The problem

A KMS that cannot report how many operations it served, how long they took,
whether they failed, and whether each backend is actually reachable cannot be
operated at scale — an operator is reduced to reading logs after the fact.
`pkg/metrics` is xkms's Prometheus instrumentation: real counters, histograms,
and gauges updated by real operations, scraped at `/metrics`.

Before go-xkms#720 the package shipped two unconnected halves: a working
Prometheus API (`RecordOperation`, `RecordError`, `SetKeysTotal`,
`SetCertsTotal`, `SetBackendHealth`, `NewConnectionTracker`) with zero
callers outside its own tests, and a `MetricsAdapter` interface/`NoOpMetrics`
implementation/`WithMetrics` context helper that also had zero callers. The
backend-health gauge was hard-coded to `1` for every backend at startup and
never updated again. This feature folder documents the instrumented state
that replaced both gaps.

## Shape chosen: instrument once, at the service boundary

`pkg/xkms`'s `XKMSService` is the single implementation every transport
(REST, gRPC, Unix, QUIC, MCP, the embedded SDK) drives — see
[`key-management/architecture.md`](../key-management/architecture.md) for why
that boundary exists. Instrumenting `XKMSService`'s key, crypto, and CA
methods once — rather than in each transport's handler — means every
transport is counted exactly once, with no risk of a REST request being
counted twice (once in the handler, once in the servicer) or a QUIC request
not being counted at all because its handler forgot the call gRPC's
remembered.

Each instrumented method follows one pattern (`pkg/xkms/metrics_instrumentation.go`):

```go
func (s *XKMSService) Sign(ctx context.Context, req *transport.SignRequest) (resp *transport.SignResponse, err error) {
	start := time.Now()
	backendName := s.metricsBackendName(req.Backend)
	defer func() { recordServiceOp(metrics.OpSign, backendName, start, err) }()
	...
}
```

`recordServiceOp` reads the named return `err` after the method body has run
and calls `metrics.RecordOperation` (always) and `metrics.RecordError` (on
failure). This is deliberately a `defer` over named returns, not a manual
call before every `return` statement: a manual call is one `return` away from
being forgotten on a new error path a future change adds: the defer cannot be
skipped.

## Labels: bounded cardinality only

Every series is labeled `operation`, `backend`, and `status`/`error_type` —
never a key ID, common name, or tenant ID. These choices enforce this:

- **`error_type` is the Go type name of the returned error**
  (`errorTypeLabel`, e.g. `"*xkms.ErrKeyNotFound"`), not `err.Error()`. This
  repository's rule is that every returned error is a typed error
  (`pkg/xkms/errors.go`), never an inline `fmt.Errorf`/`errors.New`, so the
  set of possible type names is fixed at compile time and bounded regardless
  of what a wrapped backend error happens to say in its message (which can
  quote a key ID or path).
- **CA operations use the fixed backend label `"ca"`** (`caMetricsBackend`),
  not a per-request value: a deployment has at most one CA provider, and it
  is not addressed by backend name the way key/crypto operations are.
- **A listing across every backend uses the fixed label `"all"`**
  (`metricsAllBackends`) rather than one series per backend visited, so a
  wildcard `ListKeys("")` does not fan out into N series on every call.
- **FROST operations use the fixed label `"frost"`** (`frostMetricsBackend`).

## Which backend labels a multi-backend operation (go-xkms#825)

Most operations name exactly one backend, so `backend` is unambiguous. A few
name two, and the choice of which one labels the series follows the same
rule in both directions:

- **`CopyKey`** (source and destination backend) is metered under the
  **destination**: that is where the operation's effect lands (a key is
  imported there), the same as `GenerateKey`/`ImportKey` are metered under
  the backend they write to — and it is the same backend `KeysTotal` is
  incremented for, so one variable feeds both.
- **`WrapKeyByID`/`UnwrapKeyByID`** (a wrapping/unwrapping key backend and a
  target key backend) are metered under the **wrapping/unwrapping key's**
  backend: that backend performs the cryptographic operation (the wrap or
  the decrypt), symmetric with how `Sign`/`Verify`/`Encrypt`/`Decrypt` are
  metered under the backend holding the operating key. `UnwrapKeyByID`'s
  `KeysTotal` increment, in contrast, targets the **target** backend, where
  the recovered key is imported — deliberately not the same backend the
  operation is metered under, since the crypto and the storage effect are
  two different backends here. See `docs/observability/engineering.md`'s
  operation-to-servicer-method table for the full mapping.

## Keys/certs totals: increment/decrement on the request path, reconcile on a sweep

`metrics.KeysTotal`/`CertsTotal` are updated two ways, deliberately kept
separate:

- **On the request path**, a successful key create/import or certificate
  save calls `metrics.IncrementKeysTotal`/`IncrementCertsTotal`; a successful
  certificate delete calls `DecrementCertsTotal`. `DeleteKey` only schedules
  the deletion, so `DecrementKeysTotal` is called later, by the purge that
  removes the key (`PurgeDueKeys`). These are a direct
  `prometheus.Gauge.Inc()`/`.Dec()` — O(1), no backend call. An earlier
  version of this instrumentation recounted by calling `ListKeys`/`ListCerts`
  on every create/delete (`refreshKeysTotal`/`refreshCertsTotal`); that turns
  every key operation into O(n) work in however many keys/certs the backend
  holds, and for a remote backend (`awskms`, `gcpkms`, `azurekv`, `vault`)
  adds a network round trip — and API-throttling risk — to every request.
  Neither belongs on the request path.
- **On a periodic sweep**, `updateBackendMetrics` (`pkg/server/server.go`,
  every `backendMetricsInterval`) recounts each backend by actually listing
  it and publishes the absolute count with `metrics.SetKeysTotal`/
  `SetCertsTotal`. This is the reconciliation point: an incrementing counter
  can desync from reality (a backend mutated outside this process — a
  PKCS#11 token managed by another tool, a direct store write — or simply a
  gauge that was never seeded), and only a real recount can correct that.
  Bounding *how often* the recount runs, rather than never running one, is
  what keeps drift from persisting indefinitely without paying its O(n) cost
  on every request.

`SaveCertificateChain` deliberately does **not** call `IncrementCertsTotal`:
a chain is stored under a distinct key (`storage.CertChainPath`) that
`storage.ListCerts` explicitly excludes from the count `CertsTotal` tracks
(see `storage/namespace.go`), so saving one does not change that count.

## Backend health and keys/certs reconciliation: one `ListKeys` call, not two

`updateBackendMetrics` calls each backend's `ListKeys` **exactly once** per
sweep and derives both signals from that one call: an error means the
backend is unhealthy (`metrics.SetBackendHealth(name, false)`, recorded as an
`OpHealthCheck` failure); success means both healthy and the real key count
(`metrics.SetKeysTotal(name, len(keys))`). `ListCerts` is a second,
unavoidable call for the certs count (there is no combined primitive), but
that is one call per backend for one gauge, not a second call duplicating
one already made.

This does **not** reuse `pkg/server.initializeHealth`'s registered
`health.Checker` checks (`s.healthChecker`, consulted on demand by REST's
`GET /health/ready`): `Checker.Ready(ctx)` returns only a
status/message/latency/error per check, never the key list a count needs, so
routing the sweep through it would still cost a second `ListKeys` per
backend — the same duplication under a different name. There was also no
existing scheduling to inherit: readiness runs synchronously per HTTP
request, and `pkg/config.HealthConfig` carries no interval field.
`backendMetricsInterval` (30s) instead matches the resource collector's own
existing cadence (`metrics.StartResourceCollector`), so there is one
periodic-metrics schedule in the codebase, not two.

Neither sweep adds a `Health()`/`Ping()` method to the `Backend` interface:
every backend already has a real, in-use responsiveness probe (`ListKeys`),
and a second one every backend implementation would have to grow in lockstep
would duplicate it for no gain. If a future backend genuinely cannot answer
`ListKeys` cheaply, that is a reason to revisit this choice for that backend
specifically — not a reason to invent a parallel interface method today for
backends that don't have the problem.

## Requests: recorded around the handlers go-xkms registers

`xkms_http_requests_total`, `xkms_grpc_requests_total`, their duration
histograms and the `http` and `grpc` values of `xkms_active_connections` are
recorded per request by `metrics.HTTPMiddleware` and
`metrics.GRPCUnaryServerInterceptor`/`GRPCStreamServerInterceptor`.

The standalone REST server (`pkg/api/rest/server.go`) and the standalone gRPC
server (`pkg/api/grpc/server.go`) install them on their own router and
interceptor chain. The unified server cannot: go-qrdb constructs it and takes
neither an HTTP middleware nor a gRPC interceptor from its host. There the two
service modules (`pkg/apimodule`: `Module` and `AdminModule`) put them around
the routes and the service methods they register
(`pkg/apimodule/module_metrics.go`). The standalone servers do not register
through the modules, so no request is counted twice.

go-qrdb calls one gRPC method handler for four kinds of caller, and only the
first is a network gRPC call:

| Caller | Recognized by | Counted as gRPC |
|---|---|---|
| network gRPC listener | an interceptor chain is passed | yes |
| unix socket listener | the peer address is a unix address | no |
| MCP tool derived from the method | no interceptor is passed | no |
| REST route derived from the method (`POST /<service>/<method>`) | no interceptor is passed | no |

What follows from recording at the handler:

- A gRPC call that go-qrdb's interceptors refuse (authentication,
  authorization) is counted with the status it is answered with, because the
  chain runs inside the method handler. A call to a method nobody registered
  is not.
- An HTTP request go-qrdb refuses before the handler (`401`, `403`, a rate
  limit, no matching route) is not counted.
- go-qrdb's own routes, such as `/health`, and its own gRPC services are not
  counted.

[`user.md`](user.md#requests-and-connections-by-transport) lists what this
means per transport.

## Connections: `ConnectionTracker` only where xkms owns the listener

`metrics.ConnectionTracker` (increment on connect, decrement on `Close`)
counts connections on the listener of the **standalone unix server**
(`pkg/api/unix/grpc_server.go`'s `connMetricsHandler`, a `grpc.StatsHandler`),
which xkms opens itself. The HTTP middleware and the gRPC interceptors use it
per request, so the `http` and `grpc` values are requests in progress, not
open sockets.

**No connection of the unified server is counted**: not on its unix socket,
and not on its QUIC and MCP listeners. go-qrdb constructs that server, owns
its listeners and accepts the connections. It reports them to a module that
implements its optional `ModuleConnObserver`, which go-xkms does not
implement. A second QUIC or MCP listener in xkms, only to have an accept loop
to count, would duplicate go-qrdb's transport and contradict the "one unified
server" design. `ProtocolQUIC` and `ProtocolMCP` remain defined in
`pkg/metrics`, but nothing calls `NewConnectionTracker(ProtocolQUIC)` or
`NewConnectionTracker(ProtocolMCP)`.

## Rejected: keeping `MetricsAdapter`/`NoOpMetrics`/`WithMetrics`

The adapter interface existed to let "calling applications implement custom
metrics collection strategies" — but go-xkms has exactly one metrics
strategy, Prometheus, and every consumer of xkms (xkmsd, the embedded SDK) is
this same repository. A pluggable-adapter seam with one real caller and zero
alternate implementations is speculative generality this project's
conventions forbid (YAGNI); it was deleted in the same change that gave the
real Prometheus API its callers, along with the 54 `Metric*` string constants
and 15 `Op*` constants (trimmed to the ones a real operation now uses) that
existed only to feed it.
