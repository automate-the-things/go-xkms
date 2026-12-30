# Observability — API

> **Status: NORMATIVE** · Feature: `observability` · Repo: `go-xkms` · Last verified: 2026-12-27

## Capability matrix

| Capability | Surface | Permission |
|---|---|---|
| Scrape metrics | `GET /metrics` on the metrics listener (`metrics.path` on `metrics.port`; neither has a default) | none (unauthenticated; bind the listener to a trusted network) |

This is the only network capability this feature adds: one `promhttp` endpoint
(`pkg/server.startMetrics`), not a capability
reachable through REST, gRPC, Unix, QUIC, MCP, or the embedded SDK the way
[`key-management/api.md`](../key-management/api.md)'s "six transports" model
describes. There is no RPC, no request/response DTO, and no permission to
declare — the endpoint is Prometheus's own exposition format, unauthenticated
by design (the same posture Prometheus's own `/metrics` convention assumes),
which is why `metrics.port`/`metrics.path` should be bound to a network only
your scrape targets (Prometheus, an operator's `curl`) can reach.

## What every transport contributes, indirectly

Every operation, whichever transport it arrives on, updates the operation
counters and histograms this endpoint serves, because `XKMSService` records
them below all transports. The request metrics are different: they cover REST
and network gRPC only, see
[`user.md`](user.md#requests-and-connections-by-transport). See [`architecture.md`](architecture.md) for exactly which method
call increments which series, and [`engineering.md`](engineering.md) for the
full metric/label reference.

## For a program that builds the server itself

`pkg/server.Server` has two methods for this endpoint:

- `RegisterMetricsGatherer(prometheus.Gatherer)` adds a registry to what the
  endpoint answers, beside the default registry. It works before and after the
  server has started. xkmsd adds the registry of its ACME server this way.
- `SetMetricsListener(net.Listener)` serves the endpoint on a listener that is
  already bound, in place of `metrics.port`.

## Example scrape

```
$ curl -s http://kms.example.com:9090/metrics | grep xkms_operations_total
xkms_operations_total{backend="tpm2",operation="sign",status="success"} 42
xkms_operations_total{backend="pkcs11",operation="generate",status="error"} 1
```
