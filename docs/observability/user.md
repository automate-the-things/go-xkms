# Observability — User Guide

> **Status: NORMATIVE** · Feature: `observability` · Repo: `go-xkms` · Last verified: 2026-12-27

## Enabling metrics

```yaml
metrics:
  enabled: true
  port: 9090
  path: /metrics
```

With `enabled: true`, xkmsd serves Prometheus-format metrics at
`http://<host>:<port><path>` for as long as the daemon runs. Set all three
keys: `port` and `path` have no default. The listener binds `server.host`.
Point a Prometheus `scrape_config` at it:

```yaml
scrape_configs:
  - job_name: xkms
    static_configs:
      - targets: ["kms.example.com:9090"]
```

Bind the metrics port to a network only your monitoring stack can reach —
the endpoint is unauthenticated (see [`api.md`](api.md)).

## What you get

- **Per-operation totals, durations, and errors** — key
  generate/get/delete/list/import/export/rotate/copy/wrap/unwrap (both the
  BYOK ceremony and the by-key-ID PKCS#11 `C_WrapKey`/`C_UnwrapKey`
  primitives)/export-material/get-import-parameters, crypto
  sign/verify/encrypt/decrypt/derive-key/derive-key-ECDH/attest, and CA
  issue/revoke/sign-CSR/generate-CRL — each labeled by backend and outcome,
  so you can build a dashboard panel like "sign operations by backend, error
  rate over 5m" directly from `xkms_operations_total` and `xkms_errors_total`.
  See [`engineering.md`](engineering.md)'s operation-to-servicer-method table
  for the full list of operation names and which backend each is labeled
  with.
- **Real backend health**, not a static "up" value: `xkms_backend_healthy`
  reflects the same responsiveness probe the daemon's own readiness check
  uses, refreshed every 30 seconds. A backend that stops responding (a
  disconnected PKCS#11 token, an unreachable cloud KMS) shows `0` within one
  refresh cycle.
- **Keys and certificates per backend** (`xkms_keys_total`,
  `xkms_certs_total`), refreshed on every create, on every certificate delete
  and on the same 30-second cycle as backend health, so a dashboard can alert
  on an unexpected count change. A deleted key stays in the count while it is
  pending deletion; the count falls when the purge removes the key.
- **Overdue key rotations** (`xkms_keys_rotation_overdue`): keys whose
  automatic rotation is due and that the last complete rotation run did not
  rotate. The daemon looks for due keys every minute. The value stays as it was
  when a run could not read the keys of every tenant.
- **Lost audit events** (`xkms_audit_write_failures_total`, labeled by
  operation): informational ACME audit events that could not be written.
- **ACME metrics**, on the same endpoint, when xkmsd runs its ACME server:
  `acme_requests_total`, `acme_request_duration_seconds`,
  `acme_certificates_issued_total`, `acme_certificates_revoked_total`,
  `acme_certificate_issuance_duration_seconds`,
  `acme_accounts_created_total`, `acme_challenges_completed_total`,
  `acme_pending_challenges`, `acme_active_orders` and `acme_errors_total`.
- **Request totals and durations** for HTTP (`xkms_http_requests_total`,
  `xkms_http_request_duration_seconds`) and gRPC (`xkms_grpc_requests_total`,
  `xkms_grpc_request_duration_seconds`), and the **requests in progress**
  (`xkms_active_connections`). See
  [Requests and connections by transport](#requests-and-connections-by-transport)
  for what is counted.
- **Resource metrics** (goroutines, heap, GC pause, uptime) for basic
  capacity monitoring.

## Requests and connections by transport

The operation metrics (`xkms_operations_total`, `xkms_errors_total`) count an
operation whichever transport it arrives on. The request metrics depend on the
transport. On the unified server xkmsd runs:

| Transport | Request total and duration | `xkms_active_connections` |
|---|---|---|
| REST, over TCP and HTTP/3: the API and admin routes, the web UIs, CORS preflight requests | yes, `xkms_http_*` | `protocol="http"`: requests in progress |
| Network gRPC: `KeystoreService` and `AdminService` | yes, `xkms_grpc_*` | `protocol="grpc"`: calls in progress |
| gRPC over the unix socket | no | no |
| MCP | no | no |
| QUIC | no | no |

QUIC and MCP connections are not counted. HTTP/3 requests are counted as HTTP
requests, not as QUIC connections. `protocol="unix"` counts the open
connections of the standalone unix server (`pkg/api/unix`), which xkmsd does
not run; the embeddable sign server (`sdk/go/signserver`) uses it.

Not counted on the unified server either:

- HTTP requests refused before they reach a go-xkms handler: a missing or
  invalid credential (`401`), a missing permission (`403`), a rate limit, or an
  unknown path. A rise in refused REST requests does not show in
  `xkms_http_requests_total`. Refused gRPC calls to the two services above do
  show, as `Unauthenticated` or `PermissionDenied`.
- The server's own routes, such as `/health`, and its own gRPC services.
- The REST form of a gRPC method, `POST /<service>/<method>`, for example
  `/xkms.v1.KeystoreService/ListBackends`.

## Useful queries

Error rate by operation:

```promql
sum by (operation) (rate(xkms_errors_total[5m]))
```

p95 operation latency:

```promql
histogram_quantile(0.95, rate(xkms_operation_duration_seconds_bucket[5m]))
```

Backend down:

```promql
xkms_backend_healthy == 0
```

Automatic key rotation behind:

```promql
xkms_keys_rotation_overdue > 0
```

## Disabling metrics

Set `metrics.enabled: false`: xkmsd then neither serves the endpoint nor
collects. Call `metrics.Disable()` if you are embedding xkms as a library
(`sdk/go`) and want to silence collection at runtime without restarting. Every `Record*`/`Set*` call becomes a true no-op
while disabled — nothing is buffered and replayed when re-enabled.
