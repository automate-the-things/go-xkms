# Testing

> **Status: REFERENCE** · Last verified: 2026-12-27
> Legacy, unabsorbed notes on how the ACME GUI code is tested.

## Frontend

The admin package has unit tests in `packages/admin/test/`, run with Node's
test runner (`packages/admin/package.json:11`). They cover creating a tenant
and looking up an order. The client and shared packages have none.

```bash
make test-web                                     # includes the admin SPA tests
cd pkg/acme/web && npm -w packages/admin test     # only those tests
cd pkg/acme/web && npm run check                  # svelte-check, admin and client
```

## Go API routers

The API routers are plain `http.Handler`s, tested with `httptest` in
`pkg/acme/gui/admin/api/{admin_api_test,order_account_test}.go` and
`pkg/acme/gui/client/api/{client_api_test,security_test,device_handlers_simulator_test}.go`.
`pkg/acme/gui/admin/spa_routes_test.go` (`gui` tag) checks that the admin
router serves exactly the paths the admin SPA's client calls:

```go
router := adminapi.NewRouter(client, logger, adminapi.WithInProcessTransport())
req := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
w := httptest.NewRecorder()
router.ServeHTTP(w, req)
```

`NewRouter` takes a `trustedca.Client` for admin
(`pkg/acme/gui/admin/api/router.go:39`). For the client router it takes a
`workflow.Workflow`, which may be nil, and the client `*service.Service`
(`pkg/acme/gui/client/api/router.go:43`).

```bash
go test ./pkg/acme/gui/...                          # routers, guard, webui
go test -tags "gui codec_json" ./pkg/acme/gui/...   # adds the gui-tagged tests
```

The gui-tagged tests are `app_security_test.go` in both apps, and
`spa_routes_test.go` and `spa_envelope_test.go` in the admin app.

The desktop apps bind no port, so you cannot `curl` a running window.

## Integration

`test/integration/acmeserver/acmeserver_gui_test.go` (`integration` tag)
checks that the admin SPA is served at `/ui/admin/`, falls back to
`index.html`, serves static assets, and handles a missing asset. No Makefile target
runs this package.

## Build verification

```bash
cd pkg/acme/web && npm run build && npm run check
CGO_ENABLED=1 go build -tags "gui production webkit2_41" ./cmd/acme-client
```
