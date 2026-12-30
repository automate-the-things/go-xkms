# ACME GUIs — Architecture

> **Status: NORMATIVE** · Feature: `acme` · Repo: `go-xkms` · Last verified: 2026-12-27

The ACME GUIs are two Svelte 5 single-page apps (admin, client) built once
and embedded in Go. Each bundle runs unchanged in every host; only the API
base URL and the origin policy differ.

## Hosts

| Host | Code | Serves | Binary |
|------|------|--------|--------|
| `xkmsd` admin module | `cmd/xkmsd/admin.go` | Admin app at `/admin-ui` | `xkmsd` |
| Admin desktop (Wails) | `pkg/acme/gui/admin` | Admin app + admin router, in-process | `xkmsctl acme gui` (`-tags gui`) |
| Client desktop (Wails) | `pkg/acme/gui/client` | Client app + client router, in-process | `trusted-acme-client`, no subcommand (`-tags gui`) |
| Client web host | `cmd/acme-client/serve.go` | Client app at `/ui/client/` + client router | `trusted-acme-client serve` (`-tags gui`) |
| ACME API server | `pkg/acme/api/server` via `webui.RegisterRoutes` | Admin app at `/ui/admin/` | none; only tests build this server |

All admin hosts embed the same bundle: `xkmsd` takes
`pkg/acme/web/packages/admin` directly, and `webui.AdminAssets` is that same
package's `Assets`. Likewise `webui.ClientAssets` is
`pkg/acme/web/packages/client`'s `Assets`.

```
pkg/acme/web (npm run build)
   |
   +--> packages/admin/dist  --embed--> xkmsd /admin-ui
   |                         --embed--> webui.AdminAssets --> xkmsctl acme gui, /ui/admin/
   +--> packages/client/dist --embed--> webui.ClientAssets --> trusted-acme-client (window, serve)
```

## Desktop hosts (Wails v2)

1. Wails opens a native webview. Its `AssetServer` has `Assets` set to the
   embedded `dist/` and `Handler` set to the API router.
2. Wails serves a GET from `Assets` first and falls back to `Handler` when
   the file does not exist. Every non-GET goes to `Handler`.
3. The app's `GetApiBaseUrl()` binding returns `""`, a same-origin base, so
   every call is `fetch('/api/v1/...')` or `fetch('/admin/...')` against the
   window's own origin.

The desktop hosts open **no network listener**. Nothing outside the process
can reach a route. Both routers are built with the in-process guard option,
which accepts every origin because the webview's origin is not knowable.
Closing the window ends the process.

| | Admin desktop | Client desktop |
|-|---------------|----------------|
| App constructor | `admin.NewApp(cfg, client trustedca.Client, logger)` | `client.NewApp(cfg, svc *service.Service, client, logger)` |
| Backend | ACME admin API through the SDK client (`sdk/go/acme/gui`) | Local client service built from the config file |
| Window | "Trusted CA Admin", 1280×800, minimum 1024×700 | "Trusted ACME Client", 1024×768, minimum 800×600 |
| Linux program name | `xkmsctl` | `trusted-acme-client` |

## Web hosts

`webui.RegisterSPA(router, assets, prefix, logger, opts...)` mounts an app
under a prefix: it strips the prefix and serves files from `dist/`, falling
back to `index.html` for unknown paths. Its `WithAPIBaseURL` option injects
`window.__API_BASE_URL__` into the page.

- `trusted-acme-client serve` mounts the client app at `/ui/client/` on the
  client router itself, with the advertised API base URL, and redirects
  `GET /` to it. The router uses the network guard (same-host origins
  only).
- `xkmsd` mounts the admin app with its own module option
  (`WithAdminWebUI`) at `/admin-ui`. The app calls `xkmsd`'s ACME admin API
  on the same origin.
- `webui.RegisterRoutes` mounts the admin app at `/ui/admin/` with no
  options. Only `pkg/acme/api/server` calls it.

## Transport detection

`pkg/acme/web/packages/shared/src/api/transport.ts`:

- `isWailsAvailable()` is true when `window.runtime` or `window.go` exists.
- `getApiBaseUrl()` returns `window.__API_BASE_URL__` if set, else `''`.
- `initTransport()` calls `runtime.Call('main.App', 'GetApiBaseUrl')` in a
  Wails host and stores the result on `window.__API_BASE_URL__`. Outside
  Wails it keeps the injected or empty base.

Each app calls `initTransport()` once, when its root component mounts.

## Why HTTP and not Wails bindings

The apps reach Go only through `fetch()`, never through generated Wails
bindings:

- the same calls work in the desktop and the web hosts;
- the routers are testable with plain `httptest`;
- the frontend has no compile-time dependency on Go types.

## Build tags

`pkg/acme/gui/admin/app.go`, `pkg/acme/gui/client/app.go`,
`cmd/acme-client/gui.go`, `cmd/acme-client/serve.go` and
`cmd/xkmsctl/acme_gui.go` carry `//go:build gui`. Without the tag,
`trusted-acme-client` has no window and no `serve`, prints its help text when
run with no subcommand, and needs neither cgo nor WebKit2GTK. A binary whose
window opens also needs the Wails `production` tag; with `gui` alone Wails
links a stub. `xkmsd` embeds the admin bundle with no tag.

## Package layout

```
pkg/acme/gui/
  admin/          app.go (gui), config.go, errors.go
    api/          admin router and handlers
  client/         app.go (gui), config.go, errors.go
    api/          client router and handlers
  guard/          origin check and CORS for both routers
  webui/          embed.go (AdminAssets, ClientAssets), handler.go (RegisterSPA, RegisterRoutes)
pkg/acme/web/     npm workspace: packages/{shared,admin,client}
```

## Where to go next

- [api.md](api.md) — the routes each router serves
- [engineering.md](engineering.md) — building, frontend development, testing
- [acme-issuance/architecture.md](../acme-issuance/architecture.md) — the ACME server behind the admin API
