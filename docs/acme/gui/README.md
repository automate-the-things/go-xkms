# GUI System

> **Status: REFERENCE** · Last verified: 2026-12-27
> Legacy, unabsorbed notes on the ACME admin and client Svelte SPAs and their Wails desktop hosts.

The ACME stack ships two Svelte 5 single-page apps, built from the npm
workspace at `pkg/acme/web/packages/{admin,client,shared}`:

- **Admin SPA** (`pkg/acme/web/packages/admin`). `xkmsd` serves it at
  `/admin-ui`: `newAdminModule` takes its embedded `dist/`
  (`cmd/xkmsd/admin.go:100`) and mounts it with `WithAdminWebUI`
  (`cmd/xkmsd/admin.go:112`, prefix constant at `:53`). See
  [acme-issuance/user.md](../../acme-issuance/user.md#browsing-the-api-interactively).
- **Client SPA** (`pkg/acme/web/packages/client`). The `trusted-acme-client`
  desktop GUI (`cmd/acme-client/gui.go`, built with `-tags gui`) hosts it in a
  window. `trusted-acme-client serve` (same tag, `cmd/acme-client/serve.go`)
  serves it to a browser at `/ui/client/`.

- **Admin desktop** (`pkg/acme/gui/admin`). `xkmsctl acme gui`, built with
  `-tags gui` (`make build-cli-gui`), hosts it (`cmd/xkmsctl/acme_gui.go:116`).
  See [acme-issuance/cli.md](../../acme-issuance/cli.md#xkmsctl-acme-gui).

One host for the admin SPA exists in code but no binary uses it:

- `pkg/acme/api/server` mounts the SPA at `/ui/admin/` through
  `webui.RegisterRoutes` (`pkg/acme/api/server/server.go:721`). Nothing outside
  that package calls `server.NewMultiProtocolServer`
  (`pkg/acme/api/server/server.go:180`).

```
        Desktop (Wails, -tags gui)                    Web (xkmsd)
   +-----------------------------------+      +--------------------------+
   | native webview                    |      | browser tab              |
   |  Svelte SPA --fetch()             |      |  admin SPA at /admin-ui  |
   |        |  same origin, no socket  |      |        | fetch()         |
   |  Wails AssetServer                |      |        v                 |
   |   Assets: embedded dist/          |      | xkmsd admin module       |
   |   Handler: gorilla/mux API router |      |  /admin/*, /api/v1/...   |
   +-----------------------------------+      +--------------------------+
```

The client router serves `/api/v1/*`. The admin router serves `/admin/*` and
`/api/v1/tenants/*`.

## Binaries

| Binary | CLI | Desktop GUI | Web GUI |
|--------|-----|-------------|---------|
| `trusted-acme-client` (`cmd/acme-client`) | cobra subcommands | running with no subcommand when a display is present (`-tags gui`) | `serve`: client SPA at `/ui/client/` (`-tags gui`) |
| `xkmsctl` | cobra subcommands | `xkmsctl acme gui` (`make build-cli-gui`) | -- |
| `xkmsd` | -- | -- | admin SPA at `/admin-ui` |

## Quick Start

No Makefile target builds these SPAs or `trusted-acme-client`. The `dist/`
bundles are committed, so a Go build embeds them as they are:

```bash
# Rebuild the SPAs (optional; dist/ is committed)
cd pkg/acme/web && npm ci && npm run build && cd -

# Build and launch the desktop client (needs cgo, Wails v2 and WebKit2GTK)
CGO_ENABLED=1 go build -tags "gui production webkit2_41" -o bin/trusted-acme-client ./cmd/acme-client
./bin/trusted-acme-client
```

The `production` tag is needed for a window that opens. With `-tags gui` alone
the code compiles, but Wails links its stub instead of a webview. See
[building.md](building.md#go-binaries).

## Documentation

| Document | Description |
|----------|-------------|
| [Architecture](architecture.md) | Desktop and web hosting, transport detection, build tags |
| [Getting Started](getting-started.md) | Prerequisites, setup, first run |
| [Building](building.md) | npm workspace, Go build commands |
| [Client GUI](client/) | ACME client desktop application |
| [Admin GUI](admin/) | CA admin SPA and its hosts |
| [Frontend Development](frontend-development.md) | Workspace, components, stores, adding views |
| [Component Library](component-library.md) | Shared Svelte components reference |
| [Theming](theming.md) | Dark/light mode, Tailwind configuration |
| [Testing](testing.md) | Testing strategy |
| [Troubleshooting](troubleshooting.md) | Common issues and fixes |
