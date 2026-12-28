# Getting Started

> **Status: REFERENCE** · Last verified: 2026-12-27
> Legacy, unabsorbed notes on setting up and running the ACME SPAs and the `trusted-acme-client` desktop GUI.

## Prerequisites

| Requirement | Version | Notes |
|-------------|---------|-------|
| Go | as in `go.mod` (1.27.5) | |
| Node.js + npm | 20+ | Only to rebuild the SPAs. Vite 6 needs a current Node LTS |
| Wails CLI | v2 | Optional: `wails dev` / `wails build` from `cmd/acme-client`. `go.mod` pins the library at v2.17.2 |
| cgo | enabled | Desktop (`-tags gui`) builds only |

### Linux dependencies

Desktop builds link GTK 3 and WebKit2GTK through Wails v2:

```bash
# Debian/Ubuntu
sudo apt install build-essential libgtk-3-dev libwebkit2gtk-4.1-dev

# Fedora
sudo dnf install gtk3-devel webkit2gtk4.1-devel
```

The `webkit2_41` build tag selects WebKit2GTK 4.1. On a distribution that has
only 4.0, install the 4.0 package and leave the tag out.

## Setup

```bash
cd pkg/acme/web
npm ci
npm run build      # optional: dist/ is committed
```

## Dev mode

The Vite dev servers give hot module replacement:

```bash
cd pkg/acme/web
npm run dev:admin    # http://localhost:5173, /api proxied to https://localhost:8443
npm run dev:client   # http://localhost:5174, /api proxied to http://localhost:18443
```

Edit the `server.proxy` block of each package's `vite.config.ts` to point at
your backend. Only `/api` is proxied. The admin SPA also calls `/admin/*`, so
add that prefix to the proxy block to use those views in dev mode.

## Building and running

```bash
# Desktop client GUI
CGO_ENABLED=1 go build -tags "gui production webkit2_41" -o bin/trusted-acme-client ./cmd/acme-client
./bin/trusted-acme-client          # no subcommand opens the window

# Desktop admin GUI
make build-cli-gui                 # then: bin/xkmsctl acme gui

# xkmsd, which serves the admin SPA at /admin-ui
make build-servers
```

`xkmsctl acme gui` needs `--tls-cert` and `--tls-key`. See
[acme-issuance/cli.md](../../acme-issuance/cli.md#xkmsctl-acme-gui).
