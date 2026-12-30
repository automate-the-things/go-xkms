# ACME GUIs — Engineering Guide

> **Status: NORMATIVE** · Feature: `acme` · Repo: `go-xkms` · Last verified: 2026-12-27

How to build, develop and test the ACME GUIs: the npm workspace in
`pkg/acme/web` and the Go hosts in `pkg/acme/gui`, `cmd/acme-client` and
`cmd/xkmsctl`. For the design, see [architecture.md](architecture.md).

## Prerequisites

| Requirement | Version | Needed for |
|-------------|---------|------------|
| Go | as in `go.mod` | Every build |
| Node.js + npm | current LTS (Vite 6) | Rebuilding the apps only; `dist/` is committed |
| cgo + a C compiler | `CGO_ENABLED=1` | Desktop (`-tags gui`) builds |
| GTK 3 + WebKit2GTK (Linux) | 4.0, or 4.1 with the `webkit2_41` tag | Desktop builds |
| Wails CLI | v2 | Optional: `wails dev` / `wails build` from `cmd/acme-client` |

Linux packages for desktop builds:

```bash
# Debian/Ubuntu
sudo apt install build-essential libgtk-3-dev libwebkit2gtk-4.0-dev
# Fedora
sudo dnf install gtk3-devel webkit2gtk4.0-devel
```

Distributions that ship only WebKit2GTK 4.1 need the `webkit2_41` tag as
well: `-tags "gui production webkit2_41"`. `make build-cli-gui` already
passes it.

## Building

### Frontend

The `dist/` output of each package is committed and embedded by Go, so
rebuild only after editing the Svelte sources.

```bash
cd pkg/acme/web
npm ci            # install the workspace from package-lock.json
npm run build     # admin, then client
```

| Script | Effect |
|--------|--------|
| `npm run build` | Build admin, then client |
| `npm run build:admin` / `build:client` | Build one app |
| `npm run dev:admin` / `dev:client` | Vite dev server with hot reload |
| `npm run preview:admin` / `preview:client` | Serve the built bundle |
| `npm run check` | `svelte-check` on both apps |

No Makefile target builds `pkg/acme/web`. `make test-web` runs the admin
app's unit tests.

### Go binaries

```bash
# xkmsd, which embeds the admin app for /admin-ui
make build-servers

# xkmsctl with the admin desktop (cgo, -tags gui, WebKit2GTK 4.1)
make build-cli-gui

# trusted-acme-client, CLI only (no cgo, no WebKit)
go build -o bin/trusted-acme-client ./cmd/acme-client

# trusted-acme-client with the desktop window and serve
CGO_ENABLED=1 go build -tags "gui production webkit2_41" -o bin/trusted-acme-client ./cmd/acme-client
```

The `production` tag is needed for a window that opens: with `-tags gui`
alone the code compiles, but Wails links a stub instead of a webview.

No Makefile target builds `cmd/acme-client`. `cmd/acme-client/wails.json`
lets `wails build` run from `cmd/acme-client`; its frontend build command is
`npm run build:client` in `pkg/acme/web`.

## Frontend development

### Workspace

```
pkg/acme/web/
  package.json            npm workspace root
  packages/
    shared/               @trustedca/shared
      src/api/            client.ts, transport.ts, types.ts, setup.ts, barrier.ts,
                          barrier-types.ts, lossless-json.ts
      src/components/     shared Svelte components
      src/stores/         theme.ts, notifications.ts, seal.svelte.ts, setup-wizard.svelte.ts
      src/utils/          formatters.ts, validators.ts
    admin/                @trustedca/admin
      src/views/          one component per view
      src/lib/api/        admin-api.ts
      src/App.svelte      root component and sidebar navigation
      test/               node --test tests
    client/               @trustedca/client
      src/views/
      src/lib/api/        client-api.ts
      src/App.svelte
```

Stack: Svelte 5, Vite 6, Tailwind CSS 4 (`@tailwindcss/vite`) and daisyUI 5.
The apps import shared code as `@trustedca/shared/...`; each
`vite.config.ts` aliases that to `../shared/src` and builds with base `./`.

### Dev servers

```bash
cd pkg/acme/web
npm run dev:admin     # http://localhost:5173, /api proxied to https://localhost:8443
npm run dev:client    # http://localhost:5174, /api proxied to http://localhost:18443
```

Edit the `server.proxy` block of each package's `vite.config.ts` to point
at your backend. The admin proxy covers `/api` only, so `/admin/*` calls
need a proxy entry of their own when you develop against a live server.

### Adding a view

1. Create `src/views/MyView.svelte` in the admin or client package.
2. Import it in `App.svelte`.
3. Add a navigation item: `{ label: 'My View', icon: 'dashboard', view: 'my-view' }`.
4. Add the branch in the template: `{:else if activeView === 'my-view'} <MyView />`.

Icon keys known to `Sidebar.svelte`: `dashboard`, `certificate`, `accounts`,
`tenants`, `settings`, `connection`, `register`, `request`, `renew`,
`revoke`, `device`, `autorenew`, `config`, `challenge`, `lock`, `orders`,
`ca`, `audit`. An unknown key renders the `dashboard` icon (the client
app's Certificates entry uses `certificates`, so it shows that icon).

### Adding an API call

Frontend: add a typed wrapper to the app's `lib/api/*-api.ts`, calling the
shared `apiClient` with the full path:

```typescript
import { apiClient } from '@trustedca/shared/api/client';

const cert = await apiClient.get<ManagedCertInfo>(`/api/v1/certificates/${name}`);
```

`apiClient` has `get<T>(path, params?)`, `post<T>(path, body?)`,
`put<T>(path, body?)`, `patch<T>(path, body?)` and `delete<T>(path)`. It:

- prefixes `getApiBaseUrl()` (empty, same-origin, unless
  `window.__API_BASE_URL__` is set);
- sends `Content-Type: application/json` and `Accept: application/json`;
- adds `Authorization: Bearer ...` and `X-Tenant-ID` when set;
- unwraps `data` from the response, except for a list, which keeps its
  `{ data, pagination }` envelope;
- throws `ApiClientError` (`status`, `code`, `message`) on failure;
- clears the auth state on 401.

Backend: add the route to `pkg/acme/gui/admin/api/router.go` or
`pkg/acme/gui/client/api/router.go`. For the admin router, the route must
also be an ACME admin API route that the app calls, or
`spa_routes_test.go` fails.

`shared/src/api/types.ts` is kept by hand to match the Go JSON: envelope
(`ApiResponse<T>`, `ApiError`, `Pagination`), CA (`CAStatus`, `CAStats`,
`CertificateInfo`, `AccountInfo`, `OrderInfo`), tenant (`TenantInfo`,
`TenantSettingsInfo`, `EABInfo`, `CreateTenantRequest`), client
(`RegisterRequest`, `CertRequest`, `AccountConfig`, `CertificateSpec`,
`ManagedCertInfo`) and device (`EnrollRequest`, `AttestRequest`,
`EABDeviceInfoDTO`).

### Stores

```typescript
import { setThemeMode, toggleTheme, initTheme } from '@trustedca/shared/stores/theme';
initTheme();             // once, in the root onMount
setThemeMode('system');  // 'light' | 'dark' | 'system'
toggleTheme();           // light <-> dark

import { notifySuccess, notifyError } from '@trustedca/shared/stores/notifications';
notifySuccess('Certificate issued');
notifyError('Request failed', 10000);  // optional duration in ms
```

The theme mode persists in `localStorage` under `trustedca-theme`.
Notifications close after 5 seconds by default, 8 for `notifyError`; the
`<Toast />` component renders them.

### Shared components

All take props with `export let`, except `StepIndicator`, which uses
`$props()`.

| Component | Props | Events |
|-----------|-------|--------|
| `Button` | `variant`, `size`, `disabled`, `loading`, `type` | `click` |
| `Card` | `title`, `subtitle`, `noPadding` | |
| `DataTable` | `columns`, `data`, `loading`, `emptyMessage`, `sortKey`, `sortDirection`, `currentPage`, `totalPages`, `showPagination`, `onPageChange`, `onRowClick` | |
| `FormField` | `label`, `error`, `required`, `hint`, `id` | |
| `LoadingSpinner` | `size`, `color` | |
| `Modal` | `open`, `title`, `size`, `closeable` | `close` |
| `Pagination` | `currentPage`, `totalPages` | `pageChange` |
| `Sidebar` | `items`, `activeView`, `collapsed`, `title` (default "Trusted CA") | `navigate` |
| `StatusBadge` | `status` | |
| `StepIndicator` | `steps`, `currentIndex` | |
| `Tabs` | `tabs`, `activeTab` | `change` |
| `Toast` | none | |

`StatusBadge` colours: green for `valid`, `active`, `issued`, `ready`; red
for `expired`, `revoked`, `deactivated`, `deleted`, `invalid`; blue for
`pending`, `processing`; amber for `pending-rotation`, `expiring`,
`suspended`, `unused`; slate for anything else.

### Theming

Each app's `app.css` starts with:

```css
@import "tailwindcss";
@source "../../shared/src/**/*.{svelte,ts,js}";
@plugin "daisyui";
```

There is no `@custom-variant` for `dark`, so Tailwind's `dark:` classes
follow the OS `prefers-color-scheme`, not the theme store. The Settings
toggle therefore has no visible effect on `dark:` styles. Adding
`@custom-variant dark (&:where(.dark, .dark *));` to `app.css` would tie
them to the store's class.

## Testing

### Frontend

```bash
cd pkg/acme/web
npm run check                              # svelte-check, both apps
npm -w packages/admin test                 # node --test test/*.test.ts (admin only)
```

The admin tests cover creating a tenant and looking up an order.
`make test-web` runs them too. The client package has no test script.

### Go routers and hosts

The routers are plain `http.Handler`s, tested with `httptest`:

```go
router := adminapi.NewRouter(client, logger, adminapi.WithInProcessTransport())
req := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
w := httptest.NewRecorder()
router.ServeHTTP(w, req)
```

| Test | Checks |
|------|--------|
| `pkg/acme/gui/admin/api/admin_api_test.go`, `order_account_test.go` | Admin router handlers |
| `pkg/acme/gui/client/api/client_api_test.go`, `security_test.go`, `device_handlers_simulator_test.go` (`tpm_simulator`) | Client router handlers, origin check, device routes |
| `pkg/acme/gui/admin/spa_routes_test.go` (`gui`) | Router serves exactly the paths the admin app calls |
| `pkg/acme/gui/admin/spa_envelope_test.go` (`gui`) | The embedded bundle keeps the list envelope |
| `pkg/acme/gui/admin/app_security_test.go`, `pkg/acme/gui/client/app_security_test.go` (`gui`) | Desktop host security |

```bash
go test ./pkg/acme/gui/...                                            # no gui tag
go test -tags "gui codec_json" ./cmd/acme-client/... ./pkg/acme/gui/...  # what CI runs
```

The desktop hosts bind no port, so you cannot `curl` a running window; use
`trusted-acme-client serve` for manual HTTP checks of the client router.

### Integration

`test/integration/acmeserver/acmeserver_gui_test.go` (`integration` tag)
requests the admin app at `/ui/admin/`, its client-side routes, static assets
and a missing asset. The app handler answers `index.html` for any path that
is not a file, so a missing asset is a 200 with the page. No Makefile target
runs this package.

### Build check

```bash
cd pkg/acme/web && npm run build && npm run check
CGO_ENABLED=1 go build -tags "gui production webkit2_41" ./cmd/acme-client
make build-cli-gui
```

## Troubleshooting

| What you see | What it means | What to do |
|--------------|---------------|------------|
| `trusted-acme-client` prints its help text although a display is set | Built without `-tags gui` | Rebuild with the tags above |
| Link errors about GTK or WebKit | Missing development libraries, or 4.1 only | Install the packages above; add `webkit2_41` for WebKit2GTK 4.1 |
| cgo errors | cgo disabled or no compiler | `CGO_ENABLED=1` and install `gcc` |
| Vite cannot resolve `@trustedca/shared` | Stale `node_modules` | `rm -rf node_modules && npm ci && npm run build` |
| CORS errors in a desktop window | `window.__API_BASE_URL__` is not empty | The desktop base must be `''`; check the `GetApiBaseUrl` binding |
| Console: "Failed to get API base URL from Wails, using default" | The app runs outside Wails | Expected in a browser host |

## Where to go next

- [architecture.md](architecture.md) — hosts and transports
- [api.md](api.md) — the router routes
- [cli.md](cli.md) — commands that start each host
