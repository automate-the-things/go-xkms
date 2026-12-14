# Web Console — Engineering Contract

> **Status: NORMATIVE** · Feature: `web-console` · Repo: `go-xkms` · Last verified: 2026-10-12

## Exported surface

### `pkg/webui` — the SPA file server

- `DefaultPathPrefix = "/ui/"`.
- `NewHandler(assets fs.FS, logger *slog.Logger, opts ...Option) (http.Handler, error)`
  — static files with content-type detection, no directory listings, and an
  `index.html` fallback for client-side routes.
- `MountChi(r chi.Router, assets fs.FS, prefix string, logger *slog.Logger, opts ...Option) error`
  — mounts on a chi router; a request for the bare prefix without its
  trailing slash 302s to the canonical prefix.
- `NormalizePrefix(prefix string) (string, error)` — empty selects
  `DefaultPathPrefix`; a prefix without a leading `/` is `*ErrInvalidPrefix`.
- `WithAPIBaseURL(baseURL string) Option` — injects
  `<script>window.__API_BASE_URL__=...</script>` into `index.html`, JSON-
  encoded so it cannot break out of the tag. **Not used by `cmd/xkmsd`** for
  this console (the mount is same-origin); it is used by the unrelated ACME
  client SPA (`cmd/acme-client/serve.go`).
- Typed errors: `ErrNilAssets`, `ErrNilRouter`, `ErrInvalidPrefix{Prefix}`.

### `web` package — the embed switch

- `Assets() (fs.FS, bool)` — two build-tag-selected implementations.
  `web/embed.go` (`//go:build !noui`, every default build) embeds the
  committed `web/dist` (`//go:embed all:dist`) and returns `(sub, true)`, or
  `(nil, false)` when `web/dist` holds no `index.html` (the console is built
  in xkms-console and copied in).
  `web/embed_stub.go` (`//go:build noui`) returns `(nil, false)` for the
  headless binary, which answers 404 at `/ui/`
  (`pkg/api/rest/server_ui_embed_test.go`, `server_ui_embed_noui_test.go`).
  `cmd/xkmsd/main.go` calls `web.Assets()` and, when `ok`, calls
  `srv.SetUIAssets(assets)`; otherwise it logs `web.MissingBundle()` — the
  `web.MissingBundleMessage` naming xkms-console, empty under `noui` — once as
  a warning and serves the API only.

### `pkg/server` — mount wiring

- `(*Server) SetUIAssets(assets fs.FS)` — installs the compiled filesystem;
  call before `Start`. A nil value (or `!s.config.UIEnabled()`) leaves the
  UI unmounted.
- `(*Server) SetRESTListener(net.Listener)` — hands the REST transport a
  pre-bound listener instead of binding the configured port; the loopback
  launcher uses this with a `127.0.0.1:0` listener.
- Composition (`pkg/server/server.go`, building `rest.UIOptions`): the UI
  mounts only when `s.uiAssets != nil && s.config.UIEnabled()`; CORS headers
  are emitted only when `s.config.CORS.Enabled` (same-origin needs none).

### `pkg/server/loopback` — the standalone engine launcher

```go
type Options struct {
    Config *config.Config   // copied and forced into a loopback, REST-only posture
    Logger *slog.Logger
}
type Instance struct {
    BaseURL string   // "https://127.0.0.1:<port>" (or http:// when TLS is off)
    Token   string    // 32 bytes, hex-encoded, per launch
    Port    int
}
func Launch(ctx context.Context, o Options) (*Instance, error)
func (i *Instance) Close(ctx context.Context) error
```

`Launch` pre-binds `127.0.0.1:0`, forces `cfg.Protocols = ProtocolsConfig{REST: true}`
and `cfg.Server.Host = "127.0.0.1"`, composes a `auth.NewStaticTokenAuthenticator`
(identity `desktop-owner`, tenant `system`, role `admin`) ahead of the
configured authenticator via `auth.NewCompositeAuthenticator`, constructs
`server.New(cfg, server.WithAuthenticatorDecorator(decorator))`, and starts
it in a goroutine. Typed error: `LaunchError{Reason, Err}`.

### The desktop shell (`xkms-console`)

The Wails shell ([`web/desktop`](https://github.com/automate-the-things/xkms-console/tree/main/web/desktop), its own Go module, command
`xkms-console`) lives in [automate-the-things/xkms-console](https://github.com/automate-the-things/xkms-console), with its connection modes, bookmarks and bridge.

### `pkg/api/rest` — capability and session endpoints the console depends on

- `GET /api/v1/capabilities` (unauthenticated, `GroupRoot`) —
  `{version, webauthn_enabled, piv_login_enabled, ui_enabled}` only; deliberately
  coarse so an anonymous scanner cannot fingerprint the deployment further.
- `GET /api/v1/auth/me` (authenticated) — identity, `roles`, a `permissions`
  map of every resource:action the caller holds, from qrdb's
  `RBACClient.ListPermissions` (`auth.Authorizer.ListPermissions`, which drops
  cross-tenant permissions for a tenant identity and tenant-only ones for the
  system tenant; RBAC-disabled deployments return every registered
  permission), and a
  `capabilities` map from `capabilityFlags()` (`webauthn`, `piv_login`,
  `rbac`, `ca`, `tenants`, `passwords`, `platform`,
  `tpm_policies`, `oidc_credentials`, `cluster`, `ssh`, `frost`, `trust_roots`).
  `webauthn`, `ca`, `ssh`, `tenants` and `passwords` come from the `hasX`
  guards in `handlers_capabilities.go`, the same predicates `routes.go` gates
  those routes with, so a flag never disagrees with whether its route is
  served (`TestCapabilities_FlagsAgreeWithRouteGuards`).
- `POST /api/v1/auth/login/piv`, `POST /api/v1/auth/refresh`,
  `GET /api/v1/auth/validate`, `POST /api/v1/auth/logout`.

## Invariants

- **The nav sidebar ([`web/app/src/lib/nav.ts`](https://github.com/automate-the-things/xkms-console/blob/main/web/app/src/lib/nav.ts), in xkms-console) never hides more than the
  server would refuse.** A `requires` gate checks `permissions[resource:action]`;
  a `capability` gate checks `capabilities[name]`. Both read from the same
  `GET /api/v1/auth/me` response, cached in `session.svelte.ts`.
- **No console view leads to a 501 (ruling 972 (1)).** `App.svelte` wraps
  the router in `RouteGate`; a route listed in `ROUTE_CAPABILITY`
  (`web/app/src/stores/capabilities.svelte.ts`) whose `/auth/me` flag is
  false renders `SUBSYSTEM_OFF` (what is off, the setting to turn on) and
  never mounts the view. A failed session load gates nothing. In
  `@go-xkms/svelte-auth`, `LoginPanel` and `RegisterPanel` read the public
  capabilities through one helper (`src/capabilities.ts`) and show the same
  disabled state naming `webauthn.enabled` or `auth.piv_login.enabled`;
  `RegisterPanel` makes no registration request while passkeys are off.
- **`pkg/webui.MountChi` falls back to `index.html` for every unresolved
  path**, so client-side routes (`#/keys`, `#/users`, ...) work on a
  hard refresh without a server-side route per screen.
- **The desktop bridge is the only source of `window.__XKMS_API_BASE_URL__`.**
  [`web/app/src/stores/sdkClient.ts`](https://github.com/automate-the-things/xkms-console/blob/main/web/app/src/stores/sdkClient.ts)'s `resolveBaseURL()` reads it if present,
  else falls back to `window.location.origin`; there is no other injection
  path into the server-hosted build.
- **A loopback bearer token is issued once per launch and never persisted.**
  `pkg/server/loopback.Launch` generates it in memory; closing the instance
  invalidates it (the static authenticator goes away with the process).
- **Every modal renders through** [`web/app/src/components/Modal.svelte`](https://github.com/automate-the-things/xkms-console/blob/main/web/app/src/components/Modal.svelte), a
  thin wrapper over the native `<dialog>` element (`Modal.svelte:151`) opened
  with `showModal()` (`Modal.svelte:110`), so the browser supplies top-layer
  stacking, the focus trap and Escape-to-close.

## Known gaps

None recorded. Cluster status, membership and per-user auth factors are
go-qrdb services the console does not re-host (see api.md); the dashboard's
cluster card reads only the `cluster` capability flag, which
`capabilityFlags()` (`pkg/api/rest/handlers_auth.go`) sets from
`XKMSService.Clustered()`.

## Test strategy

The Go side runs in `make test`:

| Layer | Command | What it proves |
|---|---|---|
| Go unit | `make test-go` | Handlers, RBAC gates, `pkg/webui`, `pkg/server/loopback`, the embedded bundle (`web/`) |
| TS unit | `make test-web` | `sdk/ts` wire contracts and the `svelte-auth` store |

The SPA's own suites (Svelte component tests, the Playwright mock tier and
the Playwright live tier against a real `xkmsd`) run in
[automate-the-things/xkms-console](https://github.com/automate-the-things/xkms-console).

## Configuration

See `docs/web-console/user.md` and `docs/web-console/api.md` for the
`ui:`/`cors:`/`auth.piv_login:`/`auth.session:` keys the console depends
on; `pkg/config.UIConfig`, `pkg/config.CORSConfig`, `pkg/config.PIVLoginConfig`,
`pkg/config.SessionConfig` are the source of truth, all in `pkg/config/config.go`.
