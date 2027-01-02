# ACME GUIs — CLI Reference

> **Status: NORMATIVE** · Feature: `acme` · Repo: `go-xkms` · Last verified: 2026-12-27

Three commands start an ACME GUI host. A fourth host, `/admin-ui` on
`xkmsd`, needs no command beyond starting the server.

| Command | Opens | Build |
|---------|-------|-------|
| `xkmsctl acme gui` | Admin desktop window | `make build-cli-gui` |
| `trusted-acme-client` (no subcommand) | Client desktop window | `go build -tags "gui production webkit2_41" ./cmd/acme-client` |
| `trusted-acme-client serve` | Client app over HTTPS at `/ui/client/` | the same binary |

## Admin desktop: `xkmsctl acme gui`

Opens the admin app in a native window. The window talks to the ACME admin
API through the SDK client; it opens no listening socket.

```bash
make build-cli-gui     # bin/xkmsctl with -tags gui, needs cgo and WebKit2GTK 4.1
xkmsctl --tls-cert admin.crt --tls-key admin.key --tls-ca ca.crt \
  acme --acme-server grpcs://ca.example.com:9443 gui
```

- `--tls-cert` and `--tls-key` are required: the window acts as that admin
  identity.
- The transport follows the `--acme-server` scheme: `http`/`https` → REST,
  `grpc`/`grpcs` → gRPC, `quic` → QUIC, `mcp`/`mcps` → MCP. Without a
  scheme, `--acme-transport` decides; the default is gRPC.

Flags, refusals and examples: [acme-issuance/cli.md: `xkmsctl acme gui`](../acme-issuance/cli.md#xkmsctl-acme-gui).

## Client desktop: `trusted-acme-client`

With no subcommand, a `gui`-tagged `trusted-acme-client` opens the client
app in a native window, backed by the client service built from the config
file.

```bash
CGO_ENABLED=1 go build -tags "gui production webkit2_41" \
  -o bin/trusted-acme-client ./cmd/acme-client
./bin/trusted-acme-client --config ./client.yaml
```

| Flag | Meaning |
|------|---------|
| `--config`, `-c` | Config file. Default search: `~/.trusted-acme-client.yaml`, `~/.config/trusted-acme-client/config.yaml`, `/etc/trusted-acme/client-config.yaml` |
| `--log-level` | `debug`, `info` (default), `warn` or `error` |
| `--log-format` | `json` (default) or `text` |

Environment variables with the `ACME_CLIENT_` prefix override the file.

The window needs a display. On Linux that means `DISPLAY` or
`WAYLAND_DISPLAY` is set; on macOS and Windows a display is assumed.

When it cannot open a window it prints
`trusted-acme-client: no subcommand specified and no display available.` and
the help text, and exits 0. A binary built without the `gui` tag always does
this, even with a display. A window that fails to start is an error with the
prefix `GUI:` and a non-zero exit.

The same binary runs headless subcommands (`account`, `cert`, `device`,
`service`, `serve`, `version`; `serve` needs the `gui` tag); see
[acme-issuance/cli.md](../acme-issuance/cli.md).

## Client web host: `trusted-acme-client serve`

Serves the client router and the client app over HTTPS:

```bash
trusted-acme-client serve --tls-cert server.crt --tls-key server.key
# then open https://<host>:8443/ui/client/
```

- The app is at `/ui/client/`; `GET /` redirects there.
- The API is at `/api/v1/...`, behind the same-host origin check (see
  [api.md](api.md#origin-check-and-cors)).
- TLS 1.3 is the minimum; `--no-tls` serves plain HTTP.
- On a signal the server shuts down gracefully within 30 seconds.

Flags (`--addr`, default `:8443`; `--api-base-url`; `--tls-cert`;
`--tls-key`; `--no-tls`) and their `serve.<key>` / `ACME_CLIENT_SERVE_<KEY>`
forms: [acme-issuance/cli.md: `trusted-acme-client serve`](../acme-issuance/cli.md#trusted-acme-client-serve).

## Admin web host: `xkmsd`

`xkmsd` serves the admin app at `/admin-ui` on its main listener. There is
no flag for it; build the server with `make build-servers` and open
`https://<server>/admin-ui/`. Access needs a client certificate; see
[acme-issuance/user.md](../acme-issuance/user.md#browsing-the-api-interactively).

## Where to go next

- [user.md](user.md) — what the apps do
- [engineering.md](engineering.md#building) — building the apps and binaries
