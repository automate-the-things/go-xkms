# ACME Client GUI

> **Status: REFERENCE** · Last verified: 2026-12-27
> Legacy, unabsorbed notes on the `trusted-acme-client` desktop GUI (`pkg/acme/gui/client`, `pkg/acme/web/packages/client`).

The ACME client GUI is a Wails v2 desktop window over the client SPA. It
covers account management, the certificate lifecycle (request, renew, revoke,
deploy) and TPM device enrollment and attestation. There is no auto-renewal
or configuration view. Renewal is set per certificate in the client YAML
config; see [configuration.md](configuration.md).

## Launch

```bash
CGO_ENABLED=1 go build -tags "gui production webkit2_41" -o bin/trusted-acme-client ./cmd/acme-client
./bin/trusted-acme-client       # no subcommand opens the window
```

## Browser mode: `serve`

`cmd/acme-client/serve.go` is also `gui`-tagged. Its `serve` subcommand serves
the same client router (`:99`) and the client SPA over TCP/TLS instead of in a
window. The SPA is at `/ui/client/`, and `/` redirects to it.

```bash
trusted-acme-client serve --addr :8443 --tls-cert cert.pem --tls-key key.pem
```

| Flag | Config key | Default | Purpose |
|------|------------|---------|---------|
| `--addr` | `serve.addr` | `:8443` | Listen address |
| `--tls-cert`, `--tls-key` | `serve.tls_cert`, `serve.tls_key` | none | Server certificate and key; required unless `--no-tls` is set |
| `--no-tls` | `serve.no_tls` | false | Serve plain HTTP |
| `--api-base-url` | `serve.api_base_url` | derived from the listen address | Absolute http(s) URL the browser uses to reach the API; it must not end in `/api/v1` |

The minimum version is TLS 1.3. Each key can also be set through the
environment, for example `ACME_CLIENT_SERVE_ADDR`.

## Window defaults (`pkg/acme/gui/client/config.go:17-21`)

| Property | Value |
|----------|-------|
| Title | Trusted ACME Client |
| Size | 1024 x 768 |
| Min size | 800 x 600 |
| Linux program name | `trusted-acme-client` (`pkg/acme/gui/client/app.go:93`) |

## Navigation (`App.svelte`, sidebar title "ACME Client")

| View | Description |
|------|-------------|
| Dashboard | Account and certificate counts |
| Accounts | Configured ACME accounts, remove |
| Certificates | Certificate specs, filtered by account; request, renew, revoke, deploy |
| Register | Add an account (directory, email, key, optional EAB) |
| Request Cert | Request a certificate for a configured spec |
| Renew Cert | Renew a configured spec |
| Revoke Cert | Revoke a configured spec with a reason code |
| Device Enroll | TPM device enrollment |
| Device Attest | TPM device attestation |
| Challenges | Read-only descriptions of the challenge types |
| Settings | Theme (Light/Dark/System) and the API base URL |

## Related documentation

- [Views reference](views.md)
- [Configuration](configuration.md)
- [Challenge types](challenge-types.md)
- [Embedded API reference](api.md)
