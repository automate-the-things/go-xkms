# Web Console — CLI

> **Status: NORMATIVE** · Feature: `web-console` · Repo: `go-xkms` · Last verified: 2026-09-24

**No `xkmsctl` verbs.** `xkmsctl` has no `web` or `console` command group —
the console is reached through a browser or the `xkms-console` desktop
binary, not driven by `xkmsctl`. The REST surface the console exercises
overlaps heavily with `xkmsctl`'s own transport; see
[api.md](api.md) and the cross-reference in
[`../key-management/cli.md`](../key-management/cli.md).

## Building

The console's sources (the SPA in [`web/app`](https://github.com/automate-the-things/xkms-console/tree/main/web/app), the desktop shell in
[`web/desktop`](https://github.com/automate-the-things/xkms-console/tree/main/web/desktop)) and their build live in
[automate-the-things/xkms-console](https://github.com/automate-the-things/xkms-console). This repository keeps the bundle
`xkmsd` embeds:

```sh
make build-server       # build xkmsd with the embedded web console (the default)
make build-server-noui  # build the headless xkmsd (adds the "noui" build tag)
```

`web/dist` is committed, so any `go build ./cmd/xkmsd` embeds the console
with no frontend build step; refresh it by copying the `dist/` an
xkms-console build produces into `web/dist`. When `web/dist` holds no
`index.html`, a build without `noui` serves the API only and `xkmsd` logs
one warning naming xkms-console (`web.MissingBundleMessage`). A build with
the `noui` tag (`make build-server-noui`, `make release-server-noui`)
compiles `xkmsd` against `web/embed_stub.go` instead and serves the API
only: `/ui/` answers 404.

## The desktop shell

The `xkms-console` desktop binary is built, run and documented in
[automate-the-things/xkms-console](https://github.com/automate-the-things/xkms-console).

## Testing

```sh
make test-go   # the Go side: web/, pkg/webui, pkg/api/rest
```

The SPA's unit, component and Playwright suites run in
[automate-the-things/xkms-console](https://github.com/automate-the-things/xkms-console).
