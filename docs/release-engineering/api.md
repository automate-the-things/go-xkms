# Release engineering — API

> **Status: NORMATIVE** · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

No programmatic API surface: releases are cut by an operator or a project agent
through `make release-alpha` (prepare) and `make release-tag` (publish, once
that pull request has merged — go-xkms#419, go-xkms#211), and nothing in the
library, the SDK or any transport exposes them. Publishing is deliberately not
reachable from a running service.

The scripts are themselves clients of the forge's API. `release-alpha.sh`
calls two endpoints under the repository's API root, as the project agent
(`FORGE_TOKEN`). The root is `https://api.github.com/repos/{owner}/{repo}` for a
`github.com` remote and `<origin>/api/v1/repos/{owner}/{repo}` for a Gitea one
(`forge_api_url`, `scripts/release-alpha.sh`):

- `GET <root>`, which must answer `200` before anything
  is fetched or written;
- `POST <root>/pulls`, with `title`
  `chore(release): v<V>`, `head` `release/v<V>` and `base` the release branch,
  which must answer `201`.

The one contract worth naming is what a release **produces**, which consumers do
depend on:

- three annotated, signed tags at one commit — `v<V>`, `sdk/go/v<V>`,
  `xkey/v<V>` — published atomically. A per-push release makes two annotated
  tags, `v<V>` and `sdk/go/v<V>`, and moves no pin, `VERSION` or `CHANGELOG.md`,
  so the next two points hold for a hand-cut release only;
- a commit whose `VERSION` file holds `<V>` and whose two `go.mod` files (`go.mod` and
  `sdk/go/go.mod`) pin each other at `v<V>`;
- a `CHANGELOG.md` carrying `## [<V>]` at the start of a line, which
  `.github/workflows/release.yml` validates after the tag lands.

A consumer resolving `github.com/jeremyhahn/go-xkms/sdk/go@v<V>` with
`GOWORK=off` therefore gets a module whose own requires resolve to the same
release, which is the property the pin bump exists to guarantee and which no
in-repo build can observe.
