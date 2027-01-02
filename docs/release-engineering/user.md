# Release engineering — user guide

> **Status: NORMATIVE** · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Signed software bills of materials

GitHub releases carry CycloneDX JSON inventories for the root Go module,
the Go SDK module and the linux/amd64 and linux/arm64 manifests of the
server and CLI images. The module lists are captured inside the standard
amd64 release build container. The image inventories are scanned by the
immutable platform digests of the OCI index produced by the push step.

Each `.cdx.json` asset has a detached OpenSSH `.cdx.json.sig` signature.
A GitHub release needs both of these repository settings:

| Setting | Kind | Value |
|---|---|---|
| `RELEASE_SIGNING_KEY` | Actions secret | The release's Ed25519 private key in OpenSSH format, without a passphrase |
| `RELEASE_SIGNING_PUBLIC_KEY` | Actions variable | The matching public key, one `ssh-ed25519 ...` line, configured independently of the secret |

Use a key approved for release signing. Signing is not optional and there is
no fallback key. `Check SBOM Signing Key`, one of the first two jobs, signs and
verifies a constant document before the release is created: when a setting is empty or
malformed, or the two are not a pair, the run fails there and nothing has been
published. Correct the setting and re-run the failed jobs. On Gitea, which
publishes no SBOMs, that job passes without checking anything.

The build and image jobs hand their unsigned inventories over as workflow
artifacts, and one job, `Sign SBOMs`, signs and uploads all six. If it fails,
the binaries and images that run already published stay published, but the
release gets no `checksums.txt` and is not announced. Correct the cause and
re-run the failed jobs: this signs the inventories already handed over and
rebuilds nothing. The artifacts are kept for 30 days.

The final release gate requires all six inventory/signature pairs and
verifies the downloaded bytes under the public key. It also refuses an
inventory that is not what its file name says: a module inventory must name
that module at the released version, and an image inventory must name its
platform and the index digest the registry serves for the released tag.

The module inventories list each module and its version. They carry no licence
data yet.

A consumer needs the release public key (one `ssh-ed25519 ...` line) from the
maintainers. With it, the `verify` command checks a downloaded inventory whose
`.sig` file is in the same directory:

```sh
RELEASE_SIGNING_PUBLIC_KEY="$(cat release.pub)" \
  python3 scripts/release-sbom-sign.py verify go-xkms-0.99.1-alpha.cdx.json
```

## Cutting a release, in two steps (go-xkms#419, go-xkms#211)

Step one PREPARES a pull request and stops. Step two, run only after that pull
request has been reviewed and merged, TAGS and publishes. Neither step publishes
without a merged pull request in between — that is the whole point. A push to
`main` that passes CI is also released, without these steps: see
[The per-push release](architecture.md#the-per-push-release-go-xkms3601).

### Before anything reaches `main`: CI-only gates must pass

`make test` and `make lint` are not the whole gate. CI's `Lint Gates`,
`Static Analysis` and `Preflight` (its architecture gates) jobs run checks no local default target
does — `make fmt-check`, `make secure-analyzer` (go-qrdb's secure-memory
analyzer over every module and tag set), `make secure-analyzer-selftest`,
`make vet-integration`, `make check-public-literals`, and the sdk/go-only
import gate for `xkmsctl` — and a dependency bump can turn any of
them red with no change to this repository's own code. Every change,
release commits included, reaches `main` through a pull request whose CI run
is fully green, `CI Gate` included. Never push straight to `main` to save a
CI cycle: v0.48.0-alpha did, and shipped a red `main` (gofmt drift, 118
go-qrdb v0.25 secure-analyzer findings, and `pkg/*` imports in `xkmsctl` and
`xkey`) that v0.49.0-alpha exists to repair. Run the make targets listed in
`.github/workflows/ci.yml` locally before opening the pull request.

### Step one: prepare

**1. Decide the version.** Pre-1.0, MINOR is where breakage lives: a breaking
change is `0.9.1-alpha -> 0.10.0-alpha`, not `0.9.2-alpha`. A PATCH release
that adds exported Go API to a published module is refused outright (see
below); if that is what your change does, it is a MINOR release.

**2. Have the CHANGELOG section, or the entries that become it.** Either write
a `## [X.Y.Z-alpha]` heading at the start of a line and commit it, or leave the
per-PR entry files in `.changelog/unreleased/` and let the cut assemble them
(see `.changelog/README.md`). The release workflow rejects a tag with neither —
*after* the tags are permanent — so both scripts refuse first.

**3. Rehearse.**

```sh
make release-alpha VERSION=0.10.0-alpha BUMP=minor DRY_RUN=1
```

Read the diff. It should touch `VERSION`, both `go.mod` files and — when
entries are pending — `CHANGELOG.md`, and nothing else; it names the release
branch it would push and each entry file the cut would consume.

The rehearsal fetches `main` from `dev` (or `--remote`) and reads everything
from that fetched tip — never from your local checkout, which may be behind
it. It writes nothing: it assembles into a scratch copy, so your
`.changelog/unreleased/` entries and `CHANGELOG.md` are exactly as they were
when it exits, no local branch is created, and nothing is staged. `git status`
afterwards is empty.

**4. Prepare it.** From a clean tree (any branch — the release is cut from
the FETCHED tip of `main`, not from whatever you have checked out):

```sh
make release-alpha VERSION=0.10.0-alpha BUMP=minor
```

This checks out a new local branch `release/v0.10.0-alpha`, commits the
version bump, the pin rewrite and the assembled changelog onto it, and pushes
**that branch only** — never `main`. It then opens the pull request into
`main`, titled `chore(release): v0.10.0-alpha`, on the forge your `dev` remote
points at, and prints its URL and the follow-up command.

Both the rehearsal and the cut need the project agent's forge token in
`FORGE_TOKEN`. Without it, or with a token the forge rejects, they refuse
before fetching or writing anything. If the forge refuses the pull request
after the push (one is already open, say), the run prints the `compare/` URL
and the exact title, so you can open it by hand.

**5. Get the pull request reviewed.** This is the step the old,
one-script flow had no room for. Nothing is published yet: `main` — local or
remote — was never touched, and no tag exists anywhere.

### Step two: tag, after the pull request merges

**6. Check out the release branch, up to date.**

```sh
git checkout main
git pull --ff-only dev main
```

**7. Tag it.**

```sh
make release-tag VERSION=0.10.0-alpha
```

This fetches `main` again, asserts your checkout is exactly that fetched tip,
asserts `VERSION` at that commit is `0.10.0-alpha`, asserts a
`chore(release): v0.10.0-alpha` commit is reachable from it (the pull request
you just merged, not a hand edit), re-checks the pins and the CHANGELOG
heading at that commit, and only then creates and pushes the three signed
tags — atomically.

**8. Verify from outside the repository.** In-repo builds resolve through local
`replace` directives and cannot see a stale pin, so this is the only check that
observes the thing the pin bump exists for:

```sh
cd "$(mktemp -d)" && go mod init check
GOWORK=off go get github.com/jeremyhahn/go-xkms/sdk/go@v0.10.0-alpha
```

## When `make release-alpha` refuses

| Message | Do this |
|---|---|
| `the working tree is not clean` | Commit or stash. A release commit must contain this release and nothing else. |
| `local branch 'release/<v>' already exists` | `git branch -D release/<v>` if a previous prepare run did not finish, or pick the next version. |
| `'release/<v>' already exists on <remote>` | A release is already prepared for that version. Open its pull request, or pick the next version. |
| `is not greater than the current version <c> on <remote>/<branch>` | You did not pass `VERSION`, or you passed one already published — checked against the REMOTE, not your local checkout. |
| `tag <v> already exists -- <v> is taken in the <ns> namespace` | Pick the next version; published tags are immutable and are never moved. |
| `--bump <l> on <c> is <e>, but --version says <n>` | One of the two is wrong. Decide which. |
| `<v> is a PATCH on <c> but does not keep its exported Go API` | Either this is not really a patch — pass `--bump minor` and a minor `--version` — or the named additions, removals or changes do not belong in this release. |
| `CHANGELOG.md has no '## [<V>]' section beginning a line` | Add it and commit it. Check it is at the line start. |
| `reciprocal pins are not all at <V>` | The fetched tip's pins disagree with its `VERSION`, or a module changed and `PIN_EDGES` was not updated with it. |
| `the branch push was refused` | Someone published the same branch name first, or the remote rejected it. The commit is still local on the release branch; the message names how to discard it. |

## When `make release-tag` refuses

| Message | Do this |
|---|---|
| `HEAD is detached` / `on branch '<x>' -- releases are tagged from '<branch>' only` | Check out the release branch (`main` by default). |
| `HEAD (<h>) is not <remote>/<branch>'s fetched tip (<t>)` | `git merge --ff-only <remote>/<branch>` (or re-clone/re-checkout) so your `HEAD` is exactly the merged tip, then retry. |
| `VERSION at <remote>/<branch> is '<a>', not '<b>'` | Confirm the right release pull request actually merged before tagging. |
| `no 'chore(release): <v>' commit is reachable from <remote>/<branch>` | The release pull request has not merged, or `VERSION` was hand-edited outside `release-alpha.sh`. Merge the real pull request. |
| `refusing to tag <v> -- the reciprocal pins ... are not all at <v>` | The merged release commit is itself inconsistent — this should not happen if review caught it; treat as a new issue, not a retry. |
| `refusing to tag <v> -- CHANGELOG.md ... has no '## [<v>]' section` | Same as above: the merged commit is missing something review should have caught. |
| `tag <ns><v> already exists` | This version is already published in that namespace; pick the next one. |
| `the atomic push was refused, so NOTHING was published` | Someone published first, or the remote rejected it. The tags are still local; the message names how to discard them. |

## After a failed run

Nothing is published unless the final line says so.

A `release-alpha.sh` run that failed after checking out the release branch
leaves that branch and its commit local, never pushed. The refusal names both
and the command that undoes them:

```
Nothing was pushed; undo the local state with: git checkout <previous-ref> -q && git branch -D release/<version>
```

A `release-tag.sh` run that failed after creating a tag (but before the push)
leaves that tag local. Its refusal names it:

```
Nothing was pushed; undo the local state with: git tag -d <tags>
```

A run that failed before its first write — `--dry-run` always included — wrote
nothing at all: there is nothing to undo.

## When the release workflow fails after the tag is pushed

`release.yml` runs on the push of a `v*` tag, which `release-tag.sh` makes for
a hand-cut release. `release-on-push.sh` dispatches it for a per-push release,
with the inputs `tag` and `per_push`. Its build matrix has four legs (amd64
and arm64, standard and FIPS), each uploading its own binaries and per-asset
`.sha256` files, and `Pack TypeScript SDK` uploads the SDK tarball and its
`.sha256`; `Create Master Checksums` then verifies the release carries
every one of these assets (on GitHub the module SBOMs and their signatures too)
and uploads `checksums.txt`.

### The FIPS artifacts (go-xkms#3956)

The binaries whose names end in `-fips` carry one claim:
Built on the Go Cryptographic Module v1.26.0, NIST certificate 5581, run in its approved mode.

A `build-binaries` leg that fails at **Check the FIPS module each binary
records** uploaded nothing. A `-fips` binary did not record
`GOFIPS140=v1.26.0`, or a standard binary recorded a module; the step names the
binary and what it records. Fix the build. See
[FIPS release artifacts](../fips/engineering.md#fips-release-artifacts).

### Infrastructure resilience (go-xkms#1026)

Three of seven tags in one measured window shipped an incomplete release
because a runner-infrastructure failure — not a code defect — took out a leg
and nothing after it ran. Two mitigations landed for this, one architectural
and one defensive:

- **No `build-binaries` leg uses QEMU** (go-xkms#1032, following
  go-xkms#1026's fips/arm64 leg). All four legs build natively inside one
  amd64 container: the FIPS build is `CGO_ENABLED=0` on both architectures,
  and the standard arm64 leg cross-compiles with `GOARCH=arm64` and
  `CC=aarch64-linux-gnu-gcc` against arm64 dev packages. `build-docker` and
  `build-docker-cli` keep `docker/setup-qemu-action`, but only for their
  multi-arch step, and both are guarded to `github.server_url ==
  'https://github.com'`, so neither runs on a Gitea instance.
- **Bounded retries, on the two things that actually failed:** the
  `build-binaries` container build (`docker create`/`cp`/`start`/`cp`, a loop in
  the workflow) and the two amd64 Docker-image scan builds (`scripts/retry.sh`).
  Each has 3 attempts with linear backoff. A code failure still fails, just three times over instead of
  once — the same shell loop cannot distinguish a bad build from a flaky
  daemon, so it does not try to.
- `docker/setup-qemu-action` runs with `cache-image: false` wherever it still
  runs, so it never writes to (or races) the shared
  hostedtoolcache binfmt image — the specific ENOENT copy race the issue
  recorded at v0.24.0-alpha.

A release on GitHub carries 39 assets, a release on Gitea 27: 24 from the build
matrix (`xkmsctl`, `xkmsd` and `xkms-kubernetes-kms`, for two architectures and two variants, each with its
`.sha256`), the TypeScript SDK tarball and its `.sha256`, `checksums.txt` and, on
GitHub only, 12 for the SBOMs (six inventories and their signatures).

### Recovery

If a leg still fails for a reason unrelated to the code, **re-run the
workflow** — from the run's page, or `POST
/repos/<owner>/<repo>/actions/runs/<id>/rerun`, the only rerun endpoint Gitea
exposes. Every job runs again, and that is fine:

- a leg whose assets are already on the release builds them again. The build
  date is part of each binary, so the new files have other SHA-256 values and
  replace the published ones, `.sha256` files included;
- the leg that flaked uploads what was missing;
- the checksums job checks the release, not this run, so it completes once
  the asset set is whole and writes `checksums.txt` for the files now published,
  and the announcement follows.

On GitHub, choose **re-run failed jobs** instead: only the failed jobs and the
jobs that need them run again, so the binaries of the legs that passed stay as
published. After a failure of `Sign SBOMs` nothing is rebuilt.

A tag cannot be re-cut (versioning §3), so this is the only recovery path;
before #447 it did not exist, and one flaked leg cost the release its
checksums for good. If `Verify the release carries every matrix and SDK asset` still
fails after the re-run, something is genuinely missing: the step names it.

### The final check: `Verify Release Assets`

The last job in the workflow, `verify-release-assets`, runs whenever a
release object exists at all — `if: always()`, independent of whether every
other job in the run went green — and calls `scripts/release-assets.sh
verify-complete <version>`. Unlike the checksums job's own verification (which
necessarily runs *before* `checksums.txt` exists, to decide whether creating
it is safe), this is the run's true terminal state: it requires the full
asset set — the build matrix, the SDK pair, `checksums.txt` and, on GitHub, the SBOMs
and their signatures: 39 assets there, 27 on Gitea — names anything `missing:`
or `unexpected:`, and fails loudly on either. A green run here is the only
statement in the workflow that the published release is actually complete,
regardless of which individual jobs happened to succeed in that run. The
release carries no `xkey` binaries. The job then downloads the SDK tarball and
the linux/amd64 `xkmsd` and `xkmsctl`, and compares each with its `.sha256`
(`release-assets.sh verify-hashes`).

On GitHub, where the images are pushed, its last step also asks the registry
for `xkms-server` and `xkms-cli` at the release's version and requires
linux/amd64 and linux/arm64 of each (`release-assets.sh verify-images`,
go-xkms#3601). It runs even when an earlier check of the job failed, so one run
shows both reasons. Each finding is one line:

| Line | Meaning |
|---|---|
| `missing: IMAGE:VERSION` | the registry has no such image |
| `missing: IMAGE:VERSION linux/arm64` | the image lacks that platform |
| `error: IMAGE:VERSION: ...` | the registry failed, did not answer in time or gave an unreadable answer, three times; the image may exist |

After an `error:` line alone, re-run the job. An `error:` that stays after the
new run can also mean that the image was never pushed: a registry may answer
"denied" for a package that does not exist. To repair a release that lacks an
image, build it again from `main`:

```bash
gh workflow run release.yml --ref main -f tag=vX.Y.Z-alpha -f per_push=true
```

Leave `per_push=true` out for a hand-cut tag; the failed step prints the command
that fits. Files already on the release are kept or replaced as under
[Recovery](#recovery).

A dispatch from `main` also moves the `latest` tag of both images to the version
it builds, even when a newer release exists. After repairing an older release,
dispatch the newest one again the same way.
