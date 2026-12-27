# Testing — Engineering

> **Status: REFERENCE** · Feature: `testing` · Repo: `go-xkms` · Last verified: 2026-12-23
> Scope: the test tiers and top-level test Make targets, the integration suites under `test/integration/`, the Docker Compose layout and CI images, the live-backend Playwright tier, and the GUI / CLI / xkmsctl parity matrix.

This file merges the former `docs/testing/README.md`, `integration-tests.md`,
`docker-testing.md`, `live-e2e.md` and `parity-matrix.md`. Each former guide is
one section below and keeps its own Last verified date.

## Test Types

### Unit Tests
- Fast, in-memory tests
- No external dependencies
- Test individual components in isolation
- Target: 90%+ code coverage

```bash
make test
```

### Integration Tests
- End-to-end testing with real backends
- Docker-based isolated environments
- Test complete workflows

```bash
make integration-test
```

`integration-test` (`Makefile:2062`) runs the aggregate list of backend,
API, CLI and SDK suites. Any `make integration-test-<dir>` without its own
rule falls through to a pattern rule that runs `test/integration/<dir>`
(`Makefile:6078`).

### Backend-Specific Tests
- PKCS#11: `make integration-test-pkcs11` (alias of
  `integration-test-pkcs11-backend`, `Makefile:2422`)
- TPM2: `make integration-test-tpm2` (`Makefile:2760`)
- Software: `make integration-test-software` (`Makefile:2398`)
- ACME challenge framework (enroll01/endorse01): `make integration-test-challenges` (`Makefile:2812`)
- ACME + TPM end-to-end (device-attest-01/enroll-01/permanent-identifier),
  run on its own, outside the `integration-test` aggregate, pending
  go-xkms#737: `make integration-test-acme-tpm` (`Makefile:2797`)

### Touched Tests
A local verify runs the tests a change touches.
Both scripts read the mapping the Makefile already has; there is no second
feature list.
- `scripts/touched-features.sh <base> <tip>`: the features whose
  `make integration-test-<feature>` must run. A feature is a
  `test/integration/<feature>/` directory holding `_test.go` files. A changed
  file under it, or a package its tests import (directly or transitively,
  `go list -deps -test` under that suite's own tags), selects it. A non-test
  Go file under it is also a package: other suites that import it (as
  several import `test/integration/xkmsdtest`) are selected too. A suite's
  tags are the `-tags` of the lines that `go test` its directory in the
  recipe of `integration-test-<feature>` or its prerequisites
  (`integration-test-clusterca` adds `tpm_simulator`), expanded by make, else
  those of `integration-test-%` (from `make -n`, so conditional
  `BUILD_TAGS +=` tags count). A suite is also selected by a change to a
  binary it builds and runs, or to one of the binary's deps: a quoted
  `.../cmd/<name>` path in the suite's Go files (a relative `./cmd/<name>`
  resolves against the root and every nested module; one that resolves
  nowhere leaves the suite unresolved, see below), or a recipe line that builds
  `./cmd/<name>` (after any `cd`) and tests
  `./test/integration/<feature>`. A suite whose explicit recipe runs no
  `go test` of it the script can read (it hands the suite to Compose, whose
  Dockerfile builds what it runs) is selected by every change that selects
  any feature. A suite whose `go test` line runs inside a Makefile define
  helper (`run_with_server`, which starts `xkmsd`) keeps the `-tags` of that
  line, but the helper's binaries are unknown, so it too is selected by every
  change that selects any feature. A nested suite (`test/integration/<feature>/<dir>` with
  `_test.go` files) counts as run by `integration-test-<feature>` only when a
  `go test` line of that target tests `<dir>` or a parent with `/...`
  (`integration-test-pkcs11` runs only `test/integration/pkcs11`, so
  `pkcs11/module` and `pkcs11/barrier` are not); a change in, or a package
  reached only through, any other nested suite prints `ALL`.
  `internal/buildgates` fails when no explicit `integration-test-*` target
  runs such a suite.
  When the script cannot prove a suite unaffected it prints `ALL`: if none of
  a suite's tests builds under its tags, or a package or binary in the graphs
  does not load (`Error` or `DepsErrors` from `go list -e`), any package
  change prints `ALL`. A change to the
  Makefile, `.github/`, `go.mod`/`go.sum`, `test/integration/common/` or a
  file no feature reaches prints only `ALL`; a docs-only change prints nothing.
- `scripts/touched-packages.sh <base> <tip>`: the repo-relative package
  directories for `make test-pkg PKG=<dir>`, which runs `go test $(TEST_FLAGS)`
  (the unit-test tags of `TEST_TAGS`) on `./<dir>`: each changed package plus
  its direct importers in the root module, read under the same tags. If a
  package of `./...` does not load, its importers are unknown and the script
  prints only `ALL` (run `make test`).
- Both count both sides of a rename and exit 2 on a bad revision.
  `internal/buildgates/integration_targets_test.go` fails when a
  `test/integration/` directory with tests has no `integration-test-<name>`
  that runs it, or an explicit `integration-test-<name>` names a missing
  directory.

### Before a Push
A lane runs the integration tests of the features its diff touches before it
pushes, with two commands:

```sh
scripts/touched-features <base> <tip>
make integration-test-feature FEATURE=<feature>
```

`scripts/touched-features` is `scripts/touched-features.sh --expand-all`: it
prints the features, sorted, one per line, and never `ALL`; where the `.sh`
prints `ALL` it prints every feature instead. A docs-only change (`*.md`,
`docs/`, `.changelog/`) or an empty diff prints nothing. The lane runs the
second command once for each line, from the clone root:

```sh
for f in $(scripts/touched-features origin/main HEAD); do
	make integration-test-feature FEATURE="$f" || exit 1
done
```

`integration-test-feature` (`Makefile:6070`) runs `integration-test-$(FEATURE)`,
the explicit rule when there is one, else the pattern rule; it fails on a missing
`FEATURE` or a name that is neither a feature nor an explicit
`integration-test-<name>` rule. The worker has Docker but no devices (no
`/dev/tpm*`, no USB tokens, no `--privileged`); swtpm, SoftHSM and plain
containers run there. The features in `INTEGRATION_FEATURES_NEED_DEVICE`
print `SKIP <feature>: needs <device>` and exit 0; CI runs them:

- `api`: its compose file runs `xkmsd` and the test client with
  `privileged: true` (QUIC UDP buffer sizes).
- `luks`: the tests format and mount a LUKS volume as root through a loop
  device and dm-crypt.

`internal/buildgates/integration_targets_test.go` checks that a Makefile-only
change prints every feature and no `ALL`, that a docs-only change prints
nothing, that every feature resolves to an `integration-test-<feature>`
target, and that every `INTEGRATION_FEATURES_NEED_DEVICE` name is a feature.

`virtual-tpm-appraisal` (the vTPM layer appraisal) reads recorded evidence, so
it needs no device, no service and no Docker:
`make integration-test-virtual-tpm-appraisal` runs `go test` itself, on the
worker or a workstation. It never uses the devcontainer, which is privileged
and cannot start on a worker. With `SUITE_BUILD=` empty (the CI shards and
`make integration-test`) the same command runs in the unprivileged suite image
instead, through `test/integration/virtual-tpm-appraisal/docker-compose.yml`,
because those runners need no Go of their own.
`internal/buildgates/virtual_tpm_suite_direct_test.go` holds both forms.

## Testing Guides

- [Docker Testing](#docker-integration-testing-guide) - Using Docker for isolated integration tests
- [CI Coverage](ci-coverage.md) - Which event (pull request, merge group, push, nightly) runs which suite
- [Integration Tests](#integration-test-suites) - Writing and running integration tests
- [Live-Backend E2E](#live-backend-e2e-testing) - Playwright against a real xkey app and xkms-server
- [Parity Matrix](#xkey-gui-cli-and-xkmsctl-parity-matrix) - GUI / CLI / xkmsctl operations and their live-test status

## Test Coverage

View coverage for specific packages:

```bash
# Coverage for all packages (unit tests)
make coverage

# Coverage for one package: coverage-<name> covers ./pkg/<name> or
# ./cmd/<name> (pattern rule, Makefile:6086)
make coverage-xkms
make coverage-backend
make coverage-certstore
```

## Testing Best Practices

1. **Unit tests** should be fast and never modify the host system
2. **Integration tests** should run in Docker containers
3. **All tests** should be meaningful and test real functionality
4. **Edge cases** should be covered with both success and failure paths
5. **Mock external services** in integration tests (don't hit real AWS/GCP/Azure)

## Integration test suites

> Section last verified: 2026-12-23 (former `integration-tests.md`).
> Scope: the backend, PKCS#11 conformance, WebAuthn and ACME integration suites under `test/integration/` and the Make targets that run them.

This section describes how to run the go-xkms backend integration tests.

### Overview

Integration suites live in `test/integration/<suite>/`. Most backend suites
run in Docker Compose; a few run in the devcontainer or on the host, as noted
per suite. For the Compose layout and execution flow, see
[Docker integration testing guide](#docker-integration-testing-guide).

### Test Strategy

- **Unit Tests** (`make test`): Run fast, in-memory tests with no system modifications
- **Integration Tests** (`make integration-test`): Run Docker-based tests with real services
- **Compile Gate** (`make vet-integration`): Type-checks every suite under `test/integration/` — no host access, no Docker

Integration tests use Docker Compose to provide:
- Isolated test environments
- Consistent dependencies (SoftHSM, SWTPM, Floci, etc.)
- No host system modifications
- Repeatable test execution

### Compile Gate (`make vet-integration`)

`go vet ./...` from the repository root never reaches a file behind an
`integration` (or other suite) build tag, because that tag is never set —
which is how a package API change can break an integration suite with
nothing noticing until someone runs it in the devcontainer. `make
vet-integration` (`Makefile:4725`) closes that gap without running anything:
it discovers every distinct `//go:build` tag combination declared under
`test/integration/` and runs one `go vet -tags "..."` per combination,
scoped to `./test/integration/...`.

A single tag union is deliberately not used — some suites are mutually
exclusive within the same package (for example `integration && grpc` next
to `integration && !grpc`), and unioning every tag would compile both
halves of a pair together and fail on a conflict no real build
configuration ever produces. `scripts/vet-integration.sh` has the full
discovery algorithm and is called by both `make vet-integration` and CI's
Static Analysis job, which splits the combinations into four parts
(`make vet-integration VET_SHARD=<n> VET_SHARDS=4`, `.github/workflows/ci.yml`).

This gate is compile-only: it never runs a test body, dials hardware, or
touches the host. The suites themselves run via `make integration-test-*`.

### Test Structure

The backend suites covered here. The Compose-backed suites build their
`test` service from the shared `test/integration/Dockerfile.suite`; the
ACME stacks (`challenges`, `acme-tpm`) name their own Dockerfiles.

```
test/integration/
├── Dockerfile.suite           # shared test image (SoftHSM 2.7.0, Go, the repo)
├── common/                    # common_test.go
├── pkcs11/                    # PKCS#11/SoftHSM
│   ├── docker-compose.yml
│   ├── pkcs11_integration_test.go
│   └── module/conformance/    # OASIS PKCS#11 v3.0 conformance suite
├── tpm2/                      # TPM2 simulator
│   ├── docker-compose.yml
│   └── tpm2_integration_test.go
├── awskms/                    # AWS KMS/Floci
│   ├── docker-compose.yml
│   └── awskms_integration_test.go
├── gcpkms/                    # GCP KMS (Floci emulator + mock)
│   ├── docker-compose.yml
│   ├── gcpkms_integration_test.go
│   └── gcpkms_emulator_integration_test.go
├── azurekv/                   # Azure Key Vault (mock)
│   ├── docker-compose.yml
│   └── azurekv_integration_test.go
├── vault/                     # HashiCorp Vault
│   ├── docker-compose.yml
│   └── vault_integration_test.go
├── webauthn-browser/          # Playwright WebAuthn RP suite
├── acme-tpm/                  # ACME device-attest-01/enroll-01/permanent-identifier over swtpm
│   ├── docker-compose.yml
│   └── *_test.go
└── challenges/                # ACME challenge-framework availability (enroll01/endorse01, no TPM)
    ├── docker-compose.yml
    └── {enroll01,endorse01}/*_test.go
```

There is no `test/integration/software/` directory; see
[Software Backend](#software-backend-integration-tests).

### Running Tests

#### All Integration Tests

```bash
make integration-test
```

This runs the aggregate (`Makefile:2062`): bootstrap and the backends below
except acme-tpm, plus pkcs8, the PKCS#11 barrier and module suites, storage,
utils, quantum, FROST, WebAuthn, FIDO2, the CLI, SDK, sshagent, init-ceremony,
virtual-TPM appraisal and Kubernetes suites.

#### Individual Backend Tests

```bash
# Software backend
make integration-test-software

# TPM2 simulator
make integration-test-tpm2

# PKCS#11/SoftHSM
make integration-test-pkcs11

# AWS KMS with Floci
make integration-test-awskms

# GCP KMS with Floci emulator + mock
make integration-test-gcpkms

# Azure Key Vault with mock
make integration-test-azurekv

# HashiCorp Vault
make integration-test-vault

# ACME challenge-framework availability (enroll01/endorse01, no TPM)
make integration-test-challenges

# ACME + TPM end-to-end (device-attest-01, enroll-01, permanent-identifier);
# standalone only -- see "ACME + TPM Integration Tests" below for why it is
# not part of the `make integration-test` aggregate yet
make integration-test-acme-tpm
```

Manual Compose runs below assume `make stage-gomodauth` has staged the
private-module build secret (see [Docker integration testing guide](#docker-integration-testing-guide)).


### Software Backend Integration Tests

#### Running

```bash
make integration-test-software
```

No Compose environment: the target runs
`go test -v -tags=integration ./pkg/backend/software/...` in the devcontainer
(`Makefile:2398`). No file in `pkg/backend/software` carries an
`integration` build tag, so this runs that package's regular tests.


### PKCS#11/SoftHSM Integration Tests

#### Running

```bash
make integration-test-pkcs11
```

`integration-test-pkcs11` is an alias of `integration-test-pkcs11-backend`
(`Makefile:2422`), which runs the backend suite in `test/integration/pkcs11`.

#### Manual Execution

```bash
cd test/integration/pkcs11
docker compose run --build --rm test
docker compose down -v
```

#### SoftHSM Configuration

The `test` service's command initializes the token before it runs the tests
(`test/integration/pkcs11/docker-compose.yml`):
- Token Label: test-token
- Slot: 0
- SO PIN: 1234
- User PIN: 1234


### OASIS PKCS#11 v3.0 Conformance Suite

`test/integration/pkcs11/module/conformance` validates the module against the
OASIS PKCS#11 Base Specification v3.0 (return codes for all C_* functions,
session/object/mechanism semantics, v3.0 message-based crypto, profiles). It is
guarded by `//go:build integration && conformance`, so it only compiles when
BOTH tags are passed.

```bash
make integration-test-pkcs11-conformance
```

The target (`Makefile:2518`) runs in the devcontainer against a live
`xkms-server` (same transport env as `integration-test-pkcs11-module`) and is
part of the aggregate `make integration-test` through
`integration-test-pkcs11-module-all` (`Makefile:2704`).


### WebAuthn Integration Tests

There is one WebAuthn E2E suite: the Playwright suite in
`test/integration/webauthn-browser`. It builds and boots a real `xkmsd` and
drives Chrome's CDP virtual authenticator against the live Relying Party
(`/api/v1/webauthn/*`), covering registration and authentication,
tampered-signature rejection, `excludeCredentials` re-registration refusal,
discoverable resident-key login, unknown-session rejection, unregistered-user
login (404) and the cross-origin CORS path
(`test/integration/webauthn-browser/tests/rp-ceremony.spec.ts`).

```bash
make integration-test-webauthn           # alias of the target below (Makefile:2931)
make integration-test-webauthn-browser   # runs on the host; needs Node + Chromium (Makefile:2935)
```

A second Go/chromedp suite used to live in `test/integration/webauthn`. It was
deleted: its `TestVirtualAuthenticator_*` tests exercised Chrome's own CDP
virtual authenticator and asserted nothing about our Relying Party, and its
`TestE2E_*` tests navigated to `/webauthn/test` -- a path the server does not
serve -- while logging every failure instead of failing, so they passed whether
or not the RP worked.


### TPM2 Integration Tests

#### Running

```bash
make integration-test-tpm2
```

#### Manual Execution

```bash
cd test/integration/tpm2
docker compose up -d tpm-simulator
docker compose run --build --rm test
docker compose down -v
```

#### SWTPM Configuration
- TPM Version: 2.0
- Service `tpm-simulator`, TCP command port `2421`, control port `2422`
- The test container reads `TPM2_SIMULATOR_HOST=tpm-simulator` and
  `TPM2_SIMULATOR_PORT=2421`


### ACME Challenge-Framework Integration Tests

#### What It Tests
- enroll-01 and endorse-01 challenge availability against a real ACME server
  (no TPM involved)
- `dns-01` and `http-01` live under `test/integration/challenges/{dns01,http01}`
  as their own multi-service E2E stacks (`docker-compose.dns01.yml` /
  `docker-compose.http01.yml`) and are not part of this target

#### Running

```bash
make integration-test-challenges
```

Part of the `make integration-test` aggregate (`Makefile:2812`).

#### Manual Execution

```bash
cd test/integration/challenges
docker compose up -d --build acme-server
docker compose run --build --rm test
docker compose down -v
```


### ACME + TPM Integration Tests

#### What It Tests
- The device-attest-01, enroll-01 and permanent-identifier ACME end-to-end
  flows: the test runner dials swtpm directly (acting as the TPM-backed
  device) and a real ACME server (xkmsd with its embedded ACME listener) over
  the network for the account/order/challenge/finalize protocol exchange

#### Running

```bash
make integration-test-acme-tpm
```

**Not** part of the `make integration-test` aggregate: `device-attest-01` has
no registered server-side challenge verifier yet (go-xkms#737, pending an
owner ruling on go-xkms#828), so a subset of this suite fails against current
`main` for a known, tracked reason rather than a regression. Run it on its
own; the comment above `Makefile`'s `integration-test-acme-tpm` target
(`Makefile:2797`) explains where to add it back once #737 lands.

#### Manual Execution

```bash
cd test/integration/acme-tpm
docker compose up -d --build tpm-simulator acme-server
docker compose run --build --rm test
docker compose down -v
```

#### SWTPM Configuration

Not the TPM2 suite's simulator: this stack's `tpm-simulator` runs the
`go-xkms-swtpm` image on TCP command port `2321`, and the test container
reads `TPM_SOCKET_HOST=tpm-simulator` and `TPM_SOCKET_PORT=2321`
(`test/integration/acme-tpm/docker-compose.yml`).


### AWS KMS Integration Tests

#### Running

```bash
make integration-test-awskms
```

#### Manual Execution

```bash
cd test/integration/awskms
docker compose up -d floci
docker compose run --build --rm test
docker compose down -v
```

#### Floci Configuration
- Endpoint: `AWS_ENDPOINT_URL=http://floci:4566`
- Region: us-east-1
- Credentials: test/test (set in the compose file)

**Note:** These tests use Floci, not real AWS. No AWS credentials or costs required.


### Google Cloud KMS Integration Tests

#### What It Tests
- GCP KMS key operations against the Floci GCP emulator
  (`gcpkms_emulator_integration_test.go`)
- Mock-client coverage (`gcpkms_integration_test.go`)

#### Running

```bash
make integration-test-gcpkms
```

#### Manual Execution

```bash
cd test/integration/gcpkms
docker compose run --build --rm test
docker compose down -v
```

**Note:** These tests use the Floci GCP emulator
(`GCPKMS_EMULATOR_ENDPOINT=floci-gcp:4588`) and a mock client, not real GCP.
No GCP credentials required.


### Azure Key Vault Integration Tests

#### Running

```bash
make integration-test-azurekv
```

#### Manual Execution

```bash
cd test/integration/azurekv
docker compose run --build --rm test
docker compose down -v
```

**Note:** These tests use a mock client, not real Azure. No Azure credentials required.


### HashiCorp Vault Integration Tests

#### Running

```bash
make integration-test-vault
```

#### Manual Execution

```bash
cd test/integration/vault
docker compose up -d vault
docker compose run --build --rm test
docker compose down -v
```

#### Vault Configuration
- Endpoint: `VAULT_ADDR=http://vault:8200`
- Root Token: root (dev mode)
- Transit Engine: mounted at `transit` by the `test` service's command before
  the tests run (`test/integration/vault/docker-compose.yml`)


### Troubleshooting

#### Tests Failing

If integration tests fail:

1. **Check Docker is running**: `docker ps`
2. **Clean up old containers**: `docker compose down -v`
3. **Rebuild images**: `docker compose build --no-cache`
4. **Check logs**: `docker compose logs`

#### Permission Errors

If you encounter permission errors:

1. Ensure Docker has proper permissions
2. Check file ownership in test directories
3. Run `docker compose down -v` to clean up volumes


### Summary

Run all tests with:
```bash
make integration-test
```

Or test individual backends as needed.

## Docker integration testing guide

> Section last verified: 2026-12-23 (former `docker-testing.md`).
> Scope: the per-backend Docker Compose integration suites under `test/integration/` and the `integration-test-<backend>` Make targets that drive them.

This section describes how the Docker-based backend integration suites are
laid out and run.

### Overview

Most backends have a Docker Compose test environment in
`test/integration/<backend>/`. This provides:
- Consistent, isolated test environments
- No host system modifications required
- Reliable, repeatable test execution
- All dependencies included (SoftHSM, SWTPM, Floci, Vault, etc.)

### Test Organization

A backend directory with a compose environment contains:

```
test/integration/<backend>/
├── docker-compose.yml    # Service definitions; the test service's command runs go test
└── *_test.go             # Integration tests (build tag: integration)
```

Every backend's `test` service builds the shared image
`test/integration/Dockerfile.suite` (tagged `go-xkms-integration-suite`),
which installs SoftHSM 2.7.0 and Go and copies the repository to `/app`.

Backends covered here:

| Backend | Dependency | Make target |
|---|---|---|
| software | none; no compose file, runs `./pkg/backend/software/...` in the devcontainer | `integration-test-software` (`Makefile:2398`) |
| tpm2 | `tpm-simulator` (swtpm) | `integration-test-tpm2` (`Makefile:2760`) |
| pkcs11 | SoftHSM2 inside the test image | `integration-test-pkcs11` (`Makefile:2422`) |
| awskms | `floci` (Floci AWS emulator) | `integration-test-awskms` (`Makefile:2849`) |
| gcpkms | `floci-gcp` (Floci GCP emulator) plus a mock client | `integration-test-gcpkms` (`Makefile:2859`) |
| azurekv | none; mock client | `integration-test-azurekv` (`Makefile:2868`) |
| vault | `vault` (HashiCorp Vault, dev mode) | `integration-test-vault` (`Makefile:2877`) |
| virtual-tpm-appraisal | none; recorded evidence, runs `go test` directly unless `SUITE_BUILD` is empty | `integration-test-virtual-tpm-appraisal` (`Makefile:3727`) |

### Quick Start

#### Run All Integration Tests

```bash
make integration-test
```

`integration-test` (`Makefile:2062`) runs a much longer list than the
suites above: bootstrap, pkcs8, the PKCS#11 barrier and module suites, ACME
challenges, storage, quantum, FROST, WebAuthn, FIDO2, the CLI and SDK
suites, and more. Read the target's prerequisites for the current list.

#### In CI

CI's full-tier `integration` job (`.github/workflows/ci.yml`) runs the
suites of `make integration-test` as a matrix of shards, one job each; each
shard runs `make clean-test-containers integration-images-pull <suites>`
with `SUITE_BUILD=` empty, so it uses the images the `integration-images`
job built for the run. Compose projects are named under the
`<repository>-ci-` prefix (`CI_STACK_PREFIX`). Each job first runs
`scripts/reap-stale-ci-stacks.sh "$CI_STACK_PREFIX"`, which removes stacks a
dead runner left behind, and ends with `make clean-test-containers` under
`if: always()`. The job runs on a merge-queue run, a schedule or
`workflow_dispatch`, on a push to `main` that changes more than documentation,
and on a pull request labelled `ci:full`; on a pull request it also needs a
changed file that matches the integration paths. [CI coverage](ci-coverage.md) lists every suite by event.

#### CI images

The Go jobs of `ci.yml` run in the toolchain image built from
`build/docker/devcontainer/Dockerfile`, named by a hash of its inputs
(`make -s toolchain-image`):

- **Toolchain image**: `preflight` resolves main's published toolchain image
  once (output `toolchain_ref`). On a miss, the `toolchain` job builds it once
  and hands it over as an artifact; it is never pushed. Every Go job (lint,
  image, lint-gates, coverage, coverage-total, static-analysis, build,
  nested-module-build, nested-module-test, build-raft, hsm-device) needs
  `preflight` and `toolchain` and takes the image through the hand-over steps
  before its first stage.
- **Integration images**: the `integration-images` job runs
  `make integration-images` once per run on the integration job's runners
  and condition. `scripts/ci-registry.sh handoff publish` pushes each image
  under a tag that carries the run id and attempt and outputs the digest
  references; each shard pulls them (`make integration-images-pull`). Where
  the run's token cannot push (a fork pull request, or off github.com) the
  references are empty and each shard builds the images itself.

The registry is derived from `github.server_url`, so no address is written
in the tree. `scripts/reap-stale-ci-stacks.sh` also removes stale CI images
and keeps any image a container uses. `test/scripts/ci-registry.test.sh`
covers `scripts/ci-registry.sh`. The gates
`internal/buildgates/ci_image_digest_test.go` (a Go job that runs a
toolchain stage without taking the hand-over fails the build) and
`internal/buildgates/pool_toolchain_image_test.go` check the image plumbing.

#### Version list of the hand-over images

`.github/workflows/handoff-package-list.yml` lists the versions of the private
package `go-xkms-ci-handoff`, which holds the integration images of the section
above. It is scheduled hourly (a run may start hours late or be skipped) and
runs on `workflow_dispatch`, on `main` only. It reads the package with the job
token (`packages: read`) and changes nothing. A reader takes the artifact
`go-xkms-ci-handoff-versions` (kept 3 days) of a run on `main`, the newest
successful one, through the Actions API. It holds
`go-xkms-ci-handoff-versions.json`:

| Field | Meaning |
|---|---|
| `package` | `go-xkms-ci-handoff` |
| `listed_at` | When the listing began, UTC, RFC 3339 |
| `count` | The number of entries in `versions` |
| `versions` | One entry per version, by `created_at`, then `id`: `id`, `digest` (`sha256:…`), `tags`, `created_at`, `updated_at` |

**Treat a digest that is not in the list as in use.** A version created after
`listed_at` is not in it, and a version removed while the pages are read can
hide another. A run that cannot read the list to its end fails and publishes no
artifact.

A reader also follows these rules:

- **Refuse an old list.** Set an age for yourself and refuse a list whose
  `listed_at` is older. This check also shows that runs fail: the workflow opens
  no failure issue.
- **Do not go by age alone.** The dates are of the push, not of the last use. A
  version tagged `*-main`, `queue-*` or `gocache-*` serves later runs whatever
  its age, so also keep what is in use on your own host.

`internal/buildgates/handoff_package_list_test.go` checks the workflow
and runs its listing step against a fake `curl`.

#### Run Individual Backend Tests

```bash
make integration-test-software
make integration-test-tpm2
make integration-test-pkcs11
make integration-test-awskms
make integration-test-gcpkms
make integration-test-azurekv
make integration-test-vault
```

### Backend-Specific Details

The Make targets run Compose as `docker compose -p <namespace>-<backend>`
(the `compose` macro, `Makefile:342`). Running Compose by hand works too,
but the test image mounts the `gomodauth` build secret from
`build/docker/devcontainer/gomodauth.env`: run `make stage-gomodauth` (`Makefile:4140`)
first.

#### Software

No compose environment. The target runs the software backend's integration
tests inside the devcontainer:

```bash
make integration-test-software
```

#### PKCS#11 (SoftHSM)

Uses SoftHSM2 to simulate HSM hardware: SoftHSM 2.7.0, built in the test
image from the pinned, checksum-verified release in `scripts/build-softhsm.sh`
rather than the distribution's 2.6.1 (see
[`../pkcs11-backend/engineering.md`](../pkcs11-backend/engineering.md)
§"SoftHSM version").

**Configuration** (`test/integration/pkcs11/docker-compose.yml`):
- Token label: `test-token` (`PKCS11_TOKEN_LABEL`)
- PIN and SO PIN: `1234` (`PKCS11_PIN`)
- The `test` service's command initializes the token in slot 0, then runs the tests.

```bash
cd test/integration/pkcs11
docker compose run --build --rm test
```

#### TPM2 (SWTPM)

Uses the swtpm software TPM simulator over TCP.

**Configuration:**
- TPM version: 2.0
- Command port `2421`, control port `2422` on the `tpm-simulator` service
- The test container reads `TPM2_SIMULATOR_HOST=tpm-simulator` and
  `TPM2_SIMULATOR_PORT=2421`

```bash
cd test/integration/tpm2
docker compose up -d tpm-simulator
docker compose run --build --rm test
docker compose down -v
```

#### AWS KMS (Floci)

Uses Floci to emulate AWS KMS.

**Configuration:**
- Endpoint: `AWS_ENDPOINT_URL=http://floci:4566`
- Region: `us-east-1`
- Credentials: `test` / `test`

```bash
cd test/integration/awskms
docker compose up -d floci
docker compose run --build --rm test
docker compose down -v
```

#### GCP KMS (Floci GCP + mock)

Uses the Floci GCP emulator (`GCPKMS_EMULATOR_ENDPOINT=floci-gcp:4588`)
alongside a mock client.

```bash
cd test/integration/gcpkms
docker compose run --build --rm test
docker compose down -v
```

#### Azure Key Vault (Mock)

Uses a mock client for Azure Key Vault operations; there is no dependency
service.

```bash
cd test/integration/azurekv
docker compose run --build --rm test
```

#### HashiCorp Vault

Uses a real Vault server in dev mode.

**Configuration:**
- Endpoint: `VAULT_ADDR=http://vault:8200`
- Token: `root`

```bash
cd test/integration/vault
docker compose up -d vault
docker compose run --build --rm test
docker compose down -v
```

### Docker Compose Files

Each compose file defines:

1. **Service dependencies** (e.g., Floci, Vault server), with health checks
2. **A `test` service** built from `test/integration/Dockerfile.suite` with
   the repo root as build context; the source is copied into the image
   (`/app`), not volume-mounted, and the service's `command` runs `go test`
3. **The `gomodauth` secret** used to resolve private modules during the
   build, and a shared external `gocache` volume for the Go build cache

Excerpt (`test/integration/awskms/docker-compose.yml`, abridged):

```yaml
services:
  floci:
    image: floci/floci:2.3.0@sha256:e0b292df4dc9559b7b1bf4f51bdda4bb8e269276236438cd03cae661260ea8a9
    environment:
      - FLOCI_DEFAULT_REGION=us-east-1
      - FLOCI_STORAGE_MODE=memory
    healthcheck:
      test: ["CMD", "/usr/local/bin/healthcheck.sh"]
    ports:
      - "0:4566"

  test:
    build:
      context: ../../..
      dockerfile: test/integration/Dockerfile.suite
      secrets:
        - gomodauth
        - apt_proxy
    depends_on:
      floci:
        condition: service_healthy
    environment:
      - AWS_ENDPOINT_URL=http://floci:4566
      - AWS_ACCESS_KEY_ID=test
      - AWS_SECRET_ACCESS_KEY=test
      - AWS_REGION=us-east-1
    image: go-xkms-integration-suite:${XKMS_IMAGE_TAG:-latest}
    working_dir: /app
    command: ["sh", "-c", "... go test -v -tags='integration awskms codec_cbor codec_json codec_msgpack gms_pure_go' ./test/integration/awskms/..."]

secrets:
  gomodauth:
    file: ../../../build/docker/devcontainer/gomodauth.env
```

### Manual Testing

For interactive debugging:

```bash
make stage-gomodauth
cd test/integration/pkcs11

# Open a shell in the test container instead of running its command
docker compose run --build --rm test sh

# Inside the container, initialize the token, then run the tests:
softhsm2-util --init-token --slot 0 --label test-token --so-pin 1234 --pin 1234
go test -v -tags='integration pkcs11 codec_cbor codec_json codec_msgpack gms_pure_go' ./test/integration/pkcs11

# Cleanup
docker compose down -v
```

### Test Execution Flow

When you run a compose-backed `make integration-test-<backend>`:

1. **Cleanup**: `docker compose down -v` removes old containers
2. **Start services**: dependency services start with `up -d` (tpm2, awskms,
   vault; the others rely on `depends_on`)
3. **Build and run**: `docker compose run $(SUITE_BUILD) --rm test` runs the
   `test` service's command. `SUITE_BUILD` defaults to `--build`
   (`Makefile:3034`); `make integration-test` empties it, since its
   `integration-images` prerequisite has built the images already
4. **Cleanup**: a shell `trap` runs `docker compose down -v --remove-orphans`
   on exit, including on failure or interrupt

This ensures:
- Clean slate for each test run
- No state pollution between runs
- Isolated test environments

### Troubleshooting

#### Tests Failing

```bash
docker ps

cd test/integration/<backend>
docker compose down -v
docker compose build --no-cache
docker compose logs
```

#### Service Not Starting

```bash
docker compose ps
docker compose logs <service-name>

# Example: Floci not starting
docker compose logs floci
```

#### Network Issues

Dependency services publish on ephemeral host ports (`"0:<port>"`); the test
container reaches them by service name on the compose network.

```bash
docker network ls
docker network inspect <network-name>
```

### CI/CD Integration

The nightly workflow's `integration-test` job runs the suites as a matrix of
shards with `XKMS_COMPOSE_SERVER=1` (`.github/workflows/nightly.yml`). In
`ci.yml` a plain pull request does not run the Docker integration suites; a
pull request labelled `ci:full` does (see [In CI](#in-ci)).

### Best Practices

1. **Use make targets**: they namespace the Compose project and always clean up
2. **Clean up manual runs**: `docker compose down -v` after tests
3. **Check logs on failure**: `docker compose logs` provides debugging info
4. **Rebuild on dependency changes**: use `--no-cache` when needed
5. **Run individual backends**: faster feedback during development

For more details on specific backends, see [Integration test suites](#integration-test-suites).

## Live-backend E2E testing

> Section last verified: 2026-12-23 (former `live-e2e.md`).
> Scope: the live-backend Playwright tier (`go-xkey/frontend/tests/e2e/live/`) and the `dev-server-*` Make targets.

This section describes the end-to-end testing tier that exercises the
**real** xkey Wails app against a **real** xkms-server. It exists to
catch bugs that fall through every other tier: Wails RPC wiring, native
OS dialogs, real file I/O, TLS handshakes, and actual bootstrap wire
format. The xkey app and its tests live in the go-xkey repository; the
`go-xkey/...` paths below are paths in that repository.

`dev-server-up` runs the `xkms-server` service of
`test/integration/bootstrap/docker-compose.yml`, whose config is written by
`test/integration/bootstrap/scripts/generate-test-certs.sh`. `xkmsd` refuses
to start on any `config.ComplianceGaps` finding (`cmd/xkmsd/main.go:184`),
so that config names an authenticator (`auth.enabled: true`, type
`composite`) and a `ca` section.

### Testing tiers at a glance

| Tier | What it tests | Where |
|---|---|---|
| Go unit | Service methods as functions, in-memory | `go-xkey/pkg/gui/services/*_test.go` |
| Go httptest integration | Wire format against synthetic server | `go-xkey/pkg/gui/services/*_integration_test.go` |
| Devcontainer integration | Service methods against real xkms-server | `go-xkey/test/integration/*/` |
| Mocked-UI Playwright | Svelte DOM with injected `window.go` stubs | `go-xkey/frontend/tests/e2e/*.spec.ts` |
| **Live-backend Playwright** | Real Wails + real xkms-server | `go-xkey/frontend/tests/e2e/live/` |

Every tier above the live-backend tier stubs something important.
The live tier is the only tier that proves the full chain actually works.

### Three-terminal workflow

Terminal 1 runs from this repository's root. Terminals 2 and 3 run in a
go-xkey checkout: the xkey app and the live Playwright suite live there, and
this repository's Makefile has no target for either.

```shell
# ── Terminal 1: start the xkms-server ──
# Brings up the bootstrap compose's xkms-server, publishes its REST/TLS
# (8443) and Noise (8445) ports on ephemeral host ports, and prints the
# actual ports plus CA cert / SPKI pin / Noise key.
make dev-server-up

# Pin the host ports instead of taking ephemeral ones:
# XKMS_HOST_REST_PORT=8443 XKMS_HOST_NOISE_PORT=8445 make dev-server-up

# ── Terminal 2 (go-xkey): start xkey in Wails dev (browser) mode ──
# Serves the app on http://localhost:34115 for Playwright to connect to.

# ── Terminal 3 (go-xkey): run the live Playwright tests ──
# Set the LIVE_XKMS_* variables that requireLiveEnv() reads
# (live/helpers.ts) from the connection info dev-server-up printed, then
# run frontend/tests/e2e/live/.
```

When finished:

```shell
make dev-server-down
```

### Dev server management

| Target | Purpose |
|---|---|
| `make dev-server-up` | Start the `xkms-server` container, publish ports, wait up to 30 s for health, emit connection info (`Makefile:5715`) |
| `make dev-server-down` | Stop the stack and remove its volumes (`Makefile:5731`) |
| `make dev-server-info` | Re-print CA cert / SPKI pin / Noise key / xkey wiring hints |
| `make dev-server-logs` | Tail server logs |

### Writing a new live test

1. Create `go-xkey/frontend/tests/e2e/live/<operation>.spec.ts`.
2. `import { requireLiveEnv, waitForBackendReady, assertLiveWailsMode } from './helpers';`
3. In each test: call `requireLiveEnv()` to read the `LIVE_XKMS_*`
   variables and skip when they are not set (`live/helpers.ts:38`).
4. Use the normal helpers from `../helpers.ts` for navigation.
5. **Never** set `window.go` — if you do, you're writing a mocked-UI
   test, not a live-backend test. `assertLiveWailsMode` will catch this (`live/helpers.ts:70`).
6. Snapshot state before the operation (e.g., `TrustService.CertificateCount()`,
   `go-xkey/pkg/gui/services/trust_service.go:328`)
   and assert the delta, not the absolute value. The live backend may
   have state from prior runs.
7. Cover at minimum: happy path, one failure path (bad pin / wrong URL),
   and one idempotency case (re-running produces zero-added, not an
   error).

### Extending for mTLS / admin flows

The dev server config (`test/integration/bootstrap/scripts/generate-test-certs.sh`)
already has `auth.enabled: true` and `tls.client_auth: verify` (line 196):
the admin API authenticates the first-boot administrator's mTLS pair, and
clients without a certificate (health check, bootstrap discovery) still
complete the handshake. For operations that require authenticated admin
access (CA issue, key generate, admin backends), we still need to:

1. Have the live tier obtain an admin client certificate and key the
   server accepts; `generate-test-certs.sh` produces only the CA and the
   server certificate.
2. Plumb the admin client cert/key into the xkey GUI config (Settings →
   Server → mTLS Client Cert / Key) when running xkey in browser dev mode.

This is tracked as a separate task — needed before the CA / Keys /
Admin / Tenant rows of the parity matrix can be tested.

### Known gaps

- **DANE**: the CoreDNS fixture does not produce DNSSEC AD-validated
  responses. `TrustStrapImportRequest` does take a resolver override
  (`DNSServer`, `go-xkey/pkg/gui/services/trust_service.go:447`), but without
  AD-validated answers the live tier cannot pass DANE. DANE coverage stays at the devcontainer integration
  tier via `test/integration/bootstrap/bootstrap_test.go`.
- **mTLS admin flows**: see section above.

### Parity matrix

See [xkey GUI, CLI and xkmsctl parity matrix](#xkey-gui-cli-and-xkmsctl-parity-matrix) for the full inventory of
server-backed operations, their GUI / CLI / xkmsctl entry points, and
their live-test status.

## xkey GUI, CLI and xkmsctl parity matrix

> Section last verified: 2026-12-23 (former `parity-matrix.md`, titled "xkey GUI / CLI / xkmsctl Parity Matrix"); the REST routes and line numbers were checked against this repository, the GUI and xkey CLI columns are go-xkey's and were not re-checked here.
> Scope: server-backed operations, their GUI / xkey CLI / xkmsctl entry points and REST routes, and their live-backend test status.

Surface-level map of every operation that round-trips to the xkms-server,
with the corresponding GUI service method, xkey CLI command, xkmsctl
command, and backend endpoint. This is the inventory used to plan the
live-backend Playwright test suite under `go-xkey/frontend/tests/e2e/live/`.

Status legend:
- `ok` — a live E2E test exists in `go-xkey/frontend/tests/e2e/live/`
- `none` — no coverage at the live-backend tier
- `n/a` — the surface is purely local, does not involve xkms-server

In the CLI and GUI columns, `none` means no such entry point exists.

Sources: GUI methods are on the services in `go-xkey/pkg/gui/services/`
(`trust_service.go`, `ca_service.go`, `key_service.go`,
`certificate_service.go`, `admin_service.go`, `tenant_service.go`,
`oidc_service.go`). xkey commands are in `go-xkey/cmd/xkey/cmd/`, xkmsctl
commands in `cmd/xkmsctl/`. REST routes are the route table in
`pkg/api/rest/routes.go` (the `/api/v1` routes are written there relative
to that prefix); line numbers below are that file's.

### Trust Store

| Operation | GUI (service.method) | xkey CLI | xkmsctl | Backend endpoint | Live test |
|---|---|---|---|---|---|
| Fetch CA bundle (Direct HTTPS) | `TrustService.ImportFromTrustStrap` method=direct | `xkey trust bootstrap --method=direct` | `xkmsctl bootstrap direct` (copies an operator-supplied bundle file; no fetch) | `GET /v1/ca/bootstrap` (`:162`) | none |
| Fetch CA bundle (SPKI pin) | `TrustService.ImportFromTrustStrap` method=spki | `xkey trust bootstrap --method=spki` | `xkmsctl bootstrap spki` | `GET /v1/ca/bootstrap` (SPKI-verified) | **ok** |
| Fetch CA bundle (Noise_NK) | `TrustService.ImportFromTrustStrap` method=noise | `xkey trust bootstrap --method=noise` | `xkmsctl bootstrap noise` | Noise_NK listener | **ok** |
| Fetch CA bundle (DANE/TLSA) | `TrustService.ImportFromTrustStrap` method=dane | `xkey trust bootstrap --method=dane` | `xkmsctl bootstrap dane` | DANE-verified `GET /v1/ca/bootstrap` | none (DNSSEC gap) |
| List certificates | `TrustService.ListCertificates` | `xkey trust list` | n/a (client local) | n/a | none |
| Import PEM | `TrustService.AddCertificatesPEM` | `xkey trust add <pem-file>` | n/a | n/a | none |
| Import file | `TrustService.ImportCertificateFile` | `xkey trust add <pem-file>` | n/a | n/a | none |
| Export bundle | `TrustService.ExportBrowserTrustBundle` | none | n/a | n/a | none |
| Install to system | `TrustService.InstallToSystem` | `xkey trust install <fingerprint>` | n/a | n/a | none |
| Remove | `TrustService.RemoveCertificate` | `xkey trust remove <fingerprint>` | n/a | n/a | none |

`xkey trust bootstrap` takes `--method` as a list (`go-xkey/cmd/xkey/cmd/trust.go:336`).

### CA (Certificate Authority)

| Operation | GUI (service.method) | xkey CLI | xkmsctl | Backend endpoint | Live test |
|---|---|---|---|---|---|
| Get CA bundle | `CAService.GetCABundle` | `xkey ca bundle` | `xkmsctl ca bundle` | `GET /api/v1/ca/bundle` (`:363`) | none |
| Get CA certificate | `CAService.GetCAInfo` | `xkey ca info` | `xkmsctl ca certificate` | `GET /api/v1/ca/certificate` (`:364`) | none |
| Sign CSR | `CAService.SignCSR` | `xkey ca sign-csr` | `xkmsctl ca sign-csr` | `POST /api/v1/ca/sign-csr` (`:365`) | none |
| Issue certificate | `CAService.IssueCertificate` | `xkey ca issue` | `xkmsctl ca issue` | `POST /api/v1/ca/issue` (`:366`) | none |
| Revoke certificate | `CAService.RevokeCertificate` | `xkey ca revoke <serial>` | `xkmsctl ca revoke` | `POST /api/v1/ca/revoke` (`:367`) | none |
| Generate / fetch CRL | `CAService.GenerateCRL` | `xkey ca crl` | `xkmsctl ca crl` | `POST /api/v1/ca/crl` (`:368`), `GET /api/v1/ca/crl` (`:371`) | none |
| Check revocation | `CAService.IsRevoked` | `xkey ca check-revocation <serial>` | `xkmsctl ca status --serial` | `GET /api/v1/ca/revoked/{serial}` (`:372`) | none |

### Keys

| Operation | GUI (service.method) | xkey CLI | xkmsctl | Backend endpoint | Live test |
|---|---|---|---|---|---|
| List keys | `KeyService.ListKeys` | none | `xkmsctl key list` | `GET /api/v1/keys` (`:205`) | none |
| Generate key | `KeyService.GenerateKey` | none | `xkmsctl key generate <key-id>` | `POST /api/v1/keys` (`:204`) | none |
| Delete key | `KeyService.DeleteKey` | none | `xkmsctl key delete <key-id>` | `DELETE /api/v1/keys/{id}` (`:207`) | none |
| Sign | `KeyService.SignData` | none | `xkmsctl key sign <key-id> <data>` | `POST /api/v1/keys/{id}/sign` (`:208`) | none |
| Verify | `KeyService.VerifySignature` | none | `xkmsctl key verify <key-id> <data> <signature>` | `POST /api/v1/keys/{id}/verify` (`:209`) | none |

### Certificates (server-side store)

| Operation | GUI (service.method) | xkey CLI | xkmsctl | Backend endpoint | Live test |
|---|---|---|---|---|---|
| List certificates | `CertificateService.ListCertificates` | none | `xkmsctl cert list` | `GET /api/v1/certs` (`:292`) | none |
| Get certificate | none | none | `xkmsctl cert get <key-id>` | `GET /api/v1/certs/{id}` (`:293`) | none |
| Store certificate | none | none | `xkmsctl cert save <key-id> <cert-file>` | `POST /api/v1/certs` (`:291`) | none |

### Admin / Backends

| Operation | GUI (service.method) | xkey CLI | xkmsctl | Backend endpoint | Live test |
|---|---|---|---|---|---|
| List backends | `AdminService.ListBackends` | none | `xkmsctl backends list` | `GET /api/v1/backends` (`:200`) | none |
| Backend detail | `AdminService.GetBackendInfo` | none | `xkmsctl backends info <backend>` | `GET /api/v1/backends/{id}` (`:201`) | none |

### Tenant

| Operation | GUI (service.method) | xkey CLI | xkmsctl | Backend endpoint | Live test |
|---|---|---|---|---|---|
| Create tenant | `TenantService.CreateTenant` | none | `xkmsctl tenant create` | `POST /api/v1/tenants/` (`:397`) | none |

### OIDC

| Operation | GUI (service.method) | xkey CLI | xkmsctl | Backend endpoint | Live test |
|---|---|---|---|---|---|
| Discover provider | `OIDCService.DiscoverProvider` | none | n/a | OIDC .well-known | none |
| Login / token | `OIDCService.Login` | `xkey oidc login`, `xkey oidc token` | n/a | IdP token endpoint | none |
| Callback / AWS flow | `OIDCService.Callback` | `xkey oidc aws` | n/a | varies | none |

### Purely local (no xkms-server — OUT OF SCOPE for live tests)

- Local FIDO2 virtual authenticator (`FIDO2DeviceService`)
- Local TPM operations (`TPMService`)
- Local PIN / barrier / seal (`PINService`, `BarrierService`, `SealService`)
- Local password vault (`StaticPasswordService`)
- OATH TOTP (`OATHService`)
- PIV smart card (`PIVService` — talks to local smart card, not server)
- Browser launch (`BrowserService`, `SecureBrowserService`)
- LUKS device mount (`StorageService`)

These are covered by the mocked-UI Playwright tier (`tests/e2e/*.spec.ts`)
plus the Go unit / integration tests. Adding a live-backend tier for them
has no value because there's no backend to talk to.

### CLI-only by design

These commands have no GUI entry point, and a parity gap is not reported
against them:

- `xkey fido2` — starts a virtual authenticator; the GUI app is itself the
  authenticator.
- `xkey extension host` — the browser native-messaging stdio launcher.
- `xkey extension serve` — the headless IPC server.
- `xkey device listen` and `xkey device relay` — long-running daemon
  processes.
- `xkey uhid setup` — a one-time privileged setup command.
- `xkmsctl bootstrap auto|noise|dane|spki` — provisioning that runs before
  any GUI session exists.
- `xkey completion` — shell integration.

### Summary of live coverage

| Category | Operations | Live tests |
|---|---:|---:|
| Trust Store | 10 | 2 |
| CA | 7 | 0 |
| Keys | 5 | 0 |
| Certificates (server) | 3 | 0 |
| Admin / Backends | 2 | 0 |
| Tenant | 1 | 0 |
| OIDC | 3 | 0 |
| **Total** | **31** | **2** |

29 of the 31 rows have no live-backend test; six of those (the client-local
trust-store rows) never reach the server. The only live specs are in
`go-xkey/frontend/tests/e2e/live/truststrap-import.spec.ts` (SPKI and Noise).
The pattern is reusable — each operation needs about one spec file with
2–4 test cases (happy path + error paths).

## See Also

- [Build toggles](../crypto-backends/engineering.md#build-toggles)
- [Backend Documentation](../crypto-backends/)
