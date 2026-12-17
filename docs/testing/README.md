# Testing Documentation

> **Status: REFERENCE** · Last verified: 2026-10-13
> Scope: index of the testing guides in this folder and the top-level test Make targets.

This directory contains documentation for testing go-xkms.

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

`integration-test` (`Makefile:1752`) runs the aggregate list of backend,
API, CLI and SDK suites. Any `make integration-test-<dir>` without its own
rule falls through to a pattern rule that runs `test/integration/<dir>`
(`Makefile:5107`).

### Backend-Specific Tests
- PKCS#11: `make integration-test-pkcs11` (backend suite, `Makefile:2004`)
- TPM2: `make integration-test-tpm2` (`Makefile:2328`)
- Software: `make integration-test-software` (`Makefile:1980`)
- ACME challenge framework (enroll01/endorse01): `make integration-test-challenges` (`Makefile:2380`)
- ACME + TPM end-to-end (device-attest-01/enroll-01/permanent-identifier),
  run on its own, outside the `integration-test` aggregate, pending
  go-xkms#737: `make integration-test-acme-tpm` (`Makefile:2365`)

### Touched Tests
A local verify runs the tests a change touches (Tenant rulings 1170 and 1171).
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
  resolves against the root and every nested module, as
  `test/integration/oidccredentials` builds `go-xkey/cmd/xkey`; one that resolves
  nowhere leaves the suite unresolved, see below), or a recipe line that builds
  `./cmd/<name>` (after any `cd`, so `go-xkey/cmd/xkey` counts) and tests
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

`integration-test-feature` runs `integration-test-$(FEATURE)`, the explicit
rule when there is one, else the pattern rule; it fails on a missing
`FEATURE` or a name that is neither a feature nor an explicit
`integration-test-<name>` rule. The worker has Docker but no devices (no
`/dev/tpm*`, no USB tokens, no `--privileged`); swtpm, SoftHSM and plain
containers run there. The features in `INTEGRATION_FEATURES_NEED_DEVICE`
print `SKIP <feature>: needs <device>` and exit 0; CI runs them:

- `api`: its compose file runs `xkmsd` and the test client with
  `privileged: true` (QUIC UDP buffer sizes).
- `luks`: the tests format and mount a LUKS volume as root through a loop
  device and dm-crypt.

The features in `INTEGRATION_FEATURES_DIRECT` have an explicit rule that runs
the suite in the devcontainer, which is privileged and maps `/dev/kvm`; CI's
shard and `integration-test` take that rule. Their suites need nothing of the
devcontainer, so `integration-test-feature` runs them with `go test` on the
worker instead:

- `virtual-tpm-appraisal`: recorded host and VM evidence, appraised
  in-process (SPEC row `virtual-tpm-appraisal`).

`internal/buildgates/integration_targets_test.go` checks that a Makefile-only
change prints every feature and no `ALL`, that a docs-only change prints
nothing, that every feature resolves to an `integration-test-<feature>`
target, that every `INTEGRATION_FEATURES_NEED_DEVICE` name is a feature, and
that every `INTEGRATION_FEATURES_DIRECT` name is a feature whose
`integration-test-feature` run is a `go test` and starts no devcontainer.

## Testing Guides

- [Docker Testing](docker-testing.md) - Using Docker for isolated integration tests
- [Integration Tests](integration-tests.md) - Writing and running integration tests
- [Live-Backend E2E](live-e2e.md) - Playwright against a real xkey app and xkms-server
- [Parity Matrix](parity-matrix.md) - GUI / CLI / xkmsctl operations and their live-test status

## Test Coverage

View coverage for specific packages:

```bash
# Coverage for all packages (unit tests)
make coverage

# Coverage for one package: coverage-<name> covers ./pkg/<name> or
# ./cmd/<name> (pattern rule, Makefile:5115)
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

## See Also

- [Build toggles](../crypto-backends/engineering.md#build-toggles)
- [Backend Documentation](../crypto-backends/)
