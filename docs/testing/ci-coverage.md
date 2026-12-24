# CI coverage: which event runs which suite

> **Status: REFERENCE** · Feature: `testing` · Repo: `go-xkms` · Last verified: 2026-12-24
> Scope: the test jobs of `.github/workflows/ci.yml` by event, with the suites that `nightly.yml` and `scans.yml` add.

A pull request gets a short answer. The merge queue runs every job and every
test, once, on the commit that lands on `main`. `CI Gate` is the required
check of both events. The merge queue never skips a job because a pull request
run passed it.

## Suites by event

"Yes" means that the event runs the whole suite. The last column covers the
05:00 UTC schedule of `ci.yml` and the 04:25 UTC schedule of `nightly.yml`.

| Suite | Job in `ci.yml` | Short pull request | Pull request with `ci:full` | Merge group | Push to `main` | Nightly |
|---|---|---|---|---|---|---|
| Changed files, architecture gates, workflow self-tests | `preflight` | Yes | Yes | Yes | Yes | Yes |
| Format (`make fmt-check`) | `lint` on a short run, `lint-gates` on the others | Yes | Yes | Yes | Yes | Yes |
| `make lint`, `make vet`, script tests | `lint` | Yes; lint takes the packages in scope of the change | Yes; lint takes the packages in scope of the change | Yes | Yes | Yes |
| `make build`, build tag check | `image` | Yes | Yes | Yes | Yes | Yes |
| Unit tests of the touched packages (`make test-affected`) | `image` | Yes | No; `coverage` has them | No; `coverage` has them | No; `coverage` has them | No; `coverage` has them |
| Every unit test with `-race`, in shards, with the extra tag lanes and backend stubs | `coverage` | No | Yes | Yes | Yes | Yes |
| Coverage threshold | `coverage-total` | No | Yes | Yes | Yes | Yes |
| `make lint-gates`, with the `internal/buildgates` tests | `lint-gates` | No | Yes | Yes | Yes | Yes |
| Integration suite type check, secure analyzer | `static-analysis` | No | Yes | Yes | Yes | Yes |
| All backends and the ACME client GUI build | `build` | Yes | Yes | Yes | Yes | Yes |
| `sdk/go` build | `nested-module-build` | Yes | Yes | Yes | Yes | Yes |
| `sdk/go` tests | `image` on a short run, `nested-module-test` on the others | When `sdk/go` or a build file changes | When `sdk/go` or a build file changes | Yes | Yes | Yes |
| Docker integration suites | `integration-images`, `integration` | No | Yes | Yes | Yes | Yes, in `ci.yml` and `nightly.yml` |
| Raft tag builds and tests | `build-raft` | No | Yes | Yes | Yes | Yes |
| HSM device node build, enclave provider tests with swtpm | `hsm-device` | No | Yes | Yes | Yes | Yes |
| Secret scan of the diff | `gitleaks` | Yes | Yes | Yes | No | No |
| `govulncheck` | `image` | When a `go.mod` or `go.sum` changes | When a `go.mod` or `go.sum` changes | No | No | Yes, in `scans.yml` |
| Soak | `soak` | No | No | No | No | Yes |
| Selection audit | `affected-audit` | No | No | No | No | Yes |
| `make security`, dependency check, Trivy | none; `scans.yml` and `nightly.yml` | No | No | No | No | Yes |

A pull request also skips the jobs its files cannot affect: a docs-only change
runs no unit test except the releasability test. A draft skips every job after
`lint`. These rules apply to pull requests alone. The
merge group runs its column in full for every change.

The 05:00 schedule skips its test jobs while a push run on `main` is in
progress, because that run tests the same branch.

## The short pull request run

A pull request run is short when the repository variable `CI_MERGE_QUEUE` is
`true` and the pull request does not have the label `ci:full`. Without the
merge queue nothing would run the left-out suites before the merge, so the run
is then not short.

`scripts/ci-affected.py` selects the packages the change touches, together with
the packages that import them. `make test-affected` runs their unit tests with
the tags and flags of the coverage shards. The run takes every unit package
when the change touches a build or CI file, or when the selection is empty or
cannot be read. It never reports success on an empty list.

Run the same tests on a workstation. The `pkcs11` tag needs a SoftHSM2 token at
slot 0:

```bash
make affected-pkgs AFFECTED_PKGS="./pkg/acme/..."   # print the packages
make test-affected AFFECTED_PKGS="./pkg/acme/..."   # run them
```

## Run the skipped suites on a pull request

1. Add the label `ci:full` to the pull request.
2. Push a commit, or close and reopen the pull request. The label alone does
   not start a run.

The new run has the jobs of the merge group. The integration jobs also need a
changed file that matches the integration paths.

To run one suite without the label, use its make target. See
[Testing: Engineering](engineering.md).

## Change what an event runs

`internal/buildgates/short_pr_gate_test.go` holds the job set of each event and
the list of jobs `CI Gate` accepts as skipped on a short run. A job that leaves
or joins the short run needs a change in its `if:` condition, in the
`queue_runs` list of `CI Gate`, in that test and in the table above.
