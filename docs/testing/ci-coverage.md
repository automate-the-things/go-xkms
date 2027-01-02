# CI coverage: which event runs which suite

> **Status: REFERENCE** · Feature: `testing` · Repo: `go-xkms` · Last verified: 2026-12-27
> Scope: the test jobs of `.github/workflows/ci.yml` by event, with the suites that `nightly.yml` and `scans.yml` add.

A pull request gets a short answer. The merge queue runs every job and every
test, once, on the commit that lands on `main`, with one exception:
`pkcs11-optee`. `CI Gate` is the required check of both events. The merge queue
skips no other job because a pull request run passed it.

## Suites by event

"Yes" means that the event runs the whole suite. The last column covers the
05:00 UTC schedule of `ci.yml` and the 04:25 UTC schedule of `nightly.yml`.

| Suite | Job in `ci.yml` | Short pull request | Pull request with `ci:full` | Merge group | Push to `main` | Nightly |
|---|---|---|---|---|---|---|
| Changed files, architecture gates, workflow self-tests | `preflight` | Yes | Yes | Yes | Yes | Yes |
| Workflow self-tests that need PyYAML | `template-harness` | Yes | Yes | Yes | Yes | Yes |
| Format (`make fmt-check`) | `lint` on a short run, `lint-gates` on the others | Yes | Yes | Yes | Yes | Yes |
| `make lint`, `make vet`, script tests | `lint` | Yes; lint and vet take the packages in scope of the change | Yes; lint and vet take the packages in scope of the change | Yes | Yes | Yes |
| `make build`, build tag check | `image` | Yes, unless only docs or `sdk/ts` change | Yes, unless only docs or `sdk/ts` change | Yes | Yes | Yes |
| Unit tests of the touched packages (`make test-affected`) | `image` | Yes | No; `coverage` has them | No; `coverage` has them | No; `coverage` has them | No; `coverage` has them |
| Every unit test with `-race`, in shards, with the extra tag lanes and backend stubs | `coverage` | No | Yes | Yes | Yes | Yes |
| Coverage threshold | `coverage-total` | No | Yes | Yes | Yes | Yes |
| `make lint-gates`, with the `internal/buildgates` tests | `lint-gates` | No | Yes | Yes | Yes | Yes |
| Integration suite type check, secure analyzer | `static-analysis` | No | Yes | Yes | Yes | Yes |
| All backends and the ACME client GUI build | `build` | Yes | Yes | Yes | Yes | Yes |
| `sdk/go` build | `nested-module-build` | Yes | Yes | Yes | Yes | Yes |
| `sdk/go` tests | `image` on a short run, `nested-module-test` on the others | When `sdk/go`, a package it imports, or a build file changes | When `sdk/go` or a build file changes | Yes | Yes | Yes |
| `sdk/ts` and ACME admin GUI tests (`make test-web`) | `image` on a short run, `coverage` on the others | When `sdk/ts` changes | Yes | Yes | Yes | Yes |
| Docker integration suites | `integration-images`, `integration` | No | Yes | Yes | Yes | Yes, in `ci.yml` and `nightly.yml` |
| Raft tag builds and tests | `build-raft` | No | Yes | Yes | Yes | Yes |
| HSM device node build, enclave provider tests with swtpm, PKCS#11 loader layout tests | `hsm-device` | No | Yes | Yes | Yes | Yes |
| PKCS#11 backend on OP-TEE's token, on an emulated machine | `pkcs11-optee` | When its files change | When its files change | No | Yes | Yes |
| Secret scan of the diff | `gitleaks` | Yes | Yes | Yes | No | No |
| `govulncheck` | `image` | When a `go.mod` or `go.sum` changes | When a `go.mod` or `go.sum` changes | No | No | Yes, in `scans.yml` |
| Soak | `soak` | No | No | No | No | Yes |
| Selection audit | `affected-audit` | No | No | No | No | Yes |
| `make security`, dependency check, Trivy | none; `scans.yml` and `nightly.yml` | No | No | No | No | Yes |

A pull request also skips the jobs its files cannot affect:

- A docs-only change runs no unit test and no build.
- A change to `sdk/ts` alone runs the `sdk/ts` tests and no Go test.
- A change to the ACME admin GUI (`pkg/acme/web`) without one in `sdk/ts` does
  not run the GUI tests of `make test-web` on a short run. The `coverage` job
  of the merge group runs them.
- A draft runs `preflight` alone. Without the merge queue, `CI Gate` also runs
  and fails, so that a draft cannot merge.

These rules apply to pull requests alone. The merge group runs its column in
full for every change.

`pkcs11-optee` boots an emulated machine from a large image. It runs on a pull
request that changes one of its files, short or not, and again on the push to
`main`. A merge group does not run it. The
[plan of the job](../plans/4147.md) gives the reason.
`scripts/pkcs11-optee-selected.sh` lists the files that select it.

The "Push to `main`" column is for a push that changes code. A push to `main`
that changes only documentation starts no build job and no test job. It runs
`preflight`, `lint` without its toolchain steps, and `CI Gate`. The merge group
ran its column on that commit before the push. When the difference from the
previous `main` commit is empty or cannot be read, the push runs its whole
column.

The 05:00 schedule skips its test jobs while a push run on `main` is in
progress, because that run tests the same branch.

## The short pull request run

A pull request run is short when the repository variable `CI_MERGE_QUEUE` is
`true` and the pull request does not have the label `ci:full`. Without the
merge queue nothing would run the left-out suites before the merge, so the run
is then not short.

`scripts/ci-affected.py` selects the packages the change touches, together with
every package that imports them, directly or through other packages.
`scripts/ci-affected-golist.py` gives it the import graph:

- The graph has the root module and `sdk/go`, so it follows an import from one
  module into the other.
- The graph joins two listings: one without build tags and one with the tags of
  the coverage shards (`make print-coverage-unit-tags`). An importer behind a
  tag such as `frost` or `pkcs11` is in the selection.

`make test-affected` runs the unit tests of the selected root packages with the
tags and flags of the coverage shards. `make test-sdk-go` runs when the
selection has a package of `sdk/go`. The run takes every unit package when the
change touches a build or CI file, when the selection is empty, or when a
listing fails. It never reports success on an empty list.

A short run compiles the tests with the coverage tags alone. A test file that
compiles only without one of them (`!frost`, `!pkcs11`, `!tpm_simulator`), and a
test that needs the tag `noui`, does not run there. The `coverage` job of the
merge group runs these tests.

Run the same tests on a workstation. The `pkcs11` tag needs a SoftHSM2 token at
slot 0:

```bash
make affected-pkgs AFFECTED_PKGS="./pkg/acme/..."   # print the packages
make test-affected AFFECTED_PKGS="./pkg/acme/..."   # run them
```

## The nightly selection audit

The job `affected-audit` looks for a failure that a short run should have found.
`scripts/ci-selection-audit.py` reads two sets of failed packages:

- the packages that failed in a merge group in the last 24 hours, compared with
  the selections of the pull requests in that group;
- the packages that failed in the same nightly run, compared with the selections
  of the pull requests merged in the last 24 hours.

It reads the failures from the `coverage` job, and those of `sdk/go` from the
`nested-module-test` job. The nightly audit waits for both jobs.

Each part of the `coverage` matrix is a job of its own: four shards, the
packages outside the shards, the core profile build, the backend stubs in four
shards, the tag lanes, and the extras. The audit reads all of them by the start
of the name they share.

The `image` job of each pull request run records its selection. A run that
tested every package covers every failure, and so does a run with an empty
selection, which tests every package. A docs-only run covers none. A failure in
`sdk/go` is covered when the pull request run ran the `sdk/go` suite.

A pull request can get a new commit after its group failed. The audit therefore
uses the newest run of the pull request's branch whose `CI Gate` job passed
before the group was created.

The audit opens one issue, or adds a comment to it, for the packages that no
selection had. Such a package is a gap in the selection or a flaky test.

When the audit cannot read the selection of a pull request, it reports that pull
request as incomplete and the job fails. It lists the failed packages that this
pull request leaves open as undecided, and still reports the other misses. The
audit also fails when it cannot read a full run, and when a full run has no job
with the expected name. It does not cover the integration suites, the raft
builds and the lint gates.

## Run the skipped suites on a pull request

1. Add the label `ci:full` to the pull request.
2. Push a commit, or close and reopen the pull request. The label alone does
   not start a run.

The new run has the jobs of the merge group. The integration jobs also need a
changed file that matches the integration paths. `pkcs11-optee` also runs when
one of its files changes.

To run one suite without the label, use its make target. See
[Testing: Engineering](engineering.md).

## Change what an event runs

`internal/buildgates/short_pr_gate_test.go` holds the job set of each event and
the list of jobs `CI Gate` accepts as skipped on a short run. A job that leaves
or joins the short run needs a change in its `if:` condition, in the
`queue_runs` list of `CI Gate`, in that test and in the table above. The same
test holds the parts of the `coverage` matrix and the make targets each part
runs. `internal/buildgates/selection_audit_test.go` holds the job names that the
audit looks for. A part of the `coverage` matrix that is added, split or renamed
also needs its job name in `.github/workflows/testdata/ci-selection-audit.json`,
the recorded answers the audit is tested on.
