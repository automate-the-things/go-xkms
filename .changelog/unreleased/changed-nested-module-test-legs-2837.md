- **Nested Module Tests runs as six parallel legs.** The one
  `nested-module-test` job ran the sdk/go, web/desktop and xkey suites one
  after another for about 33 minutes; it is now a matrix with one leg each for
  sdk/go and web/desktop and four for xkey (core packages with `go vet -tags
  ble`, the CLI packages, the CLI and GUI services under `ble`, the remaining
  `pkg/` packages),
  so the job takes about as long as its slowest leg. Every command keeps its
  flags and each package runs in exactly one leg; the toolchain-image and
  native steps both run the leg's own shell from the matrix, so the two paths
  cannot drift. CI Gate still checks `needs.nested-module-test.result`, which
  is success only when every leg is, and the merge queue proof prefix
  `Nested Module Tests (` names every leg. `internal/buildgates` pins the legs
  against the single job's command list, and the go test `-timeout` check now
  reads matrix values too. (#2837)
