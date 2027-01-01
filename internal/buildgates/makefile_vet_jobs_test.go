package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// vetJobsPass is one go vet pass of `make vet`: the module directory it runs
// in, its -tags value ("" for none), the CGO_ENABLED it runs with and the
// packages it names.
type vetJobsPass struct {
	dir  string
	tags string
	cgo  string
	pkgs string
}

func (p vetJobsPass) String() string {
	return p.dir + "|CGO_ENABLED=" + p.cgo + "|" + p.tags + "|" + p.pkgs
}

// vetJobsCgo is the CGO_ENABLED runVet gives make. The module passes inherit
// it; the root module's backend and raft passes must set 1 themselves.
const vetJobsCgo = "0"

// trackPassSources opens the files make reads for these tests. go test keys its
// result cache on the files a test itself opens, not on those of a child
// process: without this a changed recipe could be answered with a cached pass.
func trackPassSources(t *testing.T) {
	t.Helper()
	for _, name := range []string{"Makefile", "scripts/run-passes.sh"} {
		if _, err := os.ReadFile(filepath.Join(repoRoot, name)); err != nil {
			t.Fatal(err)
		}
	}
}

// expectedVetPasses reads the pass list of LINT_PART=part from the Makefile's
// own variables: every LINT_MODULES module under LINT_TAGS_root, then the root
// module under LINT_TAGS_root_backends and LINT_TAGS_root_raft, each with
// VET_BUILD_TAGS added. Part 1 is the root module and its backends pass, part
// 2 the other modules and the raft pass.
func expectedVetPasses(t *testing.T, part string) []vetJobsPass {
	t.Helper()
	probe := `vet-jobs-probe: ; @printf '%s\n' "$(LINT_MODULES)"`
	for _, set := range []string{"LINT_TAGS_root", "LINT_TAGS_root_backends", "LINT_TAGS_root_raft"} {
		probe += ` "$(call go_tags,$(` + set + `)$(comma)$(VET_BUILD_TAGS))"`
	}
	cmd := exec.Command("make", "-s", "--no-print-directory", "--eval", probe, "vet-jobs-probe")
	cmd.Dir = repoRoot
	cmd.Env = lintJobsMakeEnv()
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("make vet-jobs-probe: %v\n%s%s", err, out, stderr.String())
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != 4 || slices.Contains(lines, "") {
		t.Fatalf("make vet-jobs-probe printed %q, want the modules and three tag sets", lines)
	}
	modules, root, backends, raft := strings.Fields(lines[0]), lines[1], lines[2], lines[3]
	if !slices.Contains(modules, ".") || len(modules) < 2 {
		t.Fatalf("LINT_MODULES is %v, want the root module and at least one other", modules)
	}
	var passes []vetJobsPass
	for _, m := range modules {
		if part == "" || (part == "1") == (m == ".") {
			passes = append(passes, vetJobsPass{m, root, vetJobsCgo, "./..."})
		}
	}
	if part != "2" {
		passes = append(passes, vetJobsPass{".", backends, "1", "./..."})
	}
	if part != "1" {
		passes = append(passes, vetJobsPass{".", raft, "1", "./..."})
	}
	return passes
}

// fakeGoVet puts a go on PATH that records the directory, CGO_ENABLED and
// arguments of each `go vet` in the returned log, and exits 1 when the
// arguments contain FAKE_VET_FAIL (never when that is empty). Every other
// call (the Makefile's go env and go list probes) goes to the real go.
func fakeGoVet(t *testing.T) (env []string, logPath string) {
	t.Helper()
	trackPassSources(t)
	realGo, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	if realGo, err = filepath.Abs(realGo); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	logPath = filepath.Join(t.TempDir(), "calls.log")
	script := `#!/bin/sh
[ "$1" = vet ] || exec "$FAKE_VET_REAL_GO" "$@"
printf '%s|%s|%s\n' "$PWD" "${CGO_ENABLED-unset}" "$*" >> "$FAKE_VET_LOG"
[ -z "$FAKE_BARRIER" ] || "$FAKE_BARRIER" || exit 1
[ -n "$FAKE_VET_FAIL" ] || exit 0
case "$*" in
*"$FAKE_VET_FAIL"*) echo "fake go vet: failing $*"; exit 1 ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_VET_REAL_GO=" + realGo,
		"FAKE_VET_LOG=" + logPath,
	}, logPath
}

// runVet runs `make vet` with the fake go and returns its output, the passes
// it ran in the order they started, and make's error. It runs without a
// LINT_BASE scope, whatever the clone's git directory holds.
func runVet(t *testing.T, jobs, part, failOn string, extraEnv ...string) (string, []vetJobsPass, error) {
	t.Helper()
	return runVetArgs(t, []string{"VET_JOBS=" + jobs, "LINT_PART=" + part, "LINT_BASE="}, failOn, extraEnv...)
}

// runVetArgs is runVet with make's variables given by the caller.
func runVetArgs(t *testing.T, args []string, failOn string, extraEnv ...string) (string, []vetJobsPass, error) {
	t.Helper()
	return runVetIn(t, repoRoot, args, failOn, extraEnv...)
}

// runVetIn is runVetArgs in the checkout at root.
func runVetIn(t *testing.T, root string, args []string, failOn string, extraEnv ...string) (string, []vetJobsPass, error) {
	t.Helper()
	env, logPath := fakeGoVet(t)
	env = append(env, "FAKE_VET_FAIL="+failOn, "CGO_ENABLED="+vetJobsCgo)
	cmd := exec.Command("make", append([]string{"vet", "LINT_BASE_FILE=vet-jobs-test-no-lint-base"}, args...)...)
	cmd.Dir = root
	cmd.Env = lintJobsMakeEnv(append(env, extraEnv...)...)
	out, runErr := cmd.CombinedOutput()
	data, err := os.ReadFile(logPath)
	if os.IsNotExist(err) {
		return string(out), nil, runErr // no go vet ran
	}
	if err != nil {
		t.Fatal(err)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	var passes []vetJobsPass
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		fields := strings.SplitN(line, "|", 3)
		if len(fields) != 3 {
			t.Fatalf("the fake go logged %q", line)
		}
		rel, err := filepath.Rel(absRoot, fields[0])
		if err != nil {
			t.Fatal(err)
		}
		// go vet keeps only the last -tags it is given, so a pass is exactly
		// one -tags and its packages.
		args := strings.Fields(fields[2])
		tags := ""
		if len(args) > 3 && args[1] == "-tags" {
			tags = args[2]
			args = slices.Delete(args, 1, 3)
		}
		if len(args) < 2 || slices.ContainsFunc(args[1:], func(a string) bool { return strings.HasPrefix(a, "-") }) {
			t.Errorf("make vet %v ran go %q, want go vet [-tags TAGS] PACKAGES", cmd.Args[2:], fields[2])
		}
		passes = append(passes, vetJobsPass{filepath.ToSlash(rel), tags, fields[1], strings.Join(args[1:], " ")})
	}
	return string(out), passes, runErr
}

func sortedVetPasses(ps []vetJobsPass) []string {
	keys := make([]string, 0, len(ps))
	for _, p := range ps {
		keys = append(keys, p.String())
	}
	slices.Sort(keys)
	return keys
}

// TestVetJobsRunsEveryPass: make vet runs every module with its tags, and the
// root module's backend and raft tag sets with cgo on, at VET_JOBS=1 (in that
// order) and 3; LINT_PART=1 and 2 run their halves, and the two together are
// the full run, each pass once.
func TestVetJobsRunsEveryPass(t *testing.T) {
	for _, jobs := range []string{"1", "3"} {
		ran := map[string][]vetJobsPass{}
		for _, part := range []string{"", "1", "2"} {
			want := expectedVetPasses(t, part)
			out, got, runErr := runVet(t, jobs, part, "")
			if runErr != nil {
				t.Fatalf("make vet VET_JOBS=%s LINT_PART=%s with every pass passing: %v\n%s", jobs, part, runErr, out)
			}
			if jobs == "1" && !slices.Equal(got, want) {
				t.Errorf("make vet VET_JOBS=1 LINT_PART=%s ran %v, want in this order %v", part, got, want)
			}
			if g, w := sortedVetPasses(got), sortedVetPasses(want); !slices.Equal(g, w) {
				t.Errorf("make vet VET_JOBS=%s LINT_PART=%s ran %q, want %q", jobs, part, g, w)
			}
			ran[part] = got
		}
		full := sortedVetPasses(ran[""])
		if n := len(slices.Compact(slices.Clone(full))); n != len(full) {
			t.Errorf("make vet VET_JOBS=%s runs a pass twice: %q", jobs, full)
		}
		parts := sortedVetPasses(slices.Concat(ran["1"], ran["2"]))
		if !slices.Equal(parts, full) {
			t.Errorf("make vet VET_JOBS=%s: LINT_PART=1 and 2 together ran %q, want the full run %q", jobs, parts, full)
		}
	}
}

// TestVetScope: with a LINT_BASE, make vet checks what lint-scope.sh prints:
// the root passes vet the scope's packages, a nested module runs only when it
// is in the scope, and ALL, or a script that fails, is every module (#2801).
func TestVetScope(t *testing.T) {
	full := expectedVetPasses(t, "")
	scoped := func(nested bool) (want []vetJobsPass) {
		for _, p := range full {
			if p.dir == "." {
				p.pkgs = "./internal/buildgates"
			} else if !nested {
				continue
			}
			want = append(want, p)
		}
		return want
	}
	for _, tc := range []struct {
		name, script string
		want         []vetJobsPass
	}{
		{"package", "echo pkg:internal/buildgates", scoped(false)},
		{"package and module", "echo pkg:internal/buildgates; echo module:sdk/go", scoped(true)},
		{"nothing", "exit 0", nil},
		{"ALL", "echo ALL", full},
		{"failure", "exit 1", full},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := filepath.Join(t.TempDir(), "scope")
			if err := os.WriteFile(script, []byte("#!/bin/sh\n"+tc.script+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			out, got, runErr := runVetArgs(t, []string{"VET_JOBS=3", "LINT_PART=", "LINT_BASE=HEAD", "LINT_SCOPE_SCRIPT=" + script}, "")
			if runErr != nil {
				t.Fatalf("make vet: %v\n%s", runErr, out)
			}
			if g, w := sortedVetPasses(got), sortedVetPasses(tc.want); !slices.Equal(g, w) {
				t.Errorf("make vet ran %q, want %q\n%s", g, w, out)
			}
		})
	}
}

// spacedCheckout returns a small checkout whose path holds a space: this
// repository's Makefile and scripts/ around a module with the packages pkg/one
// and pkg/two.
func spacedCheckout(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "check out")
	if err := os.CopyFS(filepath.Join(root, "scripts"), os.DirFS(filepath.Join(repoRoot, "scripts"))); err != nil {
		t.Fatal(err)
	}
	makefile, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"Makefile":       makefile,
		"go.mod":         []byte("module example.com/m\n\ngo 1.22\n"),
		"pkg/one/one.go": []byte("package one\n"),
		"pkg/two/two.go": []byte("package two\n"),
	}
	for name, body := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// writeScope writes a LINT_SCOPE_SCRIPT that prints entries, one per line.
func writeScope(t *testing.T, entries ...string) string {
	t.Helper()
	script := filepath.Join(t.TempDir(), "scope")
	body := "#!/bin/sh\nprintf '%s\\n' " + strings.Join(entries, " ") + "\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

// TestVetScopeInPathWithSpace: in a checkout whose path holds a space, a
// scoped make vet names each package of the scope as one argument (#2801).
func TestVetScopeInPathWithSpace(t *testing.T) {
	script := writeScope(t, "pkg:pkg/one", "pkg:pkg/two")
	out, got, runErr := runVetIn(t, spacedCheckout(t), []string{"VET_JOBS=1", "LINT_PART=", "LINT_BASE=HEAD", "LINT_SCOPE_SCRIPT=" + script}, "")
	if runErr != nil {
		t.Fatalf("make vet: %v\n%s", runErr, out)
	}
	if len(got) != 3 {
		t.Errorf("make vet ran %v, want the three root passes\n%s", got, out)
	}
	for _, p := range got {
		if p.dir != "." || p.pkgs != "./pkg/one ./pkg/two" {
			t.Errorf("make vet ran %v, want ./pkg/one ./pkg/two in the root module", p)
		}
	}
}

// TestVetJobsFailingPassFailsTarget: one failing pass (the raft tag set) fails
// make vet at VET_JOBS=1 and 3, every other pass still runs, and the output
// names the failed pass and no other.
func TestVetJobsFailingPassFailsTarget(t *testing.T) {
	want := expectedVetPasses(t, "")
	raft := want[len(want)-1].tags
	for _, jobs := range []string{"1", "3"} {
		out, got, runErr := runVet(t, jobs, "", "-tags "+raft+" ")
		if runErr == nil {
			t.Errorf("make vet VET_JOBS=%s passed with the raft pass failing:\n%s", jobs, out)
		}
		if g, w := sortedVetPasses(got), sortedVetPasses(want); !slices.Equal(g, w) {
			t.Errorf("make vet VET_JOBS=%s with one pass failing ran %q, want every pass %q", jobs, g, w)
		}
		if !strings.Contains(out, "failed: go vet (.) [tags: "+raft+"]") {
			t.Errorf("make vet VET_JOBS=%s does not name the failed raft pass:\n%s", jobs, out)
		}
		if n := strings.Count(out, "failed: go vet ("); n != 1 {
			t.Errorf("make vet VET_JOBS=%s names %d failed passes, want 1:\n%s", jobs, n, out)
		}
	}
}

// passBarrier writes the script the fake tools call as FAKE_BARRIER, and
// returns its environment and a function that reads the highest number of
// calls that were in flight at once.
//
// A call announces itself with a file, then waits until want calls have been
// in flight together. The first wait to reach its deadline ends every wait, so
// passes that never overlap fail the test and do not hang it. An open barrier
// holds each call up to a second more, or until one call too many arrives:
// without that a cap above want could go unseen.
func passBarrier(t *testing.T, want int) (env []string, highest func() int) {
	t.Helper()
	trackPassSources(t)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "in"), 0o755); err != nil {
		t.Fatal(err)
	}
	maxPath := filepath.Join(dir, "max")
	if err := os.WriteFile(maxPath, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
d=${FAKE_BARRIER_DIR:?}
want=${FAKE_BARRIER_WANT:?}
lock() {
	i=0
	until mkdir "$d/lock" 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -lt 3000 ] || { echo "fake barrier: lock is stuck" >&2; exit 1; }
		sleep 0.01
	done
}
lock
: > "$d/in/$$"
set -- "$d"/in/*
read -r max < "$d/max"
if [ "$#" -gt "$max" ]; then
	echo "$#" > "$d/max.new"
	mv "$d/max.new" "$d/max"
fi
rmdir "$d/lock"
i=0
while read -r max < "$d/max" && [ "$max" -lt "$want" ] && [ ! -e "$d/expired" ]; do
	i=$((i + 1))
	[ "$i" -lt 1200 ] || : > "$d/expired"
	sleep 0.05
done
i=0
while read -r max < "$d/max" && [ "$max" -eq "$want" ] && [ "$i" -lt 20 ]; do
	i=$((i + 1))
	sleep 0.05
done
lock
rm "$d/in/$$"
rmdir "$d/lock"
`
	path := filepath.Join(dir, "barrier")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{
		"FAKE_BARRIER=" + path,
		"FAKE_BARRIER_DIR=" + dir,
		"FAKE_BARRIER_WANT=" + strconv.Itoa(want),
	}, func() int {
		t.Helper()
		data, err := os.ReadFile(maxPath)
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
}

// TestLintAndVetPassesOverlapUpToJobs: the passes of make lint and make vet
// overlap, LINT_JOBS/VET_JOBS of them at once and never more; at one job no
// two overlap.
func TestLintAndVetPassesOverlapUpToJobs(t *testing.T) {
	targets := []struct {
		name string
		run  func(t *testing.T, jobs string, env []string) (string, int, error)
	}{
		{"lint", func(t *testing.T, jobs string, env []string) (string, int, error) {
			out, passes, _, err := runLint(t, jobs, "", env...)
			return out, len(passes), err
		}},
		{"vet", func(t *testing.T, jobs string, env []string) (string, int, error) {
			out, passes, err := runVet(t, jobs, "", "", env...)
			return out, len(passes), err
		}},
	}
	for _, target := range targets {
		for _, jobs := range []int{1, 2, 3} {
			t.Run(target.name+"/"+strconv.Itoa(jobs), func(t *testing.T) {
				env, highest := passBarrier(t, jobs)
				out, passes, err := target.run(t, strconv.Itoa(jobs), env)
				if err != nil {
					t.Fatalf("make %s with %d jobs: %v\n%s", target.name, jobs, err, out)
				}
				// With no more passes than jobs the cap would not show.
				if passes <= jobs {
					t.Fatalf("make %s ran %d passes, too few to show a cap of %d", target.name, passes, jobs)
				}
				if got := highest(); got != jobs {
					t.Errorf("make %s with %d jobs had %d passes in flight at most, want %d", target.name, jobs, got, jobs)
				}
			})
		}
	}
}
