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
// in, its GOOS/GOARCH ("/" for the host's), the CGO_ENABLED it runs with, its
// -tags value ("" for none) and its packages or files, space-separated.
type vetJobsPass struct {
	dir      string
	platform string
	cgo      string
	tags     string
	targets  string
}

func (p vetJobsPass) String() string {
	return p.dir + "|" + p.platform + "|CGO_ENABLED=" + p.cgo + "|" + p.tags + "|" + p.targets
}

const (
	vetHostPlatform = "/"
	vetWholeModule  = "./..."
	// vetStubTags is the tag set of the passes over stub files and over other
	// platforms' files: the codecs and nothing that would turn a stub off.
	vetStubTags = "codec_cbor,codec_json,codec_msgpack"
)

// vetNarrowPass is a pass of make vet over named packages or files. All of it
// is written out here and not read from the Makefile, so that a pass dropped
// there, or one whose platform, tags or packages change, fails these tests.
type vetNarrowPass struct {
	part     string // the LINT_PART that runs it
	dir      string
	platform string
	cgo      string
	// added are the tags the pass has beyond LINT_TAGS_root and
	// VET_BUILD_TAGS; "" is a pass with vetStubTags alone.
	added   string
	targets []string
}

// vetNarrowPasses are the narrow passes in the order make vet lists them.
var vetNarrowPasses = []vetNarrowPass{
	{"1", "sdk/go", vetHostPlatform, "1", "pkcs8,tpm2,awskms,gcpkms,azurekv,pkcs11,vault,usb", []string{
		".", "./backend/pkcs11", "./client/ssh", "./pairingproto", "./softhsmtest",
	}},
	{"1", ".", "windows/amd64", "0", "", []string{
		"./pkg/enclaveprovider/confidentialvm", "./pkg/enclaveprovider/tpm", "./pkg/fido2",
		"./pkg/fido2/uhid", "./pkg/peercred", "./pkg/ssh/agent",
	}},
	{"1", ".", "windows/amd64", "0", "", []string{"cmd/xkmsctl/key_use_audit_lock_windows.go"}},
	{"1", ".", "windows/amd64", "0", "", []string{
		"pkg/acme/api/server/errors.go", "pkg/acme/api/server/interceptor_peercred.go",
		"pkg/acme/api/server/peercred_transport.go", "pkg/acme/api/server/peercred_unsupported.go",
	}},
	{"1", ".", "windows/amd64", "0", "", []string{"pkg/api/unix/sockdir.go", "pkg/api/unix/sockdir_other.go"}},
	{"1", ".", "windows/amd64", "0", "", []string{"pkg/attestation/truststore/os_stub.go"}},
	{"1", ".", "windows/amd64", "0", "", []string{"pkg/fido2/authenticator/drain_windows.go"}},
	{"1", ".", "windows/amd64", "0", "", []string{"pkg/localtpm/reference_signer_other.go"}},
	{"1", ".", "windows/amd64", "0", "", []string{"pkg/ssh/connect/owner_other.go"}},
	{"1", ".", "windows/amd64", "0", "", []string{"pkg/storage/file/lock_windows.go"}},
	{"1", ".", "windows/amd64", "0", "", []string{
		"pkg/tpm2/vtpm/errors.go", "pkg/tpm2/vtpm/generation.go", "pkg/tpm2/vtpm/instances.go",
		"pkg/tpm2/vtpm/instances_windows.go", "pkg/tpm2/vtpm/manager.go", "pkg/tpm2/vtpm/transport.go",
	}},
	{"1", ".", "darwin/amd64", "0", "", []string{"./pkg/peercred"}},
	{"1", ".", "darwin/amd64", "0", "", []string{
		"pkg/acme/api/server/errors.go", "pkg/acme/api/server/interceptor_peercred.go",
		"pkg/acme/api/server/peercred_transport.go", "pkg/acme/api/server/peercred_darwin.go",
	}},
	{"2", ".", vetHostPlatform, "1", "integration,swtpm", []string{
		"./pkg/enclaveprovider/tpm", "./pkg/fido2/authenticator/keybackend",
	}},
	{"2", ".", vetHostPlatform, "1", "integration,pkcs11,canary,confidentialvm_hardware,fido2,fips,grpc,noui,usb,wal_repro,yubikey_hardware", []string{
		"./cmd/xkmsctl", "./pkg/acme/api/grpc", "./pkg/acme/client", "./pkg/api/grpc", "./pkg/api/rest",
		"./pkg/api/rest/secureio", "./pkg/api/rest/ssh_handlers_test", "./pkg/backend/pkcs11",
		"./pkg/enclaveprovider/confidentialvm", "./pkg/fido2/authenticator/keybackend", "./pkg/pairingproto",
		"./pkg/pivcert/pkcs11", "./pkg/server", "./pkg/ssh/keys", "./pkg/testing/fipstest",
		"./pkg/trust/bootstrap", "./web",
	}},
	{"2", ".", vetHostPlatform, "1", "", []string{
		"./cmd/xkmsctl", "./pkg/api/grpc", "./pkg/api/mcp", "./pkg/api/rest", "./pkg/ca",
		"./pkg/keyprovider/frost", "./pkg/server", "./pkg/tpm2",
	}},
	{"2", "sdk/go", vetHostPlatform, "1", "", []string{"./tpm2"}},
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

// expectedVetPasses is the pass list of LINT_PART=part. The whole-module
// passes come from the Makefile's own variables: every LINT_MODULES module
// under LINT_TAGS_root, then the root module under LINT_TAGS_root_backends and
// LINT_TAGS_root_raft, each with VET_BUILD_TAGS added. Part 1 is the root
// module and its backends pass, part 2 the other modules and the raft pass.
// The part's vetNarrowPasses follow.
func expectedVetPasses(t *testing.T, part string) []vetJobsPass {
	t.Helper()
	probe := `vet-jobs-probe: ; @printf '%s\n' "$(LINT_MODULES)"`
	for _, set := range []string{"LINT_TAGS_root", "LINT_TAGS_root_backends", "LINT_TAGS_root_raft"} {
		probe += ` "$(call go_tags,$(` + set + `)$(comma)$(VET_BUILD_TAGS))"`
	}
	for _, n := range vetNarrowPasses {
		if n.added != "" {
			added := strings.ReplaceAll(n.added, ",", "$(comma)")
			probe += ` "$(call go_tags,$(LINT_TAGS_root)$(comma)` + added + `$(comma)$(VET_BUILD_TAGS))"`
		}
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
	wantLines := 4
	for _, n := range vetNarrowPasses {
		if n.added != "" {
			wantLines++
		}
	}
	if len(lines) != wantLines || slices.Contains(lines, "") {
		t.Fatalf("make vet-jobs-probe printed %q, want the modules and %d tag sets", lines, wantLines-1)
	}
	modules, root, backends, raft := strings.Fields(lines[0]), lines[1], lines[2], lines[3]
	narrowTags := lines[4:]
	if !slices.Contains(modules, ".") || len(modules) < 2 {
		t.Fatalf("LINT_MODULES is %v, want the root module and at least one other", modules)
	}
	var passes []vetJobsPass
	for _, m := range modules {
		if part == "" || (part == "1") == (m == ".") {
			passes = append(passes, vetJobsPass{m, vetHostPlatform, vetJobsCgo, root, vetWholeModule})
		}
	}
	if part != "2" {
		passes = append(passes, vetJobsPass{".", vetHostPlatform, "1", backends, vetWholeModule})
	}
	if part != "1" {
		passes = append(passes, vetJobsPass{".", vetHostPlatform, "1", raft, vetWholeModule})
	}
	for _, n := range vetNarrowPasses {
		tags := vetStubTags
		if n.added != "" {
			tags, narrowTags = narrowTags[0], narrowTags[1:]
		}
		if part == "" || part == n.part {
			passes = append(passes, vetJobsPass{n.dir, n.platform, n.cgo, tags, strings.Join(n.targets, " ")})
		}
	}
	return passes
}

// parseVetArgs reads the arguments of one go call of make vet. It is go vet
// [-tags TAGS] ./... over a whole module, or go vet -tags TAGS over package
// directories or over .go files; ok is false for every other shape. go vet
// keeps only the last -tags it is given, so a second one is no known shape.
func parseVetArgs(args []string) (tags, targets string, ok bool) {
	if len(args) == 0 || args[0] != "vet" {
		return "", "", false
	}
	args = args[1:]
	if len(args) > 1 && args[0] == "-tags" {
		tags, args = args[1], args[2:]
	}
	targets = strings.Join(args, " ")
	if targets == vetWholeModule {
		return tags, targets, true
	}
	if tags == "" || len(args) == 0 {
		return tags, targets, false
	}
	files := 0
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "-"), strings.Contains(a, "..."):
			return tags, targets, false
		case strings.HasSuffix(a, ".go"):
			files++
		case a != "." && !strings.HasPrefix(a, "./"):
			return tags, targets, false
		}
	}
	return tags, targets, files == 0 || files == len(args)
}

func TestParseVetArgs(t *testing.T) {
	for args, want := range map[string]bool{
		"vet ./...":                     true,
		"vet -tags a,b ./...":           true,
		"vet -tags a . ./x":             true,
		"vet -tags a x/y.go x/z.go":     true,
		"vet":                           false,
		"vet -tags a":                   false,
		"vet ./x":                       false,
		"vet -tags a -tags b ./...":     false,
		"vet -tags a ./x -tags b":       false,
		"vet -tags a -vettool=v ./x":    false,
		"vet -tags a ./x/...":           false,
		"vet -tags a ./... ./x":         false,
		"vet -tags a ./x y/z.go":        false,
		"vet -tags a example.com/mod/x": false,
		"build -tags a ./...":           false,
	} {
		if _, _, ok := parseVetArgs(strings.Fields(args)); ok != want {
			t.Errorf("parseVetArgs(go %s) ok = %v, want %v", args, ok, want)
		}
	}
}

// fakeGoVet puts a go on PATH that records the directory, GOOS/GOARCH,
// CGO_ENABLED and arguments of each `go vet` in the returned log, and exits 1 when the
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
printf '%s|%s|%s|%s\n' "$PWD" "$GOOS/$GOARCH" "${CGO_ENABLED-unset}" "$*" >> "$FAKE_VET_LOG"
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
// it ran in the order they started, and make's error.
func runVet(t *testing.T, jobs, part, failOn string, extraEnv ...string) (string, []vetJobsPass, error) {
	t.Helper()
	env, logPath := fakeGoVet(t)
	// An empty GOOS or GOARCH is the host's to go, and shows here as a pass
	// that sets none.
	env = append(env, "FAKE_VET_FAIL="+failOn, "CGO_ENABLED="+vetJobsCgo, "GOOS=", "GOARCH=")
	cmd := exec.Command("make", "vet", "VET_JOBS="+jobs, "LINT_PART="+part)
	cmd.Dir = repoRoot
	cmd.Env = lintJobsMakeEnv(append(env, extraEnv...)...)
	out, runErr := cmd.CombinedOutput()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("make vet VET_JOBS=%s LINT_PART=%s ran no go vet: %v\n%s", jobs, part, err, out)
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	var passes []vetJobsPass
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		fields := strings.SplitN(line, "|", 4)
		if len(fields) != 4 {
			t.Fatalf("the fake go logged %q", line)
		}
		rel, err := filepath.Rel(absRoot, fields[0])
		if err != nil {
			t.Fatal(err)
		}
		tags, targets, ok := parseVetArgs(strings.Fields(fields[3]))
		if !ok {
			t.Errorf("make vet VET_JOBS=%s LINT_PART=%s ran go %q, want go vet [-tags TAGS] ./... or go vet -tags TAGS over packages or over files", jobs, part, fields[3])
		}
		passes = append(passes, vetJobsPass{filepath.ToSlash(rel), fields[1], fields[2], tags, targets})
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

// TestVetJobsRunsEveryPass: make vet runs every module with its tags, the root
// module's backend and raft tag sets with cgo on, and every vetNarrowPasses
// pass on its platform, at VET_JOBS=1 (in that order) and 3; LINT_PART=1 and 2 run their halves, and the two together are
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

// TestVetJobsFailingPassFailsTarget: one failing pass (the raft tag set) fails
// make vet at VET_JOBS=1 and 3, every other pass still runs, and the output
// names the failed pass and no other.
func TestVetJobsFailingPassFailsTarget(t *testing.T) {
	want := expectedVetPasses(t, "")
	raft := want[len(want)-len(vetNarrowPasses)-1].tags // the last whole-module pass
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
