package buildgates

import (
	"bufio"
	"go/build/constraint"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// unitShardRun is one unit shard's build configuration: the tags its go test
// carries and the package patterns (./dir or ./dir/...) it tests.
type unitShardRun struct {
	name string
	tags []string
	pkgs []string
}

// covers reports whether the run tests the package in module-relative dir.
func (r unitShardRun) covers(dir string) bool {
	for _, p := range r.pkgs {
		p = strings.TrimPrefix(p, "./")
		if rest, ok := strings.CutSuffix(p, "/..."); ok {
			if dir == rest || strings.HasPrefix(dir, rest+"/") {
				return true
			}
		} else if dir == p {
			return true
		}
	}
	return false
}

// satisfies evaluates a build constraint under the run's tags on linux/amd64
// with cgo (the CI unit runner).
func (r unitShardRun) satisfies(expr constraint.Expr) bool {
	return expr.Eval(func(tag string) bool {
		switch tag {
		case "linux", "unix", "amd64", "cgo", "gc":
			return true
		}
		if strings.HasPrefix(tag, "go1.") {
			return true
		}
		return slices.Contains(r.tags, tag)
	})
}

// fileConstraint returns the //go:build constraint of a Go file, or nil.
func fileConstraint(t *testing.T, path string) constraint.Expr {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "package ") {
			return nil
		}
		if constraint.IsGoBuild(line) {
			expr, err := constraint.Parse(line)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			return expr
		}
	}
	return nil
}

// mainModuleTestFiles lists the root module's *_test.go files (module-relative),
// skipping nested modules, testdata, vendor, node_modules and hidden dirs.
func mainModuleTestFiles(t *testing.T) []string {
	t.Helper()
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != root {
				if strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" || name == "node_modules" {
					return filepath.SkipDir
				}
				if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), "_test.go") {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// unitShardRuns reads the unit shards' build configurations from the Makefile:
// the numbered shards (UNIT_TAGS, every package), nofrost (TEST_TAGS minus
// frost over test-nofrost's packages) and stubs (UNIT_STUB_TAGS over
// UNIT_STUB_PKGS).
func unitShardRuns(t *testing.T, mk string) []unitShardRun {
	t.Helper()
	testTags := makeVarWords(t, mk, "TEST_TAGS")
	unitTags := append(slices.Clone(testTags), strings.Fields("pkcs8 awskms gcpkms azurekv pkcs11 vault")...)
	if got := makeVarWords(t, mk, "UNIT_TAGS"); !slices.Equal(got, append([]string{"$(TEST_TAGS)"}, unitTags[len(testTags):]...)) {
		t.Fatalf("UNIT_TAGS = %v; update unitShardRuns to the new tag union", got)
	}
	m := regexp.MustCompile(`(?m)^test-nofrost:\n(?:\t.*\n)*?\t@\$\(GOTEST\) \$\(TEST_FLAGS_NOFROST\) (.*)$`).FindStringSubmatch(mk)
	if m == nil {
		t.Fatal("Makefile: test-nofrost has no $(GOTEST) $(TEST_FLAGS_NOFROST) line")
	}
	noFrost := slices.DeleteFunc(slices.Clone(testTags), func(s string) bool { return s == "frost" })
	return []unitShardRun{
		{name: "numbered", tags: unitTags, pkgs: []string{"./..."}},
		{name: "nofrost", tags: noFrost, pkgs: strings.Fields(m[1])},
		{name: "stubs", tags: makeVarWords(t, mk, "UNIT_STUB_TAGS"), pkgs: makeVarWords(t, mk, "UNIT_STUB_PKGS")},
	}
}

// TestUnitShardsRunNegatedTagTests pins the fail-closed tests: a root-module
// test file whose //go:build negates a UNIT_TAGS tag (the "not compiled in"
// refusal paths, e.g. platform_store_no_simulator_test.go or the pkcs11 stub
// tests) does not build under UNIT_TAGS, so some unit shard must build it
// under its own tags AND test its package. Files that need a tag no unit shard
// sets (integration, e2e, ...) are out of scope.
func TestUnitShardsRunNegatedTagTests(t *testing.T) {
	mk := readMakefile(t)
	if !slices.Contains(makeVarWords(t, mk, "UNIT_NAMED_SHARDS"), "stubs") {
		t.Errorf("UNIT_NAMED_SHARDS lacks the stubs shard (fail-closed negated-tag tests)")
	}
	runs := unitShardRuns(t, mk)
	unitTags := runs[0].tags
	untagged := unitShardRun{name: "untagged"}
	for _, f := range mainModuleTestFiles(t) {
		expr := fileConstraint(t, filepath.Join(repoRoot, f))
		if expr == nil || runs[0].satisfies(expr) || !untagged.satisfies(expr) {
			continue
		}
		negated := false
		for _, tag := range unitTags {
			if strings.Contains(expr.String(), "!"+tag) {
				negated = true
			}
		}
		if !negated {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(f))
		ok := false
		for _, r := range runs[1:] {
			if r.satisfies(expr) && r.covers(dir) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("%s (//go:build %s) runs in no unit shard: add ./%s to UNIT_STUB_PKGS", f, expr, dir)
		}
	}
}

// TestUnitCoverageGateRunsNoTests pins the coverage job to merging and
// reporting: every suite already ran in a unit shard, and a second run (the
// former coverage-threshold-report -> coverage-packages chain) outlived the
// job's timeout. `make -n` still expands recursive $(MAKE) calls, so a test
// run reached through one shows up here too.
func TestUnitCoverageGateRunsNoTests(t *testing.T) {
	// The recursive scope listing writes into the shard dir even under -n.
	covDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(covDir, "unit"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("make", "-n", "--no-print-directory", "COVERAGE_DIR="+covDir, "unit-coverage-gate")
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n unit-coverage-gate: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if regexp.MustCompile(`(^|[\s;&|(/])go test\s`).MatchString(line) {
			t.Errorf("unit-coverage-gate runs a test suite: %s", line)
		}
	}
}
