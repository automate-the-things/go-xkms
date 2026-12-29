package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// effectiveGoP returns the -p value go uses from GOFLAGS: the last one, or ""
// when there is none.
func effectiveGoP(goflags string) string {
	p := ""
	for _, flag := range strings.Fields(goflags) {
		if v, ok := strings.CutPrefix(flag, "-p="); ok {
			p = v
		}
	}
	return p
}

// TestCoverageParallelismFitsTheStage reads GOFLAGS as a recipe of the
// coverage targets sees it (#4424). Two package jobs are the suite's memory
// bound; a toolchain stage of one CPU, which sets GOMAXPROCS=1 and -p=1, must
// not be raised to two.
func TestCoverageParallelismFitsTheStage(t *testing.T) {
	trackPassSources(t)
	// The probe replaces the two recipes and keeps the Makefile's
	// target-specific variables, so no suite runs.
	probe := filepath.Join(t.TempDir(), "probe.mk")
	const recipes = "coverage coverage-unit-shard:\n\t@printf '%s|%s\\n' '$@' \"$$GOFLAGS\"\n"
	if err := os.WriteFile(probe, []byte(recipes), 0o600); err != nil {
		t.Fatal(err)
	}
	var base []string
	for _, kv := range lintJobsMakeEnv() {
		if name, _, _ := strings.Cut(kv, "="); name != "GOFLAGS" && name != "GOMAXPROCS" {
			base = append(base, kv)
		}
	}
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"a stage of one CPU", []string{"GOFLAGS=-p=1", "GOMAXPROCS=1"}, "1"},
		{"a stage of eight CPUs", []string{"GOFLAGS=-p=8", "GOMAXPROCS=8"}, "2"},
		{"no GOMAXPROCS", nil, "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command("make", "-s", "--no-print-directory", "-f", "Makefile", "-f", probe,
				"-o", "check-insecure-tls", "coverage", "coverage-unit-shard") // #nosec G204 -- fixed targets and a test file
			cmd.Dir = repoRoot
			cmd.Env = append(append([]string{}, base...), tc.env...)
			var stderr strings.Builder
			cmd.Stderr = &stderr // make warns that the probe replaces the recipes
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("make: %v\n%s%s", err, out, stderr.String())
			}
			got := map[string]string{}
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				target, goflags, _ := strings.Cut(line, "|")
				got[target] = goflags
			}
			for _, target := range []string{"coverage", "coverage-unit-shard"} {
				if p := effectiveGoP(got[target]); p != tc.want {
					t.Errorf("%s runs go with -p=%s (GOFLAGS %q), want -p=%s", target, p, got[target], tc.want)
				}
			}
		})
	}
}
