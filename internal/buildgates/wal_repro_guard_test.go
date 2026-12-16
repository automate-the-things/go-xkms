package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	walReproTarget  = regexp.MustCompile(`(?m)^test-wal-repro:`)
	walReproBuild   = regexp.MustCompile(`(?m)^//go:build .*\bwal_repro\b`)
	walReproFunc    = regexp.MustCompile(`(?m)^func TestWALReboot_(\w+)\(`)
	walReproGuard   = regexp.MustCompile(`(?m)^func TestWALRebootDefect_(\w+)\(`)
	anyBuildComment = regexp.MustCompile(`(?m)^//go:build `)
)

// TestWALReproductionsHaveDefaultTagGuards keeps the encfs WAL failure
// reproductions inside a required check. The reproductions carry the
// wal_repro tag and run only in `make test-wal-repro`, which no required CI
// job runs; so every TestWALReboot_<Name> reproduction must have a
// TestWALRebootDefect_<Name> guard in a pkg/server test file with no build
// constraint, which `make test-server` runs on every PR.
func TestWALReproductionsHaveDefaultTagGuards(t *testing.T) {
	if !walReproTarget.MatchString(readMakefile(t)) {
		return
	}
	files, err := filepath.Glob(filepath.Join(repoRoot, "pkg", "server", "*_test.go"))
	if err != nil {
		t.Fatalf("glob pkg/server tests: %v", err)
	}
	repros := map[string]string{}
	guards := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		src := string(data)
		switch {
		case walReproBuild.MatchString(src):
			for _, m := range walReproFunc.FindAllStringSubmatch(src, -1) {
				repros[m[1]] = filepath.Base(f)
			}
		case !anyBuildComment.MatchString(src):
			for _, m := range walReproGuard.FindAllStringSubmatch(src, -1) {
				guards[m[1]] = true
			}
		}
	}
	if len(repros) == 0 {
		t.Fatal("Makefile defines test-wal-repro but no pkg/server file tagged wal_repro declares a TestWALReboot_ reproduction")
	}
	var missing []string
	for name, file := range repros {
		if !guards[name] {
			missing = append(missing, "TestWALRebootDefect_"+name+" (for "+file+")")
		}
	}
	if len(missing) > 0 {
		t.Fatalf("wal_repro reproductions run in no required check; add a default-tag guard in pkg/server: %s",
			strings.Join(missing, ", "))
	}
}
