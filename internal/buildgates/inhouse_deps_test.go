package buildgates

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// inhouseFloors are the lowest in-house module tags any go.mod of this
// repository may require (#2312), either as a require or as the target
// version of a replace.
var inhouseFloors = map[string]string{
	"github.com/jeremyhahn/go-qrdb":        "v0.58.5-alpha", // #2312: GO-2026-6911 unreachable (ruling 1047)
	"github.com/jeremyhahn/go-qrdb/sdk/go": "v0.58.5-alpha", // #2312: same tag as go-qrdb
	"github.com/jeremyhahn/go-enclave":     "v0.12.0-alpha", // #2312
	"github.com/jeremyhahn/go-codec":       "v1.5.1-alpha",  // #2312
	"github.com/jeremyhahn/go-truststrap":  "v0.7.1-alpha",  // #2312
}

// inhouseModFiles are the go.mod files of every module in this repository.
var inhouseModFiles = []string{
	"go.mod",
	"sdk/go/go.mod",
}

var replaceDate = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}\b`)

func parseModFile(t *testing.T, rel string) *modfile.File {
	t.Helper()
	path := filepath.Join(repoRoot, rel)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	f, err := modfile.Parse(path, data, nil)
	if err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	return f
}

// TestInhouseDepsAtFloors fails when an in-house module is required below
// its floor or at a pseudo-version, whether by a require or by the
// version a replace resolves to.
func TestInhouseDepsAtFloors(t *testing.T) {
	for _, rel := range inhouseModFiles {
		for _, problem := range inhouseFloorProblems(rel, parseModFile(t, rel)) {
			t.Error(problem)
		}
	}
}

// TestNoGoEnclaveReplace fails when a go.mod replaces go-enclave, or a
// module under its path, with anything but a local ../ or ./ path (#2600).
func TestNoGoEnclaveReplace(t *testing.T) {
	for _, rel := range inhouseModFiles {
		for _, problem := range goEnclaveReplaceProblems(rel, parseModFile(t, rel)) {
			t.Error(problem)
		}
	}
}

const goEnclaveModule = "github.com/jeremyhahn/go-enclave"

// isLocalReplace reports whether a replace points at a directory relative
// to the go.mod (a checkout next to this repository), not a module version.
func isLocalReplace(r *modfile.Replace) bool {
	return strings.HasPrefix(r.New.Path, "./") || strings.HasPrefix(r.New.Path, "../")
}

// checkFloorVersion returns why version, the effective version of an
// in-house module, breaks its floor, or "" when it holds.
func checkFloorVersion(version, floor string) string {
	switch {
	case version == "":
		return "is not a tagged version"
	case module.IsPseudoVersion(version):
		return "is a pseudo-version; require a tag"
	case !semver.IsValid(version):
		return "is not a valid semantic version"
	case semver.Compare(version, floor) < 0:
		return "is below the floor " + floor + " (#2312)"
	}
	return ""
}

// inhouseFloorProblems lists every require and every non-local replace in f
// that puts an in-house module below its floor in inhouseFloors. A replace
// is judged by the version it resolves to (New.Version), since that is the
// version the build uses (#2600).
func inhouseFloorProblems(rel string, f *modfile.File) []string {
	var problems []string
	for _, r := range f.Require {
		floor, ok := inhouseFloors[r.Mod.Path]
		if !ok {
			continue
		}
		if why := checkFloorVersion(r.Mod.Version, floor); why != "" {
			problems = append(problems, fmt.Sprintf("%s: require %s %s %s", rel, r.Mod.Path, r.Mod.Version, why))
		}
	}
	for _, r := range f.Replace {
		floor, ok := inhouseFloors[r.Old.Path]
		if !ok {
			floor, ok = inhouseFloors[r.New.Path]
		}
		if !ok || isLocalReplace(r) {
			continue
		}
		if why := checkFloorVersion(r.New.Version, floor); why != "" {
			problems = append(problems, fmt.Sprintf("%s: replace %s => %s %s: the effective version %s",
				rel, r.Old.Path, r.New.Path, r.New.Version, why))
		}
	}
	return problems
}

// goEnclaveReplaceProblems lists every replace in f of go-enclave, or of a
// module under its path, to a target that is not a local directory.
func goEnclaveReplaceProblems(rel string, f *modfile.File) []string {
	var problems []string
	for _, r := range f.Replace {
		if r.Old.Path != goEnclaveModule && !strings.HasPrefix(r.Old.Path, goEnclaveModule+"/") {
			continue
		}
		if isLocalReplace(r) {
			continue
		}
		problems = append(problems, fmt.Sprintf("%s: replace %s => %s %s: go-enclave may not be replaced except by a local ../ path (#2600)",
			rel, r.Old.Path, r.New.Path, r.New.Version))
	}
	return problems
}

const (
	goTPMModule = "github.com/google/go-tpm"
	goTPMFork   = "github.com/jeremyhahn/go-tpm"
)

// TestGoTPMForkPinned fails when a module that requires go-tpm does not
// replace it with the fork that encrypts session parameters under
// GODEBUG=fips140=only, or when two modules pin different versions of it. A
// replace applies only in the main module, so each go.mod carries its own
// (docs/SPEC.md, row tpm2; #2875).
func TestGoTPMForkPinned(t *testing.T) {
	files := make(map[string]*modfile.File, len(inhouseModFiles))
	for _, rel := range inhouseModFiles {
		files[rel] = parseModFile(t, rel)
	}
	for _, problem := range goTPMForkProblems(inhouseModFiles, files) {
		t.Error(problem)
	}
}

// goTPMForkProblems lists every file, in the order of rels, that requires
// go-tpm without replacing every version of it with goTPMFork at the version
// the first such file pins, and every other replace of go-tpm in those files:
// Go prefers a replace of one version to the replace of every version. It
// compares the files with each other; it does not know which version is right.
func goTPMForkProblems(rels []string, files map[string]*modfile.File) []string {
	var problems []string
	pinned, pinnedIn := "", ""
	for _, rel := range rels {
		f := files[rel]
		required := false
		for _, r := range f.Require {
			required = required || r.Mod.Path == goTPMModule
		}
		if !required {
			continue
		}
		version := ""
		for _, r := range f.Replace {
			switch {
			case r.Old.Path != goTPMModule:
			case r.Old.Version == "" && r.New.Path == goTPMFork:
				version = r.New.Version
			default:
				problems = append(problems, fmt.Sprintf("%s: replace %s %s => %s %s: only a replace of every version by %s is allowed",
					rel, r.Old.Path, r.Old.Version, r.New.Path, r.New.Version, goTPMFork))
			}
		}
		switch {
		case version == "":
			problems = append(problems, fmt.Sprintf("%s: requires %s without a replace of every version by %s", rel, goTPMModule, goTPMFork))
		case pinned == "":
			pinned, pinnedIn = version, rel
		case version != pinned:
			problems = append(problems, fmt.Sprintf("%s: replaces %s with %s %s, but %s pins %s", rel, goTPMModule, goTPMFork, version, pinnedIn, pinned))
		}
	}
	return problems
}

// TestInhouseReplacesDated fails when a replace of a github.com/jeremyhahn/
// module to a non-local target has no comment carrying a date and a reason.
func TestInhouseReplacesDated(t *testing.T) {
	for _, rel := range inhouseModFiles {
		f := parseModFile(t, rel)
		for _, r := range f.Replace {
			if !strings.HasPrefix(r.Old.Path, "github.com/jeremyhahn/") {
				continue
			}
			if isLocalReplace(r) {
				continue
			}
			if !hasDatedReason(r.Syntax) {
				t.Errorf("%s: replace %s => %s %s has no comment with a date (YYYY-MM-DD) and a reason",
					rel, r.Old.Path, r.New.Path, r.New.Version)
			}
		}
	}
}

// hasDatedReason reports whether a comment on the replace line, or the
// comment lines directly above it, carries a date and some reason text.
func hasDatedReason(line *modfile.Line) bool {
	if line == nil {
		return false
	}
	var comments []modfile.Comment
	comments = append(comments, line.Before...)
	comments = append(comments, line.Suffix...)
	for _, c := range comments {
		text := strings.TrimSpace(strings.TrimPrefix(c.Token, "//"))
		if !replaceDate.MatchString(text) {
			continue
		}
		if strings.TrimSpace(replaceDate.ReplaceAllString(text, "")) != "" {
			return true
		}
	}
	return false
}
