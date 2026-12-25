// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package buildgates

import (
	"bufio"
	"fmt"
	"go/build/constraint"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// unlintedTags names every build tag no vet or lint tag set holds, with the
// reason (#3987).
var unlintedTags = map[string]string{
	"gui":                        "needs the webkit2gtk headers; the GUI job in ci.yml builds it and compiles its tests",
	"goexperiment.runtimesecret": "set by GOEXPERIMENT, not by -tags; the coverage job's extras part tests it",
}

// platformTags are set by the platform or the toolchain, not by a tag set.
var platformTags = []string{"linux", "darwin", "windows", "freebsd", "netbsd", "openbsd", "unix", "android", "ios", "js", "wasm", "amd64", "arm64", "arm", "386", "cgo", "race", "ignore"}

// lintPass is one tag set and the package directories it covers, every
// package when dirs is nil.
type lintPass struct {
	tags []string
	dirs []string
}

// lintPasses returns the root module's vet and lint passes, as make expands
// them. The last one, TAGGED_PKGS, is vet only.
func lintPasses(t *testing.T) []lintPass {
	t.Helper()
	const target = "print-lint-tag-sets"
	out := runGoTestPkgsMake(t, "--eval", target+`: ; @printf '%s\n' '$(call go_tags,$(LINT_TAGS_root))' '$(call go_tags,$(LINT_TAGS_root_backends))' '$(call go_tags,$(LINT_TAGS_root_raft))' '$(call go_tags,$(LINT_TAGS_root_swtpm))' '$(call go_tags,$(VET_TAGS_root_tagged))' '$(SWTPM_PKGS)' '$(TAGGED_PKGS)'`, target)
	lines := nonEmptyLines(out)
	if len(lines) != 7 {
		t.Fatalf("make printed %d lines, want 5 tag sets, SWTPM_PKGS and TAGGED_PKGS:\n%s", len(lines), out)
	}
	var passes []lintPass
	for _, l := range lines[:5] {
		passes = append(passes, lintPass{tags: strings.Split(l, ",")})
	}
	for i, pkgs := range lines[5:] {
		for _, p := range strings.Fields(pkgs) {
			passes[3+i].dirs = append(passes[3+i].dirs, path.Clean(p))
		}
	}
	return passes
}

// requiredTags adds to out the tags x needs set, those under a negation left out.
func requiredTags(x constraint.Expr, negated bool, out map[string]bool) {
	switch x := x.(type) {
	case *constraint.TagExpr:
		if !negated && !slices.Contains(platformTags, x.Tag) && !strings.HasPrefix(x.Tag, "go1.") {
			out[x.Tag] = true
		}
	case *constraint.NotExpr:
		requiredTags(x.X, !negated, out)
	case *constraint.AndExpr:
		requiredTags(x.X, negated, out)
		requiredTags(x.Y, negated, out)
	case *constraint.OrExpr:
		requiredTags(x.X, negated, out)
		requiredTags(x.Y, negated, out)
	}
}

// buildTagProblems reports each tag of files (path to //go:build line) that no
// pass covering the file's package sets and exempt does not explain, and each
// stale entry of exempt.
func buildTagProblems(files map[string]string, passes []lintPass, exempt map[string]string) []string {
	var problems []string
	used := map[string]bool{}
	for file, line := range files {
		x, err := constraint.Parse(line)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", file, err))
			continue
		}
		need := map[string]bool{}
		requiredTags(x, false, need)
		skip := false
		for tag := range need {
			if _, ok := exempt[tag]; ok {
				used[tag], skip = true, true
			}
		}
		if skip {
			continue
		}
		for tag := range need {
			if !slices.ContainsFunc(passes, func(p lintPass) bool {
				return slices.Contains(p.tags, tag) && (p.dirs == nil || slices.Contains(p.dirs, path.Dir(file)))
			}) {
				problems = append(problems, fmt.Sprintf("%s: no vet or lint tag set of its package has %q", file, tag))
			}
		}
	}
	for tag, reason := range exempt {
		if strings.TrimSpace(reason) == "" {
			problems = append(problems, fmt.Sprintf("%s: unlintedTags gives no reason", tag))
		}
		if !used[tag] {
			problems = append(problems, fmt.Sprintf("%s: in unlintedTags but no file needs it", tag))
		}
		if slices.ContainsFunc(passes, func(p lintPass) bool { return p.dirs == nil && slices.Contains(p.tags, tag) }) {
			problems = append(problems, fmt.Sprintf("%s: in a vet or lint tag set, drop it from unlintedTags", tag))
		}
	}
	slices.Sort(problems)
	return problems
}

// rootGoBuildLines returns the //go:build line of every root-module Go file
// outside test/integration, which vet-integration covers.
func rootGoBuildLines(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(repoRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			name := d.Name()
			if rel == "test/integration" || rel == "build" || name == "testdata" || name == "vendor" || name == "node_modules" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
				return filepath.SkipDir // a module of its own, linted whole
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		line, err := goBuildLine(p)
		if line != "" {
			files[rel] = line
		}
		return err
	})
	if err != nil {
		t.Fatalf("walk %s: %v", repoRoot, err)
	}
	return files
}

// goBuildLine returns the //go:build line above file's package clause, or "".
func goBuildLine(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		switch line := sc.Text(); {
		case constraint.IsGoBuild(line):
			return line, nil
		case strings.HasPrefix(line, "package "):
			return "", nil
		}
	}
	return "", sc.Err()
}

func TestEveryBuildTagIsVettedOrLinted(t *testing.T) {
	files := rootGoBuildLines(t)
	if len(files) < 50 {
		t.Fatalf("found %d files with a //go:build line, the walk is broken", len(files))
	}
	for _, p := range buildTagProblems(files, lintPasses(t), unlintedTags) {
		t.Error(p)
	}
}

// TestSwtpmPassRuns holds the swtpm pass in the vet and lint recipes, in one
// LINT_PART: the tag set alone lints nothing.
func TestSwtpmPassRuns(t *testing.T) {
	for part, want := range map[string]bool{"": true, "1": false, "2": true} {
		for _, target := range []string{"vet", "lint"} {
			out, err := makeN(target, "LINT_PART="+part, "GO_LINT_PKGS=", "GO_TEST_PKGS=")
			if err != nil {
				t.Fatalf("make -n %s LINT_PART=%s: %v\n%s", target, part, err, out)
			}
			got := strings.Contains(out, "integration,swtpm") && strings.Contains(out, "./pkg/fido2/authenticator/keybackend") && strings.Contains(out, "./pkg/enclaveprovider/tpm")
			if got != want {
				t.Errorf("make -n %s LINT_PART=%q runs the swtpm pass: %v, want %v", target, part, got, want)
			}
			if got := strings.Contains(out, "yubikey_hardware") && strings.Contains(out, "./pkg/pairingproto"); target == "vet" && got != want {
				t.Errorf("make -n vet LINT_PART=%q runs the TAGGED_PKGS pass: %v, want %v", part, got, want)
			}
		}
	}
}

func TestBuildTagProblems(t *testing.T) {
	passes := []lintPass{{tags: []string{"a", "b"}}, {tags: []string{"hw", "a"}, dirs: []string{"pkg/x"}}}
	files := map[string]string{
		"pkg/x/ok.go":    "//go:build linux && a && hw",
		"pkg/y/stub.go":  "//go:build !never",
		"pkg/y/hw.go":    "//go:build a && hw",
		"pkg/y/gui.go":   "//go:build gui && missing",
		"pkg/y/other.go": "//go:build a || (b && c)",
	}
	got := buildTagProblems(files, passes, map[string]string{"gui": "r", "gone": "r", "b": ""})
	want := []string{
		`b: in a vet or lint tag set, drop it from unlintedTags`,
		`b: unlintedTags gives no reason`,
		`gone: in unlintedTags but no file needs it`,
		`pkg/y/hw.go: no vet or lint tag set of its package has "hw"`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("problems = %q, want %q", got, want)
	}
	got = buildTagProblems(files, passes, map[string]string{"gui": "r"})
	if c := `pkg/y/other.go: no vet or lint tag set of its package has "c"`; !slices.Contains(got, c) {
		t.Errorf("problems = %q, want %q among them", got, c)
	}
}
