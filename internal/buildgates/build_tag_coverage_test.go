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
	"cmp"
	"fmt"
	"go/build"
	"go/build/constraint"
	"io"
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

// uncompiledFiles names every Go file no vet or lint pass compiles for a cause
// other than a tag of unlintedTags, with the reason (#3987).
var uncompiledFiles = map[string]string{}

// platformTags are set by the platform or the toolchain, not by a tag set.
var platformTags = []string{"linux", "darwin", "windows", "freebsd", "netbsd", "openbsd", "unix", "android", "ios", "js", "wasm", "amd64", "arm64", "arm", "386", "cgo", "race", "ignore"}

// sdkModule is the nested module of LINT_MODULES.
const sdkModule = "sdk/go"

// lintPass is one tag set and the package directories it covers, every
// package of its module when dirs is nil.
type lintPass struct {
	sdk  bool // the sdk/go module, else the root module
	tags []string
	dirs []string
}

func (p lintPass) covers(file string) bool {
	return strings.HasPrefix(file, sdkModule+"/") == p.sdk && (p.dirs == nil || slices.Contains(p.dirs, path.Dir(file)))
}

// compiles reports whether p compiles file, whose //go:build line is line. Of
// the tags no tag set holds, linux, unix, amd64, cgo, gc and the go1.N of the
// running toolchain are set, which is where CI vets and lints; every other
// platform, race, ignore and goexperiment.* are not.
func (p lintPass) compiles(file, line string) (bool, error) {
	ctx := build.Context{
		GOOS: "linux", GOARCH: "amd64", Compiler: "gc", CgoEnabled: true,
		BuildTags: p.tags, ReleaseTags: build.Default.ReleaseTags,
		OpenFile: func(string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(line + "\n\npackage p\n")), nil
		},
	}
	return ctx.MatchFile(path.Dir(file), path.Base(file))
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
	passes = append(passes, lintPass{sdk: true, tags: passes[0].tags})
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

// buildTagProblems reports each tag of files (path to //go:build line, "" for
// none) that no pass covering the file's package sets, each file no such pass
// compiles, less what exempt (by tag) and uncompiled (by file) explain, and
// each stale entry of the two.
func buildTagProblems(files map[string]string, passes []lintPass, exempt, uncompiled map[string]string) []string {
	var problems []string
	used := map[string]bool{}
	for file, reason := range uncompiled {
		if strings.TrimSpace(reason) == "" {
			problems = append(problems, fmt.Sprintf("%s: uncompiledFiles gives no reason", file))
		}
		if _, ok := files[file]; !ok {
			problems = append(problems, fmt.Sprintf("%s: in uncompiledFiles but no such file", file))
		}
	}
	for file, line := range files {
		need := map[string]bool{}
		if line != "" {
			x, err := constraint.Parse(line)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", file, err))
				continue
			}
			requiredTags(x, false, need)
		}
		skip := false
		for tag := range need {
			if _, ok := exempt[tag]; ok {
				used[tag], skip = true, true
			}
		}
		if skip {
			continue
		}
		_, listed := uncompiled[file]
		missing, compiled := false, false
		for tag := range need {
			if !slices.ContainsFunc(passes, func(p lintPass) bool { return slices.Contains(p.tags, tag) && p.covers(file) }) {
				missing = true
				if !listed {
					problems = append(problems, fmt.Sprintf("%s: no vet or lint tag set of its package has %q", file, tag))
				}
			}
		}
		for _, p := range passes {
			if !p.covers(file) {
				continue
			}
			ok, err := p.compiles(file, line)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", file, err))
				break
			}
			compiled = compiled || ok
		}
		switch {
		case listed && compiled && !missing:
			problems = append(problems, fmt.Sprintf("%s: a vet or lint pass compiles it, drop it from uncompiledFiles", file))
		case !listed && !compiled && !missing:
			problems = append(problems, fmt.Sprintf("%s: no vet or lint pass of its package compiles it (%s)", file, cmp.Or(line, "by its name")))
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

// goBuildLines returns the //go:build line, "" for none, of every Go file of
// the root and sdk/go modules outside test/integration, which vet-integration
// covers.
func goBuildLines(t *testing.T) map[string]string {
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
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil && rel != sdkModule {
				return filepath.SkipDir // a module LINT_MODULES does not hold
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		line, err := goBuildLine(p)
		files[rel] = line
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
	files := goBuildLines(t)
	tagged := map[bool]int{}
	for file, line := range files {
		if line != "" {
			tagged[strings.HasPrefix(file, sdkModule+"/")]++
		}
	}
	if tagged[false] < 50 || tagged[true] == 0 {
		t.Fatalf("found %d root and %d sdk/go files with a //go:build line, the walk is broken", tagged[false], tagged[true])
	}
	for _, p := range buildTagProblems(files, lintPasses(t), unlintedTags, uncompiledFiles) {
		t.Error(p)
	}
}

// TestSwtpmPassRuns holds the swtpm pass in the vet and lint recipes, in one
// LINT_PART: the tag set alone lints nothing.
func TestSwtpmPassRuns(t *testing.T) {
	for part, want := range map[string]bool{"": true, "1": false, "2": true} {
		for _, target := range []string{"vet", "lint"} {
			// make -n runs the actionlint recipe, which names $(MAKE): -o
			// keeps that prerequisite out.
			out, err := makeN("-o", "actionlint", target, "LINT_PART="+part, "GO_LINT_PKGS=", "GO_TEST_PKGS=")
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

// TestSwtpmLintPassFollowsTheScope runs make lint with a stub golangci-lint
// and holds the packages its swtpm pass gets: those of SWTPM_PKGS that the
// other root passes lint, whatever form names them.
func TestSwtpmLintPassFollowsTheScope(t *testing.T) {
	const (
		keybackend = "./pkg/fido2/authenticator/keybackend"
		tpm        = "./pkg/enclaveprovider/tpm"
		module     = "github.com/jeremyhahn/go-xkms"
	)
	for _, tt := range []struct {
		name, pkgs string
		scope      string // what the LINT_BASE scope script prints, "" for no LINT_BASE
		want       []string
	}{
		{"unset", "", "", []string{tpm, keybackend}},
		{"exact", keybackend, "", []string{keybackend}},
		{"pattern above", "./pkg/fido2/...", "", []string{keybackend}},
		{"no dot", "pkg/fido2/...", "", []string{keybackend}},
		{"import path pattern", module + "/pkg/enclaveprovider/...", "", []string{tpm}},
		{"wildcard inside", "./pkg/.../keybackend ./pkg/xkms", "", []string{keybackend}},
		{"every package", "./...", "", []string{tpm, keybackend}},
		{"package above, no pattern", "./pkg/fido2", "", nil},
		{"other package", "./pkg/xkms/...", "", nil},
		{"LINT_BASE over GO_LINT_PKGS", "./pkg/xkms", "pkg:pkg/fido2/authenticator/keybackend", []string{keybackend}},
		{"LINT_BASE without them", "./pkg/fido2/...", "pkg:pkg/xkms", nil},
		{"LINT_BASE ALL", "./pkg/fido2/...", "ALL", []string{keybackend}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lint, log := recordingStub(t, "golangci-lint")
			args := []string{"lint", "LINT_PART=2", "LINT_CI=", "GO_LINT_PKGS=" + tt.pkgs, "LINT_BASE=", "LINT_BASE_FILE=no-lint-base"}
			if tt.scope != "" {
				scope := filepath.Join(t.TempDir(), "scope")
				if err := os.WriteFile(scope, []byte("#!/bin/sh\necho '"+tt.scope+"'\n"), 0o700); err != nil {
					t.Fatal(err)
				}
				args = append(args, "LINT_BASE=HEAD", "LINT_SCOPE="+scope)
			}
			t.Setenv("PATH", filepath.Dir(lint)+string(os.PathListSeparator)+os.Getenv("PATH"))
			runGoTestPkgsMake(t, args...)
			var got []string
			for _, call := range nonEmptyLines(readCalls(t, log)) {
				if f := strings.Fields(call); slices.ContainsFunc(f, func(a string) bool { return strings.HasSuffix(a, ",integration,swtpm") }) {
					got = append(got, f[4:]...) // golangci-lint run --build-tags <tags> <package>...
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("the swtpm pass lints %q, want %q", got, tt.want)
			}
		})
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
	got := buildTagProblems(files, passes, map[string]string{"gui": "r", "gone": "r", "b": ""}, nil)
	want := []string{
		`b: in a vet or lint tag set, drop it from unlintedTags`,
		`b: unlintedTags gives no reason`,
		`gone: in unlintedTags but no file needs it`,
		`pkg/y/hw.go: no vet or lint tag set of its package has "hw"`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("problems = %q, want %q", got, want)
	}
	got = buildTagProblems(files, passes, map[string]string{"gui": "r"}, nil)
	if c := `pkg/y/other.go: no vet or lint tag set of its package has "c"`; !slices.Contains(got, c) {
		t.Errorf("problems = %q, want %q among them", got, c)
	}
}
