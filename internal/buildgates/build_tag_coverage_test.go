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
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// unlintedTag explains a build tag no vet or lint tag set holds.
type unlintedTag struct {
	reason string
	jobs   []tagJob // the go test commands of the job that covers the tag
}

// tagJob is one go test command: its tag set and the packages it names, as it
// names them.
type tagJob struct{ tags, packages []string }

// passes returns what j compiles: the packages it names, and no others of
// their module.
func (j tagJob) passes() []lintPass {
	root, sdk := lintPass{tags: j.tags, dirs: []string{}}, lintPass{sdk: true, tags: j.tags, dirs: []string{}}
	for _, pkg := range j.packages {
		name := path.Clean(strings.TrimPrefix(pkg, "github.com/jeremyhahn/go-xkms/"))
		p := &root
		if name == sdkModule || strings.HasPrefix(name, sdkModule+"/") {
			p = &sdk
		}
		if tree, ok := strings.CutSuffix(name, "/..."); ok {
			p.trees = append(p.trees, tree)
		} else {
			p.dirs = append(p.dirs, name)
		}
	}
	return []lintPass{root, sdk}
}

// unlintedTags names every build tag no vet or lint tag set holds, with the
// reason (#3987).
var unlintedTags = map[string]unlintedTag{
	"gui": {
		"needs the webkit2gtk headers; the GUI job in ci.yml builds it and compiles its tests",
		[]tagJob{
			{[]string{"gui", "production", "webkit2_41"}, []string{"./cmd/acme-client"}},
			{[]string{"gui", "codec_json"}, []string{"./cmd/acme-client/...", "./pkg/acme/gui/...", "./cmd/xkmsctl", "github.com/jeremyhahn/go-xkms/sdk/go/acme/gui"}},
		},
	},
	"goexperiment.runtimesecret": {
		"set by GOEXPERIMENT, not by -tags; the coverage job's extras part tests it",
		[]tagJob{{[]string{"goexperiment.runtimesecret"}, []string{"./pkg/enclaveprovider/confidentialvm/"}}},
	},
}

// uncompiledFiles names every Go file no vet or lint pass compiles for a cause
// other than a tag of unlintedTags, with the reason (#3987).
var uncompiledFiles = map[string]string{
	"pkg/acme/client/service/http01_token_windows_test.go": needsQrdb,
	"pkg/tpm2/transport_socket_windows.go":                 needsQrdb,
	"pkg/tpm2/transport_socket_windows_test.go":            needsQrdb,
}

// needsQrdb is the reason of a Windows file that does not compile without the
// rest of its package.
const needsQrdb = "Windows only, and its package imports go-qrdb/pkg/discovery, which does not build for Windows"

// platformTags are set by the platform or the toolchain, not by a tag set.
var platformTags = []string{"linux", "darwin", "windows", "freebsd", "netbsd", "openbsd", "unix", "android", "ios", "js", "wasm", "amd64", "arm64", "arm", "386", "cgo", "race", "ignore"}

// sdkModule is the nested module of LINT_MODULES.
const sdkModule = "sdk/go"

// lintPass is one tag set and the files it covers: every package of its module
// when dirs, trees and files are nil.
type lintPass struct {
	sdk   bool   // the sdk/go module, else the root module
	goos  string // "" for linux
	noCgo bool
	tags  []string
	dirs  []string // package directories
	trees []string // directories with every package below them
	files []string
}

func (p lintPass) whole() bool { return p.dirs == nil && p.trees == nil && p.files == nil }

func (p lintPass) covers(file string) bool {
	return strings.HasPrefix(file, sdkModule+"/") == p.sdk &&
		(p.whole() || slices.Contains(p.dirs, path.Dir(file)) || slices.Contains(p.files, file) ||
			slices.ContainsFunc(p.trees, func(dir string) bool { return strings.HasPrefix(file, dir+"/") }))
}

// compiles reports whether p compiles file, whose //go:build line is line. Of
// the tags no tag set holds, those of p's GOOS, amd64, gc, the go1.N of the
// running toolchain and, unless noCgo, cgo are set; race, ignore,
// goexperiment.* and every other platform are not.
func (p lintPass) compiles(file, line string) (bool, error) {
	ctx := build.Context{
		GOOS: cmp.Or(p.goos, "linux"), GOARCH: "amd64", Compiler: "gc", CgoEnabled: !p.noCgo,
		BuildTags: p.tags, ReleaseTags: build.Default.ReleaseTags,
		OpenFile: func(string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(line + "\n\npackage p\n")), nil
		},
	}
	return ctx.MatchFile(path.Dir(file), path.Base(file))
}

// lintPasses returns the vet and lint passes as make expands them: those over
// a whole module, from the tag sets, and the narrower ones of make vet.
func lintPasses(t *testing.T) []lintPass {
	t.Helper()
	const target = "print-lint-tag-sets"
	out := runGoTestPkgsMake(t, "--eval", target+`: ; @printf '%s\n' '$(call go_tags,$(LINT_TAGS_root))' '$(call go_tags,$(LINT_TAGS_root_backends))' '$(call go_tags,$(LINT_TAGS_root_raft))'`, target)
	lines := nonEmptyLines(out)
	if len(lines) != 3 {
		t.Fatalf("make printed %d lines, want 3 tag sets:\n%s", len(lines), out)
	}
	var passes []lintPass
	for _, l := range lines {
		passes = append(passes, lintPass{tags: strings.Split(l, ",")})
	}
	passes = append(passes, lintPass{sdk: true, tags: passes[0].tags})
	return append(passes, narrowVetPasses(t, "")...)
}

// vetCommand is a command of VET_PASSES that runs in a directory it changes to,
// as make -n vet prints it: one quoted word of the scripts/run-passes.sh line,
// from its cd on, after the check of the LINT_BASE scope.
var vetCommand = regexp.MustCompile(`'[^']*; (cd [^']*)'`)

// wholeModuleVet is a vet_module_pass command: a whole module, which
// lintPasses reads from the tag sets.
var wholeModuleVet = regexp.MustCompile(`^cd \S+ && \S+ vet( -tags \S+)? \./\.\.\.$`)

// narrowVetPasses returns the passes make vet LINT_PART=part runs over named
// packages or files, read from its vet_narrow_pass commands.
func narrowVetPasses(t *testing.T, part string) []lintPass {
	t.Helper()
	out, err := makeN("vet", "LINT_PART="+part)
	if err != nil {
		t.Fatalf("make -n vet LINT_PART=%s: %v\n%s", part, err, out)
	}
	var passes []lintPass
	for _, m := range vetCommand.FindAllStringSubmatch(out, -1) {
		if wholeModuleVet.MatchString(m[1]) {
			continue
		}
		p, err := parseVetPass(m[1])
		if err != nil {
			t.Fatal(err)
		}
		passes = append(passes, p)
	}
	return passes
}

// parseVetPass reads one command of the Makefile's vet_narrow_pass:
// cd <dir> && <NAME=value>... go vet -tags "<tags>" <package or file>...
func parseVetPass(line string) (lintPass, error) {
	f := strings.Fields(line)
	vet := slices.Index(f, "vet")
	if vet < 4 || len(f) < vet+4 || f[0] != "cd" || f[2] != "&&" || f[vet+1] != "-tags" || (f[1] != "." && f[1] != sdkModule) {
		return lintPass{}, fmt.Errorf("not a vet_narrow_pass command: %q", line)
	}
	p := lintPass{sdk: f[1] == sdkModule, tags: strings.Split(strings.Trim(f[vet+2], `"`), ",")}
	for _, env := range f[3 : vet-1] {
		switch name, value, _ := strings.Cut(env, "="); name {
		case "GOOS":
			p.goos = value
		case "CGO_ENABLED":
			p.noCgo = value == "0"
		}
	}
	for _, arg := range f[vet+3:] {
		if strings.Contains(arg, "...") {
			return lintPass{}, fmt.Errorf("a pattern in a vet_narrow_pass command: %q", line)
		}
		if name := path.Join(f[1], arg); strings.HasSuffix(name, ".go") {
			p.files = append(p.files, name)
		} else {
			p.dirs = append(p.dirs, name)
		}
	}
	return p, nil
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
// compiles, less what uncompiled explains by file, and each stale entry of
// exempt and uncompiled. For a file that needs a tag of exempt, the tag sets of
// that tag's jobs count as passes over the packages they name; its other tags and its constraint are held
// as any file's are.
func buildTagProblems(files map[string]string, passes []lintPass, exempt map[string]unlintedTag, uncompiled map[string]string) []string {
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
		passes := slices.Clone(passes)
		for tag := range need {
			if e, ok := exempt[tag]; ok {
				used[tag] = true
				for _, j := range e.jobs {
					passes = append(passes, j.passes()...)
				}
			}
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
	for tag, e := range exempt {
		if strings.TrimSpace(e.reason) == "" {
			problems = append(problems, fmt.Sprintf("%s: unlintedTags gives no reason", tag))
		}
		if !used[tag] {
			problems = append(problems, fmt.Sprintf("%s: in unlintedTags but no file needs it", tag))
		}
		if slices.ContainsFunc(passes, func(p lintPass) bool { return p.whole() && slices.Contains(p.tags, tag) }) {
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

// TestNeedsQrdbIsTrue holds the needsQrdb reason: the package of each file
// that gives it does import the go-qrdb package when built for Windows.
func TestNeedsQrdbIsTrue(t *testing.T) {
	for file, reason := range uncompiledFiles {
		if reason != needsQrdb {
			continue
		}
		cmd := exec.Command("go", "list", "-f", `{{join .Deps "\n"}}`, "./"+path.Dir(file))
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list for Windows, %s: %v", path.Dir(file), err)
		}
		if !slices.Contains(strings.Fields(string(out)), "github.com/jeremyhahn/go-qrdb/pkg/discovery") {
			t.Errorf("%s: its package does not import go-qrdb/pkg/discovery on Windows: vet it there", file)
		}
	}
}

// TestNarrowVetPassesRun holds each pass over named packages or files in one
// LINT_PART, and the kinds of them in the part whose build cache they reuse.
func TestNarrowVetPassesRun(t *testing.T) {
	kinds := func(part string) (kinds []string, all []lintPass) {
		all = narrowVetPasses(t, part)
		for _, p := range all {
			kind := cmp.Or(p.goos, "linux")
			if p.sdk {
				kind = sdkModule
			}
			for _, tag := range []string{"swtpm", "yubikey_hardware", "usb", "frost"} {
				if slices.Contains(p.tags, tag) {
					kind += " " + tag
					break
				}
			}
			if !slices.Contains(kinds, kind) {
				kinds = append(kinds, kind)
			}
		}
		return kinds, all
	}
	one, first := kinds("1")
	if want := []string{"sdk/go usb", "windows", "darwin"}; !slices.Equal(one, want) {
		t.Errorf("make vet LINT_PART=1 runs %q, want %q", one, want)
	}
	two, second := kinds("2")
	if want := []string{"linux swtpm", "linux yubikey_hardware", "linux", "sdk/go"}; !slices.Equal(two, want) {
		t.Errorf("make vet LINT_PART=2 runs %q, want %q", two, want)
	}
	if _, all := kinds(""); len(all) != len(first)+len(second) {
		t.Errorf("make vet runs %d narrow passes, its two parts %d and %d", len(all), len(first), len(second))
	}
}

func TestParseVetPass(t *testing.T) {
	got, err := parseVetPass(`cd sdk/go && GOFLAGS="-mod=readonly" GOOS=windows CGO_ENABLED=0 go vet -tags "a,b" . ./x y/z.go`)
	want := lintPass{sdk: true, goos: "windows", noCgo: true, tags: []string{"a", "b"}, dirs: []string{"sdk/go", "sdk/go/x"}, files: []string{"sdk/go/y/z.go"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("parseVetPass = %+v, %v, want %+v", got, err, want)
	}
	for _, line := range []string{
		`cd . && go vet ./x`,
		`cd . && CGO_ENABLED=1 go vet -tags "a"`,
		`cd . && CGO_ENABLED=1 go vet -tags "a" ./x/...`,
		`cd elsewhere && CGO_ENABLED=1 go vet -tags "a" ./x`,
	} {
		if p, err := parseVetPass(line); err == nil {
			t.Errorf("parseVetPass(%q) = %+v, want an error", line, p)
		}
	}
}

// TestSwtpmPassRuns holds the swtpm pass in the passes of vet and lint, in one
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
				args = append(args, "LINT_BASE=HEAD", "LINT_SCOPE_SCRIPT="+scope)
			}
			t.Setenv("PATH", filepath.Dir(lint)+string(os.PathListSeparator)+os.Getenv("PATH"))
			runGoTestPkgsMake(t, args...)
			var got []string
			for _, call := range nonEmptyLines(readCalls(t, log)) {
				if f := strings.Fields(call); slices.ContainsFunc(f, func(a string) bool { return strings.HasSuffix(a, ",integration,swtpm") }) {
					// golangci-lint run <package>... --allow-parallel-runners --build-tags <tags>
					flags := slices.IndexFunc(f, func(a string) bool { return strings.HasPrefix(a, "--") })
					got = append(got, f[2:flags]...)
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
		"pkg/y/gui.go":   "//go:build gui",
		"pkg/y/other.go": "//go:build a || (b && c)",
	}
	gui := unlintedTag{"r", []tagJob{{[]string{"gui", "job"}, []string{"./pkg/..."}}}}
	got := buildTagProblems(files, passes, map[string]unlintedTag{"gui": gui, "gone": {reason: "r"}, "b": {}}, nil)
	want := []string{
		`b: in a vet or lint tag set, drop it from unlintedTags`,
		`b: unlintedTags gives no reason`,
		`gone: in unlintedTags but no file needs it`,
		`pkg/y/hw.go: no vet or lint tag set of its package has "hw"`,
		`pkg/y/other.go: no vet or lint tag set of its package has "c"`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("problems = %q, want %q", got, want)
	}
}

// TestBuildTagProblemsReadsPastAnExemptTag holds that an exempt tag explains a
// file only where a tag set of its own job compiles it, and no other tag of it.
func TestBuildTagProblemsReadsPastAnExemptTag(t *testing.T) {
	passes := []lintPass{{tags: []string{"a"}}, {sdk: true, tags: []string{"a"}}}
	exempt := map[string]unlintedTag{"gui": {"r", []tagJob{
		{[]string{"gui", "job"}, []string{"./pkg/y/...", "github.com/jeremyhahn/go-xkms/sdk/go"}},
		{[]string{"gui", "json"}, []string{"./pkg/y", "./pkg/one/", "github.com/jeremyhahn/go-xkms/sdk/go"}},
	}}}
	const file = "pkg/y/f.go"
	missing := func(file, tag string) []string {
		return []string{fmt.Sprintf("%s: no vet or lint tag set of its package has %q", file, tag)}
	}
	uncompiled := func(line string) []string {
		return []string{fmt.Sprintf("%s: no vet or lint pass of its package compiles it (%s)", file, line)}
	}
	for _, tt := range []struct {
		file, line string
		want       []string
	}{
		{file, "//go:build gui", nil},
		{"sdk/go/f.go", "//go:build gui", nil},
		{file, "//go:build gui && job && linux", nil},
		{file, "//go:build gui && !a", nil},
		{file, "//go:build gui || a", nil},
		{file, "//go:build gui && missing", missing(file, "missing")},
		{"sdk/go/f.go", "//go:build gui && missing", missing("sdk/go/f.go", "missing")},
		{file, "//go:build gui || other", missing(file, "other")},
		{file, "//go:build gui && a", uncompiled("//go:build gui && a")},
		{file, "//go:build gui && job && json", uncompiled("//go:build gui && job && json")},
		{file, "//go:build gui && !linux", uncompiled("//go:build gui && !linux")},
		// A job covers the packages it names, and no others.
		{"pkg/y/below/f.go", "//go:build gui && job", nil},
		{"pkg/y/below/f.go", "//go:build gui && json", missing("pkg/y/below/f.go", "json")},
		{"pkg/one/f.go", "//go:build gui && json", nil},
		{"pkg/yy/f.go", "//go:build gui", missing("pkg/yy/f.go", "gui")},
		{"sdk/go/below/f.go", "//go:build gui", missing("sdk/go/below/f.go", "gui")},
	} {
		if got := buildTagProblems(map[string]string{tt.file: tt.line}, passes, exempt, nil); !slices.Equal(got, tt.want) {
			t.Errorf("%s, %s: problems = %q, want %q", tt.file, tt.line, got, tt.want)
		}
	}
	// The tags of the job are known only to a file that needs the exempt tag.
	got := buildTagProblems(map[string]string{file: "//go:build gui", "pkg/y/job.go": "//go:build job"}, passes, exempt, nil)
	if want := missing("pkg/y/job.go", "job"); !slices.Equal(got, want) {
		t.Errorf("problems = %q, want %q", got, want)
	}
}

var (
	guiTestCommand           = regexp.MustCompile(`(?m)^[ \t]*go test ([^\n]*)-tags "(gui [^"\n]*)"([^\n]*)$`)
	runtimesecretTestCommand = regexp.MustCompile(`GOEXPERIMENT=(runtimesecret) \$\(GO\) test ([^>\n]*)`)
)

// packageArgs returns the words of args that name packages.
func packageArgs(args string) []string {
	return slices.DeleteFunc(strings.Fields(args), func(w string) bool {
		return !strings.HasPrefix(w, "./") && !strings.HasPrefix(w, "github.com/")
	})
}

// guiTestJobs returns the GUI job's go test commands in the text of ci.yml.
func guiTestJobs(ci string) []tagJob {
	var jobs []tagJob
	for _, m := range guiTestCommand.FindAllStringSubmatch(ci, -1) {
		jobs = append(jobs, tagJob{strings.Fields(m[2]), packageArgs(m[1] + " " + m[3])})
	}
	return jobs
}

// TestUnlintedTagJobsAreTheirs holds the tag sets and the packages of
// unlintedTags to the commands of the jobs they name. The GUI job has its
// commands twice: in the toolchain image, and natively.
func TestUnlintedTagJobsAreTheirs(t *testing.T) {
	ci, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Repeat(unlintedTags["gui"].jobs, 2)
	if got := guiTestJobs(string(ci)); !reflect.DeepEqual(got, want) {
		t.Errorf("ci.yml runs go test for the tag gui with %q, unlintedTags has %q", got, want)
	}
	var secret []tagJob
	for _, m := range runtimesecretTestCommand.FindAllStringSubmatch(readMakefile(t), -1) {
		secret = append(secret, tagJob{[]string{"goexperiment." + m[1]}, packageArgs(m[2])})
	}
	if want := unlintedTags["goexperiment.runtimesecret"].jobs; !reflect.DeepEqual(secret, want) {
		t.Errorf("the Makefile runs go test under GOEXPERIMENT=runtimesecret with %q, unlintedTags has %q", secret, want)
	}
}

// TestBuildTagProblemsEvaluatesTheConstraint holds that a file counts as
// covered only when a pass of its package compiles it.
func TestBuildTagProblemsEvaluatesTheConstraint(t *testing.T) {
	passes := []lintPass{
		{tags: []string{"a"}},
		{sdk: true, tags: []string{"a"}},
		{tags: []string{"c"}, dirs: []string{"pkg/stub"}},
		{goos: "windows", noCgo: true, dirs: []string{"pkg/win"}, files: []string{"pkg/one/f_windows.go"}},
	}
	for _, tt := range []struct {
		name, file, line string
		uncompiled       map[string]string
		want             string // "" for no problem
	}{
		{"no line", "pkg/y/f.go", "", nil, ""},
		{"negated tag every pass sets", "pkg/y/f.go", "//go:build !a", nil, "pkg/y/f.go: no vet or lint pass of its package compiles it (//go:build !a)"},
		{"negated tag a pass of the package leaves out", "pkg/stub/f.go", "//go:build !a", nil, ""},
		{"tags no one pass sets together", "pkg/stub/f.go", "//go:build a && c", nil, "pkg/stub/f.go: no vet or lint pass of its package compiles it (//go:build a && c)"},
		{"linux", "pkg/y/f.go", "//go:build linux && amd64 && cgo", nil, ""},
		{"not linux", "pkg/y/f.go", "//go:build !linux", nil, "pkg/y/f.go: no vet or lint pass of its package compiles it (//go:build !linux)"},
		{"not linux, in the Windows pass", "pkg/win/f.go", "//go:build !linux && !cgo", nil, ""},
		{"Windows by name", "pkg/y/f_windows.go", "", nil, "pkg/y/f_windows.go: no vet or lint pass of its package compiles it (by its name)"},
		{"Windows by name, in the Windows pass", "pkg/win/f_windows.go", "", nil, ""},
		{"Windows by name, vetted as a file", "pkg/one/f_windows.go", "", nil, ""},
		{"beside a file vetted as one", "pkg/one/g_windows.go", "", nil, "pkg/one/g_windows.go: no vet or lint pass of its package compiles it (by its name)"},
		{"android test by name", "pkg/y/f_android_test.go", "", nil, "pkg/y/f_android_test.go: no vet or lint pass of its package compiles it (by its name)"},
		{"Go version reached", "pkg/y/f.go", "//go:build go1.20", nil, ""},
		{"Go version below it", "pkg/y/f.go", "//go:build !go1.20", nil, "pkg/y/f.go: no vet or lint pass of its package compiles it (//go:build !go1.20)"},
		{"ignore", "pkg/y/f.go", "//go:build ignore", nil, "pkg/y/f.go: no vet or lint pass of its package compiles it (//go:build ignore)"},
		{"sdk/go, its own pass", "sdk/go/f.go", "//go:build a", nil, ""},
		{"sdk/go, a tag of a root pass", "sdk/go/f.go", "//go:build c", nil, `sdk/go/f.go: no vet or lint tag set of its package has "c"`},
		{"listed", "pkg/y/f.go", "//go:build !a", map[string]string{"pkg/y/f.go": "r"}, ""},
		{"listed without a reason", "pkg/y/f.go", "//go:build !a", map[string]string{"pkg/y/f.go": " "}, "pkg/y/f.go: uncompiledFiles gives no reason"},
		{"listed but compiled", "pkg/y/f.go", "//go:build a", map[string]string{"pkg/y/f.go": "r"}, "pkg/y/f.go: a vet or lint pass compiles it, drop it from uncompiledFiles"},
		{"listed but gone", "pkg/y/f.go", "", map[string]string{"pkg/y/gone.go": "r"}, "pkg/y/gone.go: in uncompiledFiles but no such file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := buildTagProblems(map[string]string{tt.file: tt.line}, passes, nil, tt.uncompiled)
			var want []string
			if tt.want != "" {
				want = []string{tt.want}
			}
			if !slices.Equal(got, want) {
				t.Errorf("problems = %q, want %q", got, want)
			}
		})
	}
}
