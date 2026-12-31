package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The scripts of the image job's package selection (#3841): the template's
// selector and go-xkms' own listing command.
const (
	affectedScript = "scripts/ci-affected.py"
	golistScript   = "scripts/ci-affected-golist.py"
)

// fixtureModule is a module with the two edges a plain `go list ./...` does
// not show: an import in a file behind a coverage tag, and a nested module
// between two packages of the root module.
var fixtureModule = map[string]string{
	"go.mod": "module example.com/m\n\ngo 1.27\n\nrequire example.com/m/sdk/go v0.0.0\n\nreplace example.com/m/sdk/go => ./sdk/go\n",
	"Makefile": "GO_TEST_PKGS ?=\nprint-coverage-unit-tags:\n" +
		"\t@echo tagged other\n",
	"leaf/leaf.go":           "package leaf\n\nconst X = 1\n",
	"tagged/doc.go":          "package tagged\n",
	"tagged/tagged.go":       "//go:build tagged\n\npackage tagged\n\nimport \"example.com/m/leaf\"\n\nconst X = leaf.X\n",
	"above/above.go":         "package above\n\nimport _ \"example.com/m/tagged\"\n",
	"tested/doc.go":          "package tested\n",
	"tested/tested_test.go":  "//go:build tagged\n\npackage tested\n\nimport _ \"example.com/m/leaf\"\n",
	"untagged/doc.go":        "package untagged\n",
	"untagged/stub.go":       "//go:build !tagged\n\npackage untagged\n\nimport _ \"example.com/m/leaf\"\n",
	"session/session.go":     "package session\n\nconst X = 1\n",
	"cmd/ctl/main.go":        "package main\n\nimport _ \"example.com/m/sdk/go/client\"\n\nfunc main() {}\n",
	"apart/apart.go":         "package apart\n",
	"sdk/go/go.mod":          "module example.com/m/sdk/go\n\ngo 1.27\n\nrequire example.com/m v0.0.0\n\nreplace example.com/m => ../..\n",
	"sdk/go/client/a.go":     "package client\n\nimport _ \"example.com/m/session\"\n",
	"sdk/go/apart/apart.go":  "package apart\n",
	"sdk/ts/src/index.ts":    "export {}\n",
	"scripts/placeholder.sh": "",
}

// goEnv is the environment a step needs to run go under runStep's bare one.
func goEnv(t *testing.T) map[string]string {
	t.Helper()
	env := map[string]string{"GOWORK": "off"}
	for _, key := range []string{"GOCACHE", "GOMODCACHE", "GOPATH", "GOPROXY", "GOFLAGS", "GOTOOLCHAIN"} {
		out, err := exec.Command("go", "env", key).Output()
		if err != nil {
			t.Fatalf("go env %s: %v", key, err)
		}
		env[key] = strings.TrimSpace(string(out))
	}
	return env
}

// copyScripts puts the selection's scripts into dir, with a stand-in for the
// container that runs the command in place.
func copyScripts(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{affectedScript, golistScript} {
		data, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatal(err)
		}
		writeFixture(t, dir, name, string(data), 0o700)
	}
	writeFixture(t, dir, "scripts/in-toolchain-image.sh", "#!/bin/sh\n[ \"$1\" = img ] || exit 9\nshift\nexec sh -c \"$*\"\n", 0o700)
}

func writeFixture(t *testing.T, dir, name, data string, mode os.FileMode) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

// multiOutput reads one `key<<EOF` value of a GITHUB_OUTPUT file.
func multiOutput(t *testing.T, file, key string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)(?:^|\n)` + key + `<<(\w+)\n(.*?)\n?CI_AFFECTED_EOF\n`).FindStringSubmatch(string(data))
	if m == nil {
		t.Fatalf("the selection wrote no %s:\n%s", key, data)
	}
	return m[2]
}

// runSelection runs ci.yml's "Affected packages" step in dir on a short pull
// request run whose changed files are changed. Without any it runs the step as
// it is, on the last commit of dir.
func runSelection(t *testing.T, dir string, changed []string) (scope, tags string, pkgs []string, log string) {
	t.Helper()
	wf := readCI(t)
	short := gateEvents()[0].ctx
	_, run, _ := stepWithScript(t, wf, "image", "ci-affected.py select")
	list := filepath.Join(t.TempDir(), "changed")
	if err := os.WriteFile(list, []byte(strings.Join(changed, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "output")
	env := goEnv(t)
	for k, v := range map[string]string{
		"TOOLCHAIN_IMAGE": "img", "EVENT": "pull_request", "CI_MERGE_QUEUE": "true",
		"GITHUB_OUTPUT": output, "GO_BUILD_TAGS": wf.Env["GO_BUILD_TAGS"], "CI_CORE_TAGS": wf.Env["CI_CORE_TAGS"],
		"CI_COMPONENTS": wf.Env["CI_COMPONENTS"], "DOCS_ONLY_PATTERN": wf.Env["DOCS_ONLY_PATTERN"],
		"CI_AFFECTED_ALL_PATTERN": wf.Env["CI_AFFECTED_ALL_PATTERN"],
	} {
		env[k] = v
	}
	script := strings.TrimSpace(renderExprs(t, run, short))
	if len(changed) > 0 {
		script += " --changed-file '" + list + "'"
	}
	log, err := runStep(t, dir, script, env)
	if err != nil {
		t.Fatalf("the selection step failed: %v\n%s", err, log)
	}
	return multiOutput(t, output, "scope"), multiOutput(t, output, "tags"), strings.Fields(multiOutput(t, output, "pkgs")), log
}

// The graph holds the edges of the coverage unit tags and those through the
// nested module, and the build tags the step hands on stay the listed set's.
func TestAffectedSelectionSeesEveryImporter(t *testing.T) {
	dir := t.TempDir()
	for name, data := range fixtureModule {
		writeFixture(t, dir, name, data, 0o600)
	}
	copyScripts(t, dir)
	for _, tc := range []struct {
		name    string
		changed []string
		want    []string
	}{
		{"importers behind a tag and its negation", []string{"leaf/leaf.go"}, []string{"./above", "./leaf", "./tagged", "./tested", "./untagged"}},
		{"root package behind the nested module", []string{"session/session.go"}, []string{"./cmd/ctl", "./sdk/go/client", "./session"}},
		{"nested package with a root importer", []string{"sdk/go/client/a.go"}, []string{"./cmd/ctl", "./sdk/go/client"}},
		{"nested package alone", []string{"sdk/go/apart/apart.go"}, []string{"./sdk/go/apart"}},
		{"package without importers", []string{"apart/apart.go"}, []string{"./apart"}},
		{"with a TypeScript file", []string{"apart/apart.go", "sdk/ts/src/index.ts"}, []string{"./apart"}},
	} {
		scope, tags, pkgs, log := runSelection(t, dir, tc.changed)
		if scope != "scoped" || !slices.Equal(pkgs, tc.want) {
			t.Errorf("%s: %s %v, want scoped %v\n%s", tc.name, scope, pkgs, tc.want, log)
		}
		if tags != "" {
			t.Errorf("%s: build tags %q, want none: the unit tags are for the graph alone", tc.name, tags)
		}
	}
}

// commitFiles makes dir a repository whose last commit adds the files names.
func commitFiles(t *testing.T, dir, data string, names ...string) {
	t.Helper()
	gitIn(t, dir, "init", "-q")
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", "base")
	for _, name := range names {
		writeFixture(t, dir, name, data, 0o600)
	}
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "change")
}

// A path that git quotes in its plain output is placed like any other, and one
// that no output line can carry selects every package.
func TestAffectedSelectionPlacesAPathGitQuotes(t *testing.T) {
	for _, tc := range []struct {
		files []string
		scope string
		want  []string
	}{
		{[]string{"apart/ü.go"}, "scoped", []string{"./apart"}},
		{[]string{"apart/b.go", "sdk/ts/ü.ts"}, "scoped", []string{"./apart"}},
		{[]string{"apart/b.go", "scripts/ü.sh"}, "full", []string{"./..."}},
		{[]string{"apart/b.go", "sdk/ts/\xff.ts"}, "full", []string{"./..."}},
		{[]string{"apart/b.go", "sdk/ts/a\nb.ts"}, "full", []string{"./..."}},
	} {
		dir := t.TempDir()
		for name, data := range fixtureModule {
			writeFixture(t, dir, name, data, 0o600)
		}
		copyScripts(t, dir)
		commitFiles(t, dir, "package apart\n", tc.files...)
		if scope, _, pkgs, log := runSelection(t, dir, nil); scope != tc.scope || !slices.Equal(pkgs, tc.want) {
			t.Errorf("%q: %s %v, want %s %v\n%s", tc.files, scope, pkgs, tc.scope, tc.want, log)
		}
	}
}

// Any error of the listing command selects every package.
func TestAffectedSelectionFailsToEverything(t *testing.T) {
	for _, tc := range []struct{ name, file, data string }{
		{"no tags target", "Makefile", "GO_TEST_PKGS ?=\n"},
		{"no tags", "Makefile", "GO_TEST_PKGS ?=\nprint-coverage-unit-tags:\n\t@echo\n"},
		{"tags the shell would read", "Makefile", "GO_TEST_PKGS ?=\nprint-coverage-unit-tags:\n\t@echo 'a;b'\n"},
		{"two lines of tags", "Makefile", "GO_TEST_PKGS ?=\nprint-coverage-unit-tags:\n\t@echo a; echo b\n"},
		{"root go.mod unreadable", "go.mod", "modul x\n"},
		{"nested go.mod unreadable", "sdk/go/go.mod", "modul x\n"},
		{"nested module gone", "sdk/go/go.mod", ""},
		{"a package that does not parse", "above/above.go", "package above\n\nimport (\n"},
		{"an import nothing provides", "above/above.go", "package above\n\nimport _ \"example.com/m/gone\"\n"},
		{"an import nothing provides, behind a unit tag", "tagged/tagged.go", "//go:build tagged\n\npackage tagged\n\nimport _ \"example.com/m/gone\"\n"},
		{"an import nothing provides, in the nested module", "sdk/go/apart/apart.go", "package apart\n\nimport _ \"example.com/m/sdk/go/gone\"\n"},
		{"the container does not start", "scripts/in-toolchain-image.sh", "#!/bin/sh\nexit 1\n"},
		{"the container prints nothing", "scripts/in-toolchain-image.sh", "#!/bin/sh\nexit 0\n"},
	} {
		dir := t.TempDir()
		for name, data := range fixtureModule {
			writeFixture(t, dir, name, data, 0o600)
		}
		copyScripts(t, dir)
		writeFixture(t, dir, tc.file, tc.data, 0o700)
		if tc.data == "" {
			if err := os.Remove(filepath.Join(dir, tc.file)); err != nil {
				t.Fatal(err)
			}
		}
		if scope, _, pkgs, log := runSelection(t, dir, []string{"apart/apart.go"}); scope != "full" || !slices.Equal(pkgs, []string{"./..."}) {
			t.Errorf("%s: %s %v, want every package\n%s", tc.name, scope, pkgs, log)
		}
	}
}

// On this repository: the importers of the frost provider sit behind the
// frost tag, and xkmsctl reaches pkg/ssh/session through sdk/go.
func TestAffectedSelectionOfThisRepository(t *testing.T) {
	dir := t.TempDir()
	if out, err := exec.Command("sh", "-c", "git -C ../.. ls-files -z | tar -C ../.. --null -T - -cf - | tar -C '"+dir+"' -xf -").CombinedOutput(); err != nil {
		t.Fatalf("copy the checkout: %v\n%s", err, out)
	}
	copyScripts(t, dir)
	for _, tc := range []struct {
		changed string
		want    []string
	}{
		{"pkg/keyprovider/frost/doc.go", []string{"./pkg/keyprovider/frost", "./pkg/api/rest", "./pkg/api/grpc", "./pkg/api/mcp", "./pkg/server"}},
		{"pkg/ssh/session/doc.go", []string{"./pkg/ssh/session", "./sdk/go/client/ssh", "./cmd/xkmsctl"}},
	} {
		scope, tags, pkgs, log := runSelection(t, dir, []string{tc.changed})
		if scope != "scoped" || tags != "" {
			t.Fatalf("%s: scope %s, tags %q, want a scoped selection without tags\n%s", tc.changed, scope, tags, log)
		}
		for _, want := range tc.want {
			if !slices.Contains(pkgs, want) {
				t.Errorf("%s: the selection of %d packages lacks %s", tc.changed, len(pkgs), want)
			}
		}
		t.Logf("%s selects %d packages", tc.changed, len(pkgs))
	}
}
