// Package importgate holds the xkey import gate: xkey reaches go-xkms
// through sdk/go only, never through the root module's pkg/ tree.
package importgate

import (
	"bufio"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	// xkeyModule is the module path of the xkey module.
	xkeyModule = "github.com/jeremyhahn/go-xkms/xkey"

	// rootPkgPrefix is the import path prefix of the root module's pkg/
	// tree. sdk/go and xkey import paths do not carry it.
	rootPkgPrefix = "github.com/jeremyhahn/go-xkms/pkg/"

	// harnessException is the one file still allowed to import root pkg/:
	// the xkmsd test harness, which moves onto sdk/go in plan slice 2.
	harnessException = "cmd/xkey/cmd/xkmsd_harness_test.go"
)

// TestNoRootPkgImports parses the imports of every .go file in the xkey
// module (imports only, so every build tag is covered) and fails on any
// import of the root module's pkg/ tree outside the listed exception. It
// also fails when the exception no longer imports root pkg/, so the
// exception cannot outlive the slice that removes it.
func TestNoRootPkgImports(t *testing.T) {
	root := moduleRoot(t)

	rootImports, err := scanRootPkgImports(root)
	if err != nil {
		t.Fatalf("scan xkey module at %s: %v", root, err)
	}

	var violations []string
	for file, imports := range rootImports {
		if file == harnessException {
			continue
		}
		for _, imp := range imports {
			violations = append(violations, file+": imports "+imp)
		}
	}
	sort.Strings(violations)
	for _, v := range violations {
		t.Errorf("root pkg/ import in xkey (use the sdk/go alias): %s", v)
	}

	if len(rootImports[harnessException]) == 0 {
		t.Errorf("%s no longer imports root pkg/: remove it from the import gate exception", harnessException)
	}
}

// TestScanRootPkgImportsFindsImport proves the scanner reports a root pkg/
// import, under any build tag, and ignores sdk/go, xkey and the skipped
// directories.
func TestScanRootPkgImportsFindsImport(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module "+xkeyModule+"\n")
	write("a/bad.go", "//go:build never\n\npackage a\n\nimport _ \"github.com/jeremyhahn/go-xkms/pkg/ca\"\n")
	write("a/good.go", "package a\n\nimport (\n\t_ \"github.com/jeremyhahn/go-xkms/sdk/go\"\n\t_ \"github.com/jeremyhahn/go-xkms/xkey/internal/x\"\n)\n")
	write("a/testdata/skip.go", "package skip\n\nimport _ \"github.com/jeremyhahn/go-xkms/pkg/ca\"\n")
	write("vendor/v/skip.go", "package v\n\nimport _ \"github.com/jeremyhahn/go-xkms/pkg/ca\"\n")

	got, err := scanRootPkgImports(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want one file with root pkg/ imports, got %v", got)
	}
	imports := got["a/bad.go"]
	if len(imports) != 1 || imports[0] != "github.com/jeremyhahn/go-xkms/pkg/ca" {
		t.Fatalf("want a/bad.go importing pkg/ca, got %v", got)
	}
}

// scanRootPkgImports returns, per slash-separated file path relative to
// root, the root pkg/ import paths of every .go file under root, skipping
// testdata and vendor directories and nested modules.
func scanRootPkgImports(root string) (map[string][]string, error) {
	found := make(map[string][]string)
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			switch d.Name() {
			case "testdata", "vendor":
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir // nested module, not part of xkey
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		for _, spec := range f.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if strings.HasPrefix(imp, rootPkgPrefix) {
				found[rel] = append(found[rel], imp)
			}
		}
		return nil
	})
	return found, err
}

// moduleRoot walks up from the test's working directory to the directory
// whose go.mod declares the xkey module.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		mod, err := modulePath(filepath.Join(dir, "go.mod"))
		if err == nil && mod == xkeyModule {
			return dir
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no go.mod declaring %s above the test directory", xkeyModule)
		}
		dir = parent
	}
}

// modulePath returns the module path declared in the go.mod at path.
func modulePath(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if rest, ok := strings.CutPrefix(line, "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`), nil
		}
	}
	return "", sc.Err()
}
