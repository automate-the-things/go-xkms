package buildgates

import (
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

// qrdbPkgImportPrefix is go-qrdb's internal package tree. go-xkms code,
// tests included, reaches go-qrdb only through its sdk/go boundary
// (docs/18 V40, docs/00 L3).
const qrdbPkgImportPrefix = "github.com/jeremyhahn/go-qrdb/pkg/"

// minQRDBBoundaryTestFiles and minQRDBBoundarySourceFiles are floors on the
// number of _test.go and non-test .go files the walk parses, so a wrong
// repository root fails rather than passes.
const (
	minQRDBBoundaryTestFiles   = 1000
	minQRDBBoundarySourceFiles = 1000
)

// allowedQRDBPkgTestImports lists test files allowed to import go-qrdb
// pkg/*, keyed by slash path relative to the repository root, with the
// allowed import paths. An entry needs a documented wire-type exception
// (docs/03); there is none today.
var allowedQRDBPkgTestImports = map[string][]string{}

// allowedQRDBPkgSourceImports lists non-test files allowed to import
// go-qrdb pkg/*, keyed like allowedQRDBPkgTestImports. Each entry is a
// go-qrdb surface the SDK (sdk/go v0.58.7-alpha) does not export yet; an
// entry is removed once the SDK exports it. Quota errors are exported
// (sdk/go QuotaExceededError), so pkg/quota is never allowed (#2818).
var allowedQRDBPkgSourceImports = map[string][]string{
	// The KEK go-xkms supplies to go-qrdb implements keywrap.Provider.
	"pkg/xkms/keywrap.go": {qrdbPkgImportPrefix + "keywrap"},
	// The node option that installs the KEK: server.WithKeyWrapProvider.
	"pkg/server/keywrap.go": {qrdbPkgImportPrefix + "server"},
	// The CA transparency log's node appender matches the log service's
	// *vlog.LogNotFoundError and *vlog.LogExistsError refusals and exposes
	// vlog.VerifyHead: sdk/go v0.59.1 aliases the head-signer types
	// (types_vlog.go) but not these three. Drop this entry once sdk/go
	// re-exports them.
	"pkg/ca/tlog/node_appender.go": {qrdbPkgImportPrefix + "vlog"},
}

// goXKMSNestedModules are the directories holding their own go.mod that are
// still go-xkms modules and so are walked.
var goXKMSNestedModules = map[string]bool{
	"sdk/go": true,
	"xkey":   true,
}

func TestNoTestImportsQRDBPkg(t *testing.T) {
	problems, parsed := qrdbPkgImports(t, true, allowedQRDBPkgTestImports)
	if parsed < minQRDBBoundaryTestFiles {
		t.Fatalf("parsed %d _test.go files, want at least %d: wrong repository root?", parsed, minQRDBBoundaryTestFiles)
	}
	if len(problems) > 0 {
		t.Fatalf("go-xkms tests must import go-qrdb through sdk/go, not pkg/* (docs/18 V40):\n%s", strings.Join(problems, "\n"))
	}
}

func TestNoSourceImportsQRDBPkg(t *testing.T) {
	problems, parsed := qrdbPkgImports(t, false, allowedQRDBPkgSourceImports)
	if parsed < minQRDBBoundarySourceFiles {
		t.Fatalf("parsed %d non-test .go files, want at least %d: wrong repository root?", parsed, minQRDBBoundarySourceFiles)
	}
	if len(problems) > 0 {
		t.Fatalf("go-xkms code must import go-qrdb through sdk/go, not pkg/* (docs/18 V40):\n%s", strings.Join(problems, "\n"))
	}
}

// TestQRDBPkgSourceAllowlistIsLive fails on an allowlist entry whose file no
// longer imports the allowed path, so a fixed breach leaves no stale grant.
func TestQRDBPkgSourceAllowlistIsLive(t *testing.T) {
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}
	fset := token.NewFileSet()
	for rel, allowed := range allowedQRDBPkgSourceImports {
		file, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(rel)), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse allowlisted %s: %v", rel, err)
		}
		for _, want := range allowed {
			found := false
			for _, spec := range file.Imports {
				if p, _ := strconv.Unquote(spec.Path.Value); p == want {
					found = true
				}
			}
			if !found {
				t.Errorf("%s no longer imports %s: drop it from allowedQRDBPkgSourceImports", rel, want)
			}
		}
	}
}

// qrdbPkgImports walks the go-xkms modules and returns, sorted, each
// "file: import" of go-qrdb pkg/* that allowed does not grant, in _test.go
// files when tests is true and in the other .go files otherwise, with the
// number of files parsed.
func qrdbPkgImports(t *testing.T, tests bool, allowed map[string][]string) ([]string, int) {
	t.Helper()
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}

	var problems []string
	parsed := 0
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			switch d.Name() {
			case ".git", "node_modules", "vendor", "testdata":
				return filepath.SkipDir
			}
			if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil && !goXKMSNestedModules[rel] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") != tests {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		parsed++
		for _, spec := range file.Imports {
			importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				return unquoteErr
			}
			if !strings.HasPrefix(importPath, qrdbPkgImportPrefix) || containsString(allowed[rel], importPath) {
				continue
			}
			problems = append(problems, rel+": "+importPath)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	sort.Strings(problems)
	return problems, parsed
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
