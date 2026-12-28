package buildgates

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const (
	tokenLoaderDir     = "pkg/enclaveprovider/pkcs11"
	tokenLoaderPackage = "github.com/jeremyhahn/go-xkms/" + tokenLoaderDir
	tokenLoaderFile    = tokenLoaderDir + "/module_linux.go"
	loaderModule       = "github.com/ebitengine/purego"
)

// tokenLoaderImports lists the Go files under root that import what only one
// place may: the PKCS#11 provider's package, which no production code outside
// its directory and no program anywhere imports, and the loader module, which only the provider's
// module_linux.go imports. It returns too whether that file does import it.
func tokenLoaderImports(root string) (violations []string, loaderUsed bool, err error) {
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "node_modules", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			switch {
			case within(name, loaderModule):
				if rel == tokenLoaderFile {
					loaderUsed = true
				} else {
					violations = append(violations, rel+" imports "+name)
				}
			case within(name, tokenLoaderPackage):
				allowed := within(rel, tokenLoaderDir) && file.Name.Name != "main"
				if !allowed && !strings.HasSuffix(rel, "_test.go") {
					violations = append(violations, rel+" imports "+name)
				}
			}
		}
		return nil
	})
	return violations, loaderUsed, err
}

// within reports whether the slash-separated path is parent or lies in it.
func within(path, parent string) bool {
	return path == parent || strings.HasPrefix(path, parent+"/")
}

// TestNoProgramImportsTheTokenLoader keeps the released programs static
// (docs/plans/4157.md): a program that imports the PKCS#11 enclave provider
// is linked against the C library's loader, even with CGO_ENABLED=0. No
// production code outside the provider and no program below it imports it, so
// no program reaches it, and the loader module is imported in one file.
func TestNoProgramImportsTheTokenLoader(t *testing.T) {
	violations, loaderUsed, err := tokenLoaderImports(repoRoot)
	if err != nil {
		t.Fatalf("read the imports under %s: %v", repoRoot, err)
	}
	for _, violation := range violations {
		t.Errorf("%s: a program that reaches it is no longer static", violation)
	}
	if !loaderUsed {
		t.Errorf("%s does not import %s: the gate looks at the wrong file or module", tokenLoaderFile, loaderModule)
	}
}

// TestTokenLoaderImports_FindsAViolation shows the gate a tree that breaks
// each of its rules, beside files that keep them.
func TestTokenLoaderImports_FindsAViolation(t *testing.T) {
	root := t.TempDir()
	for name, source := range map[string]struct{ pkg, imports string }{
		tokenLoaderFile:                       {"p", loaderModule},
		tokenLoaderDir + "/token.go":          {"p", loaderModule},
		tokenLoaderDir + "/inner/inner.go":    {"p", tokenLoaderPackage},
		tokenLoaderDir + "/tool/main.go":      {"main", tokenLoaderPackage},
		tokenLoaderDir + "/tool/main_test.go": {"main", tokenLoaderPackage},
		tokenLoaderDir + "/tool/sub.go":       {"main", tokenLoaderPackage + "/inner"},
		"cmd/xkmsd/main.go":                   {"main", tokenLoaderPackage},
		"cmd/xkmsd/sub.go":                    {"main", tokenLoaderPackage + "/inner"},
		"cmd/xkmsd/main_test.go":              {"main", tokenLoaderPackage},
		"pkg/other/library.go":                {"p", tokenLoaderPackage},
		"pkg/other/other.go":                  {"p", loaderModule + "/objc"},
		"pkg/enclaveprovider/pkcs11x/fine.go": {"p", tokenLoaderPackage + "x"},
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("package "+source.pkg+"\n\nimport _ "+strconv.Quote(source.imports)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	violations, loaderUsed, err := tokenLoaderImports(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"cmd/xkmsd/main.go imports " + tokenLoaderPackage,
		"cmd/xkmsd/sub.go imports " + tokenLoaderPackage + "/inner",
		tokenLoaderDir + "/token.go imports " + loaderModule,
		tokenLoaderDir + "/tool/main.go imports " + tokenLoaderPackage,
		tokenLoaderDir + "/tool/sub.go imports " + tokenLoaderPackage + "/inner",
		"pkg/other/library.go imports " + tokenLoaderPackage,
		"pkg/other/other.go imports " + loaderModule + "/objc",
	}
	if !loaderUsed || !reflect.DeepEqual(violations, want) {
		t.Errorf("loader used: %v, violations:\n%s\nwant:\n%s", loaderUsed, strings.Join(violations, "\n"), strings.Join(want, "\n"))
	}
}
