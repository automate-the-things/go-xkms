package buildgates

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	// xkmsAuthPkg is go-xkms's identity package. The factor packages never
	// import it, whatever allowedAuthFactorImports says.
	xkmsAuthPkg = "github.com/jeremyhahn/go-xkms/pkg/auth"
	// qrdbModule owns users, identity and RBAC; the factor packages reach it
	// only through qrdbSDKPkg and its subpackages.
	qrdbModule = "github.com/jeremyhahn/go-qrdb"
	qrdbSDKPkg = qrdbModule + "/sdk/go"

	// minAuthFactorSourceFiles is the floor on the non-test .go files the
	// scan parses. It is above the number pkg/factor holds alone, so losing
	// either tree fails the scan rather than passing it.
	minAuthFactorSourceFiles = 16
)

// authFactorTrees are the hardware side of docs/auth-factors/architecture.md
// ("Component boundaries"), as slash paths relative to the repository root.
var authFactorTrees = []string{"pkg/factor", "pkg/auth_factors"}

// allowedAuthFactorImports are the only packages the non-test files of
// authFactorTrees may import. An entry that nobody imports is removed
// (TestAuthFactorImportAllowlistIsLive).
var allowedAuthFactorImports = []string{
	"bytes",
	"context",
	"crypto",
	"crypto/ecdsa",
	"crypto/ed25519",
	"crypto/elliptic",
	"crypto/hkdf",
	"crypto/rand",
	"crypto/rsa",
	"crypto/sha256",
	"crypto/subtle",
	"crypto/x509",
	"crypto/x509/pkix",
	"encoding/asn1",
	"encoding/base64",
	"encoding/binary",
	"encoding/hex",
	"encoding/json",
	"encoding/pem",
	"errors",
	"fmt",
	"io",
	"math/big",
	"net/url",
	"slices",
	"sort",
	"strconv",
	"strings",
	"time",

	"github.com/go-webauthn/webauthn/protocol",
	"github.com/go-webauthn/webauthn/protocol/webauthncbor",
	"github.com/go-webauthn/webauthn/protocol/webauthncose",
	"github.com/google/uuid",

	"github.com/jeremyhahn/go-qrdb/sdk/go",
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport",

	"github.com/jeremyhahn/go-xkms/pkg/ca",
	"github.com/jeremyhahn/go-xkms/pkg/factor/fido2",
	"github.com/jeremyhahn/go-xkms/pkg/factor/internal/challenge",
	"github.com/jeremyhahn/go-xkms/pkg/factor/internal/decoy",
	"github.com/jeremyhahn/go-xkms/pkg/factor/mtls",
	"github.com/jeremyhahn/go-xkms/pkg/factor/piv",
	"github.com/jeremyhahn/go-xkms/pkg/factor/pkcs11",
	"github.com/jeremyhahn/go-xkms/pkg/fido2",
	"github.com/jeremyhahn/go-xkms/pkg/pivcert",
	"github.com/jeremyhahn/go-xkms/pkg/types",
	"github.com/jeremyhahn/go-xkms/pkg/webauthn",
	"github.com/jeremyhahn/go-xkms/pkg/xkms",
	"github.com/jeremyhahn/go-xkms/sdk/go/secure",
}

// TestAuthFactorPackagesHoldNoIdentity keeps users, identity and RBAC in
// go-qrdb and out of the factor packages. It checks direct imports only: a
// package on the allowlist may itself import pkg/auth or go-qrdb.
func TestAuthFactorPackagesHoldNoIdentity(t *testing.T) {
	imports, err := authFactorImports(repoRoot, minAuthFactorSourceFiles)
	if err != nil {
		t.Fatal(err)
	}
	for importPath, files := range imports {
		if reason := authFactorImportRefusal(importPath, allowedAuthFactorImports); reason != "" {
			t.Errorf("%s: import of %s refused: %s", strings.Join(files, ", "), importPath, reason)
		}
	}
}

// TestAuthFactorImportAllowlistIsLive fails on an allowlist entry that no
// factor file imports, so a dropped import leaves no stale grant.
func TestAuthFactorImportAllowlistIsLive(t *testing.T) {
	imports, err := authFactorImports(repoRoot, minAuthFactorSourceFiles)
	if err != nil {
		t.Fatal(err)
	}
	for _, stale := range staleAuthFactorImports(imports, allowedAuthFactorImports) {
		t.Errorf("no factor file imports %s: drop it from allowedAuthFactorImports", stale)
	}
}

// TestAuthFactorImportRefusal proves the refusals fire, and that an
// allowlist entry cannot grant pkg/auth or go-qrdb outside sdk/go.
func TestAuthFactorImportRefusal(t *testing.T) {
	for _, tc := range []struct {
		importPath string
		listed     bool
		refused    bool
	}{
		{importPath: "example.com/listed", listed: true},
		{importPath: "example.com/unlisted", refused: true},
		{importPath: xkmsAuthPkg, listed: true, refused: true},
		{importPath: xkmsAuthPkg + "/rbac", listed: true, refused: true},
		{importPath: xkmsAuthPkg + "_factors", listed: true},
		{importPath: qrdbModule, listed: true, refused: true},
		{importPath: qrdbModule + "/pkg/identity", listed: true, refused: true},
		{importPath: qrdbModule + "/sdk/gopher", listed: true, refused: true},
		{importPath: qrdbSDKPkg, listed: true},
		{importPath: qrdbSDKPkg + "/transport", listed: true},
		{importPath: qrdbSDKPkg + "/transport", refused: true},
	} {
		var allowed []string
		if tc.listed {
			allowed = []string{tc.importPath}
		}
		reason := authFactorImportRefusal(tc.importPath, allowed)
		if (reason != "") != tc.refused {
			t.Errorf("%s (listed %t): refusal %q, want refused %t", tc.importPath, tc.listed, reason, tc.refused)
		}
	}
}

// TestAuthFactorImportScan drives the scan over a small tree: test files are
// not read, a count under the floor and a missing tree are errors, and an
// unused allowlist entry is reported stale.
func TestAuthFactorImportScan(t *testing.T) {
	root := t.TempDir()
	if _, err := authFactorImports(root, 0); err == nil {
		t.Error("scan of a root without the factor trees passed")
	}
	for rel, src := range map[string]string{
		"pkg/factor/piv/a.go":        "package piv\n\nimport _ \"example.com/a\"\n",
		"pkg/factor/piv/a_test.go":   "package piv\n\nimport _ \"example.com/test\"\n",
		"pkg/auth_factors/b.go":      "//go:build never\n\npackage auth_factors\n\nimport _ \"example.com/b\"\n",
		"pkg/auth_factors/README.md": "not Go\n",
	} {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := authFactorImports(root, 3); err == nil {
		t.Error("scan of 2 files passed a floor of 3")
	}
	imports, err := authFactorImports(root, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(imports) != 2 ||
		!slices.Equal(imports["example.com/a"], []string{"pkg/factor/piv/a.go"}) ||
		!slices.Equal(imports["example.com/b"], []string{"pkg/auth_factors/b.go"}) {
		t.Errorf("scan found %v, want example.com/a and example.com/b, one file each", imports)
	}
	stale := staleAuthFactorImports(imports, []string{"example.com/a", "example.com/test"})
	if !slices.Equal(stale, []string{"example.com/test"}) {
		t.Errorf("stale entries %v, want example.com/test", stale)
	}
}

// authFactorImportRefusal returns why a factor file may not import
// importPath, or "" when it may.
func authFactorImportRefusal(importPath string, allowed []string) string {
	switch {
	case inPackageTree(importPath, xkmsAuthPkg):
		return "the factor packages hold no identity"
	case inPackageTree(importPath, qrdbModule) && !inPackageTree(importPath, qrdbSDKPkg):
		return "go-qrdb is reached only through its sdk/go"
	case !slices.Contains(allowed, importPath):
		return "not in allowedAuthFactorImports"
	}
	return ""
}

// inPackageTree reports whether importPath is tree or a package below it.
func inPackageTree(importPath, tree string) bool {
	return importPath == tree || strings.HasPrefix(importPath, tree+"/")
}

// staleAuthFactorImports returns the allowed entries that imports lacks.
func staleAuthFactorImports(imports map[string][]string, allowed []string) []string {
	var stale []string
	for _, importPath := range allowed {
		if len(imports[importPath]) == 0 {
			stale = append(stale, importPath)
		}
	}
	return stale
}

// authFactorImports parses the non-test .go files of authFactorTrees under
// root, whatever their build tags, and maps each import path to the files
// that import it. It fails when it parses fewer than minFiles files.
func authFactorImports(root string, minFiles int) (map[string][]string, error) {
	imports := map[string][]string{}
	parsed := 0
	fset := token.NewFileSet()
	for _, tree := range authFactorTrees {
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(tree)), func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			parsed++
			for _, spec := range file.Imports {
				importPath, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return fmt.Errorf("%s: import %s: %w", rel, spec.Path.Value, err)
				}
				imports[importPath] = append(imports[importPath], filepath.ToSlash(rel))
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("scan %s: %w", tree, err)
		}
	}
	if parsed < minFiles {
		return nil, fmt.Errorf("parsed %d non-test .go files in %s, want at least %d: wrong repository root?",
			parsed, strings.Join(authFactorTrees, " and "), minFiles)
	}
	return imports, nil
}
