package buildgates

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The authentication-factor packages prove possession of a factor. Users,
// roles and sessions belong to pkg/auth, which they never import.
const (
	xkmsModule       = "github.com/jeremyhahn/go-xkms"
	xkmsIdentityTree = xkmsModule + "/pkg/auth"
	qrdbModule       = "github.com/jeremyhahn/go-qrdb"
	qrdbSDKTree      = qrdbModule + "/sdk/go"
)

// authFactorTrees are the package trees the boundary covers, each with a
// floor on the number of non-test .go files the walk parses below it, so a
// wrong repository root or a moved tree fails rather than passes.
var authFactorTrees = map[string]int{
	"pkg/factor":       12,
	"pkg/auth_factors": 4,
}

// authFactorImport grants one import path to the package trees that use it.
type authFactorImport struct {
	path   string
	trees  []string // slash paths relative to the repository root
	reason string
}

// allowedAuthFactorImports is the reviewed list of packages outside the
// standard library that the factor packages import. pkg/auth and everything
// of go-qrdb outside sdk/go are refused even when listed here.
var allowedAuthFactorImports = []authFactorImport{
	{"github.com/go-webauthn/webauthn/protocol", []string{"pkg/factor/fido2", "pkg/auth_factors"},
		"parses WebAuthn assertions and attestations"},
	{"github.com/go-webauthn/webauthn/protocol/webauthncbor", []string{"pkg/factor/fido2"},
		"encodes a decoy's COSE key"},
	{"github.com/go-webauthn/webauthn/protocol/webauthncose", []string{"pkg/factor/fido2"},
		"parses COSE keys and verifies their signatures"},
	{"github.com/google/uuid", []string{"pkg/factor/internal/decoy"},
		"formats a decoy's derived enrollment id"},
	{qrdbSDKTree, []string{"pkg/factor", "pkg/auth_factors"},
		"the factor plugin, enrollment and challenge types the factors implement"},
	{qrdbSDKTree + "/transport", []string{"pkg/auth_factors"},
		"the factor verifier types the adapters implement"},
	{xkmsModule + "/pkg/ca", []string{"pkg/factor/piv"},
		"issues the self-signed certificate of a PIV enrollment"},
	{xkmsModule + "/pkg/factor/fido2", []string{"pkg/factor"},
		"a factor the registry composes"},
	{xkmsModule + "/pkg/factor/internal/challenge", []string{"pkg/factor"},
		"the challenge message the factors share"},
	{xkmsModule + "/pkg/factor/internal/decoy", []string{"pkg/factor"},
		"the decoy derivation the factors share"},
	{xkmsModule + "/pkg/factor/mtls", []string{"pkg/factor"},
		"a factor the registry composes"},
	{xkmsModule + "/pkg/factor/pkcs11", []string{"pkg/factor"},
		"a factor the registry composes"},
	{xkmsModule + "/pkg/factor/piv", []string{"pkg/factor"},
		"a factor the registry composes"},
	{xkmsModule + "/pkg/fido2", []string{"pkg/factor/fido2"},
		"drives a local CTAP2 authenticator"},
	{xkmsModule + "/pkg/pivcert", []string{"pkg/factor/piv", "pkg/auth_factors"},
		"PIV slots and certificate chain verification"},
	{xkmsModule + "/pkg/types", []string{"pkg/factor/piv"},
		"the RSA key size floor"},
	// An identity package: it holds users, sessions and token generators.
	// pkg/auth_factors/webauthn.go is an adapter over its Service and uses
	// its User, its account standing check and its user handles.
	{xkmsModule + "/pkg/webauthn", []string{"pkg/auth_factors"},
		"IDENTITY PACKAGE, existing breach: the FIDO2 adapter wraps the WebAuthn service and reads its users"},
	{xkmsModule + "/pkg/xkms", []string{"pkg/factor"},
		"the PIV key generator interface and its software implementation"},
	{xkmsModule + "/sdk/go/secure", []string{"pkg/factor/fido2"},
		"holds the authenticator PIN in wiped memory"},
}

// TestAuthFactorPackagesHoldNoIdentity fails when a non-test file of the
// factor packages imports a package outside the reviewed list. It covers
// direct imports only: what an allowed package itself imports is not checked.
func TestAuthFactorPackagesHoldNoIdentity(t *testing.T) {
	var problems []string
	for rel, imports := range authFactorImports(t) {
		for _, importPath := range imports {
			if refusal := authFactorImportRefusal(rel, importPath, allowedAuthFactorImports); refusal != "" {
				problems = append(problems, rel+": "+importPath+": "+refusal)
			}
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		t.Fatalf("the auth-factor packages prove possession of a factor and hold no identity (docs/auth-factors/engineering.md):\n%s", strings.Join(problems, "\n"))
	}
}

// TestAuthFactorImportAllowlistIsLive fails on a grant no file uses any
// more, so a dropped import leaves no stale entry.
func TestAuthFactorImportAllowlistIsLive(t *testing.T) {
	for _, stale := range staleAuthFactorImports(authFactorImports(t), allowedAuthFactorImports) {
		t.Errorf("%s: drop it from allowedAuthFactorImports", stale)
	}
}

func TestAuthFactorImportRefusal(t *testing.T) {
	const unknown = "example.com/identity/users"
	// The list grants the refused trees too: a grant must not open them.
	allowed := []authFactorImport{
		{xkmsModule + "/pkg/pivcert", []string{"pkg/factor/piv"}, "test"},
		{qrdbSDKTree, []string{"pkg/factor"}, "test"},
		{qrdbSDKTree + "/transport", []string{"pkg/auth_factors"}, "test"},
		{xkmsIdentityTree, []string{"pkg/factor"}, "test"},
		{xkmsIdentityTree + "/token", []string{"pkg/factor"}, "test"},
		{qrdbModule + "/pkg/users", []string{"pkg/factor"}, "test"},
	}
	const (
		identity = "go-xkms identity package"
		notSDK   = "outside go-qrdb's sdk/go"
		unlisted = "not in allowedAuthFactorImports"
	)
	tests := []struct {
		name       string
		file       string
		importPath string
		want       string // part of the refusal; empty when allowed
	}{
		{"standard library", "pkg/factor/registry.go", "crypto/x509", ""},
		{"listed for the file's tree", "pkg/factor/piv/factor.go", xkmsModule + "/pkg/pivcert", ""},
		{"listed for a parent tree", "pkg/factor/piv/factor.go", qrdbSDKTree, ""},
		{"listed go-qrdb SDK subpackage", "pkg/auth_factors/piv.go", qrdbSDKTree + "/transport", ""},
		{"listed for another tree", "pkg/factor/mtls/factor.go", xkmsModule + "/pkg/pivcert", unlisted},
		{"tree name is only a prefix", "pkg/factor/pivother/factor.go", xkmsModule + "/pkg/pivcert", unlisted},
		{"identity package", "pkg/factor/registry.go", xkmsIdentityTree, identity},
		{"below the identity package", "pkg/factor/registry.go", xkmsIdentityTree + "/token", identity},
		{"identity path is only a prefix", "pkg/factor/registry.go", xkmsModule + "/pkg/auth_factors", unlisted},
		{"go-qrdb internal package", "pkg/factor/registry.go", qrdbModule + "/pkg/users", notSDK},
		{"go-qrdb SDK path is only a prefix", "pkg/factor/registry.go", qrdbSDKTree + "other", notSDK},
		{"unlisted go-qrdb SDK subpackage", "pkg/factor/registry.go", qrdbSDKTree + "/server", unlisted},
		{"unknown third-party module", "pkg/factor/registry.go", unknown, unlisted},
		{"cgo", "pkg/factor/registry.go", "C", unlisted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := authFactorImportRefusal(tt.file, tt.importPath, allowed)
			if (got == "") != (tt.want == "") || !strings.Contains(got, tt.want) {
				t.Errorf("authFactorImportRefusal(%q, %q) = %q, want %q", tt.file, tt.importPath, got, tt.want)
			}
		})
	}
}

func TestAuthFactorStaleImports(t *testing.T) {
	imports := map[string][]string{
		"pkg/factor/piv/factor.go": {"crypto", "example.com/used"},
	}
	allowed := []authFactorImport{
		{"example.com/used", []string{"pkg/factor/piv", "pkg/auth_factors"}, "test"},
		{"example.com/unused", []string{"pkg/factor"}, "test"},
	}
	got := strings.Join(staleAuthFactorImports(imports, allowed), "\n")
	want := "no file below pkg/auth_factors imports example.com/used\n" +
		"no file below pkg/factor imports example.com/unused"
	if got != want {
		t.Errorf("staleAuthFactorImports = %q, want %q", got, want)
	}
}

// authFactorImportRefusal judges one direct import of the file rel, a slash
// path relative to the repository root. It returns why the import is
// refused, or "" when it is allowed.
func authFactorImportRefusal(rel, importPath string, allowed []authFactorImport) string {
	first, _, _ := strings.Cut(importPath, "/")
	switch {
	case importPath != "C" && !strings.Contains(first, "."):
		return "" // standard library: its paths have no dot in the first element
	case inTree(importPath, xkmsIdentityTree):
		return "go-xkms identity package"
	case inTree(importPath, qrdbModule) && !inTree(importPath, qrdbSDKTree):
		return "outside go-qrdb's sdk/go"
	}
	for _, entry := range allowed {
		if entry.path != importPath {
			continue
		}
		for _, tree := range entry.trees {
			if inTree(rel, tree) {
				return ""
			}
		}
	}
	return "not in allowedAuthFactorImports for this package"
}

// staleAuthFactorImports returns one line for each path and tree of allowed
// that no file in imports uses.
func staleAuthFactorImports(imports map[string][]string, allowed []authFactorImport) []string {
	var stale []string
	for _, entry := range allowed {
		for _, tree := range entry.trees {
			if !treeImports(imports, tree, entry.path) {
				stale = append(stale, "no file below "+tree+" imports "+entry.path)
			}
		}
	}
	return stale
}

// treeImports reports whether a file below tree imports importPath.
func treeImports(imports map[string][]string, tree, importPath string) bool {
	for rel, paths := range imports {
		if !inTree(rel, tree) {
			continue
		}
		for _, p := range paths {
			if p == importPath {
				return true
			}
		}
	}
	return false
}

// inTree reports whether the slash path p is tree or lies below it.
func inTree(p, tree string) bool {
	return p == tree || strings.HasPrefix(p, tree+"/")
}

// authFactorImports parses every non-test .go file below authFactorTrees,
// whatever its build tags, and returns its import paths keyed by slash path
// relative to the repository root.
func authFactorImports(t *testing.T) map[string][]string {
	t.Helper()
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}
	imports := map[string][]string{}
	fset := token.NewFileSet()
	for tree, floor := range authFactorTrees {
		parsed := 0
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
			paths := make([]string, 0, len(file.Imports))
			for _, spec := range file.Imports {
				importPath, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return err
				}
				paths = append(paths, importPath)
			}
			imports[filepath.ToSlash(rel)] = paths
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", tree, err)
		}
		if parsed < floor {
			t.Fatalf("parsed %d non-test .go files below %s, want at least %d: wrong repository root or moved tree?", parsed, tree, floor)
		}
	}
	return imports
}
