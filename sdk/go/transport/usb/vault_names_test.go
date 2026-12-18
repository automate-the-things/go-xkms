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

package usb_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// vaultCodeNames are the vault error codes, their sentinels and their
// encoder. They live in pkg/pairingproto; the SPEC row password-vault-usb
// names no SDK copy of them, so this package must not export them.
var vaultCodeNames = []string{
	"ErrorCodeVaultNotInitialized", "ErrVaultNotInitialized",
	"ErrorCodeVaultCredentialRejected", "ErrVaultCredentialRejected",
	"ErrorCodeVaultInvalidCredential", "ErrVaultInvalidCredential",
	"ErrorCodeVaultFactorNotFound", "ErrVaultFactorNotFound",
	"ErrorCodeVaultLastFactor", "ErrVaultLastFactor",
	"ErrorCodeVaultRecoveryFactor", "ErrVaultRecoveryFactor",
	"ErrorCodeVaultPasskeyExists", "ErrVaultPasskeyExists",
	"ErrorCodeVaultKeyExists", "ErrVaultKeyExists",
	"ErrorCodeVaultRelyingPartyMismatch", "ErrVaultRelyingPartyMismatch",
	"ErrorCodeVaultPasskeyUnavailable", "ErrVaultPasskeyUnavailable",
	"ErrorCodeVaultLocked", "ErrVaultLocked",
	"VaultErrorCode",
}

// TestVaultCodeNames_NotInSDK proves the SDK's USB transport declares none
// of the vault error codes, sentinels or their encoder: the package's
// non-test files declare no top-level name from vaultCodeNames.
func TestVaultCodeNames_NotInSDK(t *testing.T) {
	declared := packageDeclaredNames(t, ".")
	for _, name := range vaultCodeNames {
		if declared[name] {
			t.Errorf("sdk/go/transport/usb declares %s; it belongs to pkg/pairingproto only", name)
		}
	}
}

// packageDeclaredNames returns every top-level name the non-test Go files
// of dir declare: constants, variables, types and functions.
func packageDeclaredNames(t *testing.T, dir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	names := make(map[string]bool)
	fset := token.NewFileSet()
	parsed := 0
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, n), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", n, err)
		}
		parsed++
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					names[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch sp := spec.(type) {
					case *ast.ValueSpec:
						for _, ident := range sp.Names {
							names[ident.Name] = true
						}
					case *ast.TypeSpec:
						names[sp.Name.Name] = true
					}
				}
			}
		}
	}
	if parsed == 0 {
		t.Fatalf("no non-test Go files in %s", dir)
	}
	return names
}
