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

package pairingproto_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// phoneAndVaultNames lists, code by code, the wire code and the sentinel of
// every refusal a phone can answer with from the vault block (-32044 down)
// and the phone-only block (#2406, -32055 down).
var phoneAndVaultNames = [][2]string{
	{"ErrorCodeVaultNotInitialized", "ErrVaultNotInitialized"},
	{"ErrorCodeVaultCredentialRejected", "ErrVaultCredentialRejected"},
	{"ErrorCodeVaultInvalidCredential", "ErrVaultInvalidCredential"},
	{"ErrorCodeVaultFactorNotFound", "ErrVaultFactorNotFound"},
	{"ErrorCodeVaultLastFactor", "ErrVaultLastFactor"},
	{"ErrorCodeVaultRecoveryFactor", "ErrVaultRecoveryFactor"},
	{"ErrorCodeVaultPasskeyExists", "ErrVaultPasskeyExists"},
	{"ErrorCodeVaultKeyExists", "ErrVaultKeyExists"},
	{"ErrorCodeVaultRelyingPartyMismatch", "ErrVaultRelyingPartyMismatch"},
	{"ErrorCodeVaultPasskeyUnavailable", "ErrVaultPasskeyUnavailable"},
	{"ErrorCodeVaultLocked", "ErrVaultLocked"},
	{"ErrorCodeKeyGenerationFailed", "ErrKeyGenerationFailed"},
	{"ErrorCodeSigningFailed", "ErrSigningFailed"},
	{"ErrorCodeEncryptionFailed", "ErrEncryptionFailed"},
	{"ErrorCodeStrongBoxUnavailable", "ErrStrongBoxUnavailable"},
	{"ErrorCodeSessionExpired", "ErrSessionExpired"},
	{"ErrorCodeRateLimited", "ErrRateLimited"},
	{"ErrorCodeExportFailed", "ErrExportFailed"},
	{"ErrorCodeDeviceAttestationRequired", "ErrDeviceAttestationRequired"},
	{"ErrorCodePINRequired", "ErrPINRequired"},
	{"ErrorCodePINIncorrect", "ErrPINIncorrect"},
	{"ErrorCodePINLocked", "ErrPINLocked"},
}

// TestPhoneErrorCodes_InSDK proves the SDK re-exports the wire code and the
// sentinel of every vault and phone-only refusal, so an SDK caller can tell
// them apart with errors.Is.
func TestPhoneErrorCodes_InSDK(t *testing.T) {
	declared := sdkDeclaredNames(t)
	for _, pair := range phoneAndVaultNames {
		for _, name := range pair {
			if !declared[name] {
				t.Errorf("sdk/go/pairingproto does not declare %s", name)
			}
		}
	}
}

// sdkDeclaredNames returns every constant and variable name declared in the
// SDK's pairingproto.go.
func sdkDeclaredNames(t *testing.T) map[string]bool {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "pairingproto.go", nil, 0)
	if err != nil {
		t.Fatalf("parse pairingproto.go: %v", err)
	}
	names := make(map[string]bool)
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || (gen.Tok != token.CONST && gen.Tok != token.VAR) {
			continue
		}
		for _, spec := range gen.Specs {
			if vs, ok := spec.(*ast.ValueSpec); ok {
				for _, ident := range vs.Names {
					names[ident.Name] = true
				}
			}
		}
	}
	return names
}
