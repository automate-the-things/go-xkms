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
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	pkg "github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/staticpw"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport/usb"
)

// vaultNames lists, code by code, the wire code and the sentinel of every
// refusal a phone can answer with from the vault block (-32044 down).
var vaultNames = [][2]string{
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
}

// TestVaultNames_InSDK proves the SDK's USB transport re-exports the wire
// code and the sentinel of every vault refusal, so an SDK caller can tell
// them apart with errors.Is.
func TestVaultNames_InSDK(t *testing.T) {
	declared := sdkDeclaredNames(t)
	for _, pair := range vaultNames {
		for _, name := range pair {
			if !declared[name] {
				t.Errorf("sdk/go/transport/usb does not declare %s", name)
			}
		}
	}
}

// TestVaultNames_AreIdenticalToPkg proves each SDK re-export is the go-xkms
// symbol itself, so an errors.Is on an SDK sentinel matches what the
// transport returns.
func TestVaultNames_AreIdenticalToPkg(t *testing.T) {
	codes := map[string][2]int{
		"ErrorCodeVaultNotInitialized":       {usb.ErrorCodeVaultNotInitialized, pkg.ErrorCodeVaultNotInitialized},
		"ErrorCodeVaultCredentialRejected":   {usb.ErrorCodeVaultCredentialRejected, pkg.ErrorCodeVaultCredentialRejected},
		"ErrorCodeVaultInvalidCredential":    {usb.ErrorCodeVaultInvalidCredential, pkg.ErrorCodeVaultInvalidCredential},
		"ErrorCodeVaultFactorNotFound":       {usb.ErrorCodeVaultFactorNotFound, pkg.ErrorCodeVaultFactorNotFound},
		"ErrorCodeVaultLastFactor":           {usb.ErrorCodeVaultLastFactor, pkg.ErrorCodeVaultLastFactor},
		"ErrorCodeVaultRecoveryFactor":       {usb.ErrorCodeVaultRecoveryFactor, pkg.ErrorCodeVaultRecoveryFactor},
		"ErrorCodeVaultPasskeyExists":        {usb.ErrorCodeVaultPasskeyExists, pkg.ErrorCodeVaultPasskeyExists},
		"ErrorCodeVaultKeyExists":            {usb.ErrorCodeVaultKeyExists, pkg.ErrorCodeVaultKeyExists},
		"ErrorCodeVaultRelyingPartyMismatch": {usb.ErrorCodeVaultRelyingPartyMismatch, pkg.ErrorCodeVaultRelyingPartyMismatch},
		"ErrorCodeVaultPasskeyUnavailable":   {usb.ErrorCodeVaultPasskeyUnavailable, pkg.ErrorCodeVaultPasskeyUnavailable},
		"ErrorCodeVaultLocked":               {usb.ErrorCodeVaultLocked, pkg.ErrorCodeVaultLocked},
	}
	for name, v := range codes {
		if v[0] != v[1] {
			t.Errorf("usb.%s = %d, want %d", name, v[0], v[1])
		}
	}

	sentinels := map[string][2]error{
		"ErrVaultNotInitialized":       {usb.ErrVaultNotInitialized, pkg.ErrVaultNotInitialized},
		"ErrVaultCredentialRejected":   {usb.ErrVaultCredentialRejected, pkg.ErrVaultCredentialRejected},
		"ErrVaultInvalidCredential":    {usb.ErrVaultInvalidCredential, pkg.ErrVaultInvalidCredential},
		"ErrVaultFactorNotFound":       {usb.ErrVaultFactorNotFound, pkg.ErrVaultFactorNotFound},
		"ErrVaultLastFactor":           {usb.ErrVaultLastFactor, pkg.ErrVaultLastFactor},
		"ErrVaultRecoveryFactor":       {usb.ErrVaultRecoveryFactor, pkg.ErrVaultRecoveryFactor},
		"ErrVaultPasskeyExists":        {usb.ErrVaultPasskeyExists, pkg.ErrVaultPasskeyExists},
		"ErrVaultKeyExists":            {usb.ErrVaultKeyExists, pkg.ErrVaultKeyExists},
		"ErrVaultRelyingPartyMismatch": {usb.ErrVaultRelyingPartyMismatch, pkg.ErrVaultRelyingPartyMismatch},
		"ErrVaultPasskeyUnavailable":   {usb.ErrVaultPasskeyUnavailable, pkg.ErrVaultPasskeyUnavailable},
		"ErrVaultLocked":               {usb.ErrVaultLocked, pkg.ErrVaultLocked},
	}
	for name, v := range sentinels {
		if v[0] != v[1] {
			t.Errorf("usb.%s is not pkg.%s", name, name)
		}
	}
}

// TestVaultErrorCode_InSDK proves an SDK caller that embeds the vault can
// encode the vault's own refusals to their wire codes: VaultErrorCode is
// re-exported and maps the vault's typed errors, wrapped or not, and the
// vault sentinels to their vault codes, and nothing else.
func TestVaultErrorCode_InSDK(t *testing.T) {
	if !sdkDeclaredNames(t)["VaultErrorCode"] {
		t.Fatal("sdk/go/transport/usb does not declare VaultErrorCode")
	}

	cases := []struct {
		name string
		err  error
		code int
		ok   bool
	}{
		{"vault locked", staticpw.ErrStoreLocked, usb.ErrorCodeVaultLocked, true},
		{"wrapped credential rejected", fmt.Errorf("unlock: %w", staticpw.ErrVaultCredentialRejected), usb.ErrorCodeVaultCredentialRejected, true},
		{"last factor", staticpw.ErrVaultLastFactor, usb.ErrorCodeVaultLastFactor, true},
		{"sdk sentinel", usb.ErrVaultPasskeyExists, usb.ErrorCodeVaultPasskeyExists, true},
		{"other error", errors.New("disk full"), 0, false},
		{"nil", nil, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, ok := usb.VaultErrorCode(tc.err)
			if code != tc.code || ok != tc.ok {
				t.Errorf("VaultErrorCode(%v) = %d, %v; want %d, %v", tc.err, code, ok, tc.code, tc.ok)
			}
		})
	}
}

// sdkDeclaredNames returns every constant and variable name declared in the
// SDK's transport.go.
func sdkDeclaredNames(t *testing.T) map[string]bool {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "transport.go", nil, 0)
	if err != nil {
		t.Fatalf("parse transport.go: %v", err)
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
