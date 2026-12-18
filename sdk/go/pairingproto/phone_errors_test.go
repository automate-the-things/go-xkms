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

	pkg "github.com/jeremyhahn/go-xkms/pkg/pairingproto"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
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

// TestPhoneErrorCodes_AreIdenticalToPkg proves each SDK re-export is the
// go-xkms symbol itself, so an errors.Is on an SDK sentinel matches what the
// transports return.
func TestPhoneErrorCodes_AreIdenticalToPkg(t *testing.T) {
	codes := map[string][2]int{
		"ErrorCodeVaultNotInitialized":       {pairingproto.ErrorCodeVaultNotInitialized, pkg.ErrorCodeVaultNotInitialized},
		"ErrorCodeVaultCredentialRejected":   {pairingproto.ErrorCodeVaultCredentialRejected, pkg.ErrorCodeVaultCredentialRejected},
		"ErrorCodeVaultInvalidCredential":    {pairingproto.ErrorCodeVaultInvalidCredential, pkg.ErrorCodeVaultInvalidCredential},
		"ErrorCodeVaultFactorNotFound":       {pairingproto.ErrorCodeVaultFactorNotFound, pkg.ErrorCodeVaultFactorNotFound},
		"ErrorCodeVaultLastFactor":           {pairingproto.ErrorCodeVaultLastFactor, pkg.ErrorCodeVaultLastFactor},
		"ErrorCodeVaultRecoveryFactor":       {pairingproto.ErrorCodeVaultRecoveryFactor, pkg.ErrorCodeVaultRecoveryFactor},
		"ErrorCodeVaultPasskeyExists":        {pairingproto.ErrorCodeVaultPasskeyExists, pkg.ErrorCodeVaultPasskeyExists},
		"ErrorCodeVaultKeyExists":            {pairingproto.ErrorCodeVaultKeyExists, pkg.ErrorCodeVaultKeyExists},
		"ErrorCodeVaultRelyingPartyMismatch": {pairingproto.ErrorCodeVaultRelyingPartyMismatch, pkg.ErrorCodeVaultRelyingPartyMismatch},
		"ErrorCodeVaultPasskeyUnavailable":   {pairingproto.ErrorCodeVaultPasskeyUnavailable, pkg.ErrorCodeVaultPasskeyUnavailable},
		"ErrorCodeVaultLocked":               {pairingproto.ErrorCodeVaultLocked, pkg.ErrorCodeVaultLocked},
		"ErrorCodeKeyGenerationFailed":       {pairingproto.ErrorCodeKeyGenerationFailed, pkg.ErrorCodeKeyGenerationFailed},
		"ErrorCodeSigningFailed":             {pairingproto.ErrorCodeSigningFailed, pkg.ErrorCodeSigningFailed},
		"ErrorCodeEncryptionFailed":          {pairingproto.ErrorCodeEncryptionFailed, pkg.ErrorCodeEncryptionFailed},
		"ErrorCodeStrongBoxUnavailable":      {pairingproto.ErrorCodeStrongBoxUnavailable, pkg.ErrorCodeStrongBoxUnavailable},
		"ErrorCodeSessionExpired":            {pairingproto.ErrorCodeSessionExpired, pkg.ErrorCodeSessionExpired},
		"ErrorCodeRateLimited":               {pairingproto.ErrorCodeRateLimited, pkg.ErrorCodeRateLimited},
		"ErrorCodeExportFailed":              {pairingproto.ErrorCodeExportFailed, pkg.ErrorCodeExportFailed},
		"ErrorCodeDeviceAttestationRequired": {pairingproto.ErrorCodeDeviceAttestationRequired, pkg.ErrorCodeDeviceAttestationRequired},
		"ErrorCodePINRequired":               {pairingproto.ErrorCodePINRequired, pkg.ErrorCodePINRequired},
		"ErrorCodePINIncorrect":              {pairingproto.ErrorCodePINIncorrect, pkg.ErrorCodePINIncorrect},
		"ErrorCodePINLocked":                 {pairingproto.ErrorCodePINLocked, pkg.ErrorCodePINLocked},
	}
	for name, v := range codes {
		if v[0] != v[1] {
			t.Errorf("pairingproto.%s = %d, want %d", name, v[0], v[1])
		}
	}

	sentinels := map[string][2]error{
		"ErrVaultNotInitialized":       {pairingproto.ErrVaultNotInitialized, pkg.ErrVaultNotInitialized},
		"ErrVaultCredentialRejected":   {pairingproto.ErrVaultCredentialRejected, pkg.ErrVaultCredentialRejected},
		"ErrVaultInvalidCredential":    {pairingproto.ErrVaultInvalidCredential, pkg.ErrVaultInvalidCredential},
		"ErrVaultFactorNotFound":       {pairingproto.ErrVaultFactorNotFound, pkg.ErrVaultFactorNotFound},
		"ErrVaultLastFactor":           {pairingproto.ErrVaultLastFactor, pkg.ErrVaultLastFactor},
		"ErrVaultRecoveryFactor":       {pairingproto.ErrVaultRecoveryFactor, pkg.ErrVaultRecoveryFactor},
		"ErrVaultPasskeyExists":        {pairingproto.ErrVaultPasskeyExists, pkg.ErrVaultPasskeyExists},
		"ErrVaultKeyExists":            {pairingproto.ErrVaultKeyExists, pkg.ErrVaultKeyExists},
		"ErrVaultRelyingPartyMismatch": {pairingproto.ErrVaultRelyingPartyMismatch, pkg.ErrVaultRelyingPartyMismatch},
		"ErrVaultPasskeyUnavailable":   {pairingproto.ErrVaultPasskeyUnavailable, pkg.ErrVaultPasskeyUnavailable},
		"ErrVaultLocked":               {pairingproto.ErrVaultLocked, pkg.ErrVaultLocked},
		"ErrKeyGenerationFailed":       {pairingproto.ErrKeyGenerationFailed, pkg.ErrKeyGenerationFailed},
		"ErrSigningFailed":             {pairingproto.ErrSigningFailed, pkg.ErrSigningFailed},
		"ErrEncryptionFailed":          {pairingproto.ErrEncryptionFailed, pkg.ErrEncryptionFailed},
		"ErrStrongBoxUnavailable":      {pairingproto.ErrStrongBoxUnavailable, pkg.ErrStrongBoxUnavailable},
		"ErrSessionExpired":            {pairingproto.ErrSessionExpired, pkg.ErrSessionExpired},
		"ErrRateLimited":               {pairingproto.ErrRateLimited, pkg.ErrRateLimited},
		"ErrExportFailed":              {pairingproto.ErrExportFailed, pkg.ErrExportFailed},
		"ErrDeviceAttestationRequired": {pairingproto.ErrDeviceAttestationRequired, pkg.ErrDeviceAttestationRequired},
		"ErrPINRequired":               {pairingproto.ErrPINRequired, pkg.ErrPINRequired},
		"ErrPINIncorrect":              {pairingproto.ErrPINIncorrect, pkg.ErrPINIncorrect},
		"ErrPINLocked":                 {pairingproto.ErrPINLocked, pkg.ErrPINLocked},
	}
	for name, v := range sentinels {
		if v[0] != v[1] {
			t.Errorf("pairingproto.%s is not pkg.%s", name, name)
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
