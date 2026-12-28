// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package pairingproto

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// TestNoPasswordVaultNames pins that the SDK's pairingproto carries no
// password-vault names: the vault's SDK surface is sdk/go/transport/usb,
// the path the password-vault-usb row names.
func TestNoPasswordVaultNames(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "pairingproto.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse pairingproto.go: %v", err)
	}
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok {
			if fn, isFn := decl.(*ast.FuncDecl); isFn && fn.Name.IsExported() && strings.Contains(fn.Name.Name, "Vault") {
				t.Errorf("sdk/go/pairingproto exports %s", fn.Name.Name)
			}
			continue
		}
		for _, spec := range gen.Specs {
			switch sp := spec.(type) {
			case *ast.ValueSpec:
				for _, name := range sp.Names {
					if name.IsExported() && strings.Contains(name.Name, "Vault") {
						t.Errorf("sdk/go/pairingproto exports %s", name.Name)
					}
				}
			case *ast.TypeSpec:
				if sp.Name.IsExported() && strings.Contains(sp.Name.Name, "Vault") {
					t.Errorf("sdk/go/pairingproto exports %s", sp.Name.Name)
				}
			}
		}
	}
}

// phoneOnlyNames are the phone-only error codes (#2406) and their sentinels.
// Their wire numbers live in the protocol registry, pkg/pairingproto; no SPEC
// row names an SDK copy of them, so this package must not export them.
var phoneOnlyNames = []string{
	"ErrorCodeKeyGenerationFailed", "ErrKeyGenerationFailed",
	"ErrorCodeSigningFailed", "ErrSigningFailed",
	"ErrorCodeEncryptionFailed", "ErrEncryptionFailed",
	"ErrorCodeStrongBoxUnavailable", "ErrStrongBoxUnavailable",
	"ErrorCodeSessionExpired",
	"ErrorCodeRateLimited", "ErrRateLimited",
	"ErrorCodeExportFailed", "ErrExportFailed",
	"ErrorCodeDeviceAttestationRequired", "ErrDeviceAttestationRequired",
	"ErrorCodePINRequired", "ErrPINRequired",
	"ErrorCodePINIncorrect", "ErrPINIncorrect",
	"ErrorCodePINLocked", "ErrPINLocked",
}

// TestNoPhoneOnlyErrorNames pins that the SDK's pairingproto declares none of
// the phone-only error codes or their sentinels.
func TestNoPhoneOnlyErrorNames(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "pairingproto.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse pairingproto.go: %v", err)
	}
	declared := make(map[string]bool)
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gen.Specs {
			if sp, isValue := spec.(*ast.ValueSpec); isValue {
				for _, name := range sp.Names {
					declared[name.Name] = true
				}
			}
		}
	}
	if !declared["ErrorCodeUserCancelled"] {
		t.Fatal("pairingproto.go declares no ErrorCodeUserCancelled: the scan read nothing")
	}
	for _, name := range phoneOnlyNames {
		if declared[name] {
			t.Errorf("sdk/go/pairingproto exports %s; it belongs to pkg/pairingproto only", name)
		}
	}
}

// usbSpecRowNames are the names the pairingproto-usb-export SPEC row
// (#3669) adds to the SDK, and the only names usb.go may export.
var usbSpecRowNames = []string{
	"USBTransport", "USBTransportConfig", "DefaultUSBTransportConfig", "NewUSBTransport",
	"ErrUSBUnavailable",
	"XKeyAOAManufacturer", "XKeyAOAModel", "XKeyAOADescription", "XKeyAOAVersion",
}

// TestUSBExports_AreTheSpecRowNames pins that usb.go exports exactly the
// names of the pairingproto-usb-export row: none missing, none extra.
func TestUSBExports_AreTheSpecRowNames(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "usb.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse usb.go: %v", err)
	}
	exported := make(map[string]bool)
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name.IsExported() {
				exported[d.Name.Name] = true
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch sp := spec.(type) {
				case *ast.ValueSpec:
					for _, name := range sp.Names {
						if name.IsExported() {
							exported[name.Name] = true
						}
					}
				case *ast.TypeSpec:
					if sp.Name.IsExported() {
						exported[sp.Name.Name] = true
					}
				}
			}
		}
	}
	want := make(map[string]bool, len(usbSpecRowNames))
	for _, name := range usbSpecRowNames {
		want[name] = true
		if !exported[name] {
			t.Errorf("usb.go does not export %s", name)
		}
	}
	for name := range exported {
		if !want[name] {
			t.Errorf("usb.go exports %s, which the pairingproto-usb-export row does not name", name)
		}
	}
}
