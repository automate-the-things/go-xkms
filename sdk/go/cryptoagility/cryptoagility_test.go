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

package cryptoagility

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	pkgca "github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

func TestSDK_CryptoAgilityAliases(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sdk, src reflect.Type
	}{
		{"Name", reflect.TypeOf(Name("")), reflect.TypeOf(pkgca.Name(""))},
		{"Kind", reflect.TypeOf(Kind(0)), reflect.TypeOf(pkgca.Kind(0))},
		{"Class", reflect.TypeOf(Class(0)), reflect.TypeOf(pkgca.Class(0))},
		{"Identifier", reflect.TypeOf(Identifier{}), reflect.TypeOf(pkgca.Identifier{})},
		{"Set", reflect.TypeOf(Set(nil)), reflect.TypeOf(pkgca.Set(nil))},
		{"Suite", reflect.TypeOf(Suite{}), reflect.TypeOf(pkgca.Suite{})},
		{"Hybrid", reflect.TypeOf(Hybrid{}), reflect.TypeOf(pkgca.Hybrid{})},
		{"Registry", reflect.TypeOf(Registry("")), reflect.TypeOf(pkgca.Registry(""))},
		{"RegistryEntry", reflect.TypeOf(RegistryEntry{}), reflect.TypeOf(pkgca.RegistryEntry{})},
		{"Use", reflect.TypeOf(Use("")), reflect.TypeOf(pkgca.Use(""))},
		{"Policy", reflect.TypeOf(Policy{}), reflect.TypeOf(pkgca.Policy{})},
		{"UsePolicy", reflect.TypeOf(UsePolicy{}), reflect.TypeOf(pkgca.UsePolicy{})},
		{"Retirement", reflect.TypeOf(Retirement{}), reflect.TypeOf(pkgca.Retirement{})},
		{"Key", reflect.TypeOf(Key{}), reflect.TypeOf(pkgca.Key{})},
	} {
		if tc.sdk != tc.src {
			t.Errorf("%s: sdk type %v is not %v", tc.name, tc.sdk, tc.src)
		}
	}

	for _, tc := range []struct {
		name     string
		sdk, src any
	}{
		{"Identifiers", Identifiers, pkgca.Identifiers},
		{"Lookup", Lookup, pkgca.Lookup},
		{"ParseName", ParseName, pkgca.ParseName},
		{"ClassOf", ClassOf, pkgca.ClassOf},
		{"ParseSuite", ParseSuite, pkgca.ParseSuite},
		{"ParseHybrid", ParseHybrid, pkgca.ParseHybrid},
		{"NewSet", NewSet, pkgca.NewSet},
		{"Negotiate", Negotiate, pkgca.Negotiate},
		{"RegistryEntries", RegistryEntries, pkgca.RegistryEntries},
		{"ToRegistry", ToRegistry, pkgca.ToRegistry},
		{"FromRegistry", FromRegistry, pkgca.FromRegistry},
		{"Uses", Uses, pkgca.Uses},
		{"ParseUse", ParseUse, pkgca.ParseUse},
		{"Allowed", Allowed, pkgca.Allowed},
		{"Choose", Choose, pkgca.Choose},
		{"Strength", Strength, pkgca.Strength},
		{"StrengthWith", StrengthWith, pkgca.StrengthWith},
		{"RSAModulus", RSAModulus, pkgca.RSAModulus},
		{"HashOutput", HashOutput, pkgca.HashOutput},
	} {
		if reflect.TypeOf(tc.sdk) != reflect.TypeOf(tc.src) ||
			reflect.ValueOf(tc.sdk).Pointer() != reflect.ValueOf(tc.src).Pointer() {
			t.Errorf("%s is not pkg/cryptoagility.%s", tc.name, tc.name)
		}
	}

	for _, tc := range []struct {
		name     string
		sdk, src error
	}{
		{"ErrNoAllowedAlgorithm", ErrNoAllowedAlgorithm, pkgca.ErrNoAllowedAlgorithm},
		{"ErrAlgorithmRetired", ErrAlgorithmRetired, pkgca.ErrAlgorithmRetired},
		{"ErrUnknownAlgorithm", ErrUnknownAlgorithm, pkgca.ErrUnknownAlgorithm},
		{"ErrMalformedName", ErrMalformedName, pkgca.ErrMalformedName},
		{"ErrNoRegistryMapping", ErrNoRegistryMapping, pkgca.ErrNoRegistryMapping},
		{"ErrUnknownUse", ErrUnknownUse, pkgca.ErrUnknownUse},
		{"ErrInvalidPolicy", ErrInvalidPolicy, pkgca.ErrInvalidPolicy},
	} {
		if tc.sdk != tc.src {
			t.Errorf("%s is not the pkg/cryptoagility sentinel", tc.name)
		}
	}

	for _, tc := range []struct {
		name     string
		sdk, src any
	}{
		{"KindKeyAlgorithm", KindKeyAlgorithm, pkgca.KindKeyAlgorithm},
		{"KindCurve", KindCurve, pkgca.KindCurve},
		{"KindHash", KindHash, pkgca.KindHash},
		{"KindSignature", KindSignature, pkgca.KindSignature},
		{"KindAEAD", KindAEAD, pkgca.KindAEAD},
		{"KindKeyWrap", KindKeyWrap, pkgca.KindKeyWrap},
		{"KindSuite", KindSuite, pkgca.KindSuite},
		{"ClassNone", ClassNone, pkgca.ClassNone},
		{"ClassClassical", ClassClassical, pkgca.ClassClassical},
		{"ClassPostQuantum", ClassPostQuantum, pkgca.ClassPostQuantum},
		{"ClassHybrid", ClassHybrid, pkgca.ClassHybrid},
		{"RegistryJOSE", RegistryJOSE, pkgca.RegistryJOSE},
		{"RegistryCOSE", RegistryCOSE, pkgca.RegistryCOSE},
		{"RegistryX509", RegistryX509, pkgca.RegistryX509},
		{"RegistryTLS", RegistryTLS, pkgca.RegistryTLS},
		{"RegistryTPM", RegistryTPM, pkgca.RegistryTPM},
		{"RegistryLUKS2", RegistryLUKS2, pkgca.RegistryLUKS2},
		{"UseKeyReleaseWrap", UseKeyReleaseWrap, pkgca.UseKeyReleaseWrap},
		{"UseEvidenceBindingDigest", UseEvidenceBindingDigest, pkgca.UseEvidenceBindingDigest},
		{"UseMeasurementLogDigest", UseMeasurementLogDigest, pkgca.UseMeasurementLogDigest},
		{"UseImageLayerKeyWrap", UseImageLayerKeyWrap, pkgca.UseImageLayerKeyWrap},
		{"UseSignedDocument", UseSignedDocument, pkgca.UseSignedDocument},
		{"UseUnitCertificateKey", UseUnitCertificateKey, pkgca.UseUnitCertificateKey},
		{"UseUnitCertificateCurve", UseUnitCertificateCurve, pkgca.UseUnitCertificateCurve},
		{"UseServiceAccountToken", UseServiceAccountToken, pkgca.UseServiceAccountToken},
		{"UseStoredSecret", UseStoredSecret, pkgca.UseStoredSecret},
		{"UseKeyServiceWrap", UseKeyServiceWrap, pkgca.UseKeyServiceWrap},
	} {
		if tc.sdk != tc.src || reflect.TypeOf(tc.sdk) != reflect.TypeOf(tc.src) {
			t.Errorf("%s = %v (%T), want %v (%T)", tc.name, tc.sdk, tc.sdk, tc.src, tc.src)
		}
	}
}

// exportedNames returns the exported top-level identifiers declared in
// the non-test Go files of dir.
func exportedNames(t *testing.T, dir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	names := map[string]bool{}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok {
				if fd, ok := decl.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.IsExported() {
					names[fd.Name.Name] = true
				}
				continue
			}
			for _, spec := range gd.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name.IsExported() {
						names[s.Name.Name] = true
					}
				case *ast.ValueSpec:
					for _, n := range s.Names {
						if n.IsExported() {
							names[n.Name] = true
						}
					}
				}
			}
		}
	}
	return names
}

// TestSDK_CryptoAgilityExportsComplete keeps every exported symbol of
// pkg/cryptoagility re-exported here.
func TestSDK_CryptoAgilityExportsComplete(t *testing.T) {
	src := exportedNames(t, filepath.Join("..", "..", "..", "pkg", "cryptoagility"))
	sdk := exportedNames(t, ".")
	if len(src) == 0 {
		t.Fatal("no exported symbols found in pkg/cryptoagility")
	}
	for name := range src {
		if !sdk[name] {
			t.Errorf("pkg/cryptoagility.%s is not re-exported in sdk/go/cryptoagility", name)
		}
	}
}
