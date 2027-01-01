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
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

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
		{"ParseClass", ParseClass, pkgca.ParseClass},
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
		{"KindKeyExchangeGroup", KindKeyExchangeGroup, pkgca.KindKeyExchangeGroup},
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
		{"UseStateDataKey", UseStateDataKey, pkgca.UseStateDataKey},
		{"UseStoredSecret", UseStoredSecret, pkgca.UseStoredSecret},
		{"UseKeyServiceWrap", UseKeyServiceWrap, pkgca.UseKeyServiceWrap},
		{"UseChannelKeyExchange", UseChannelKeyExchange, pkgca.UseChannelKeyExchange},
		{"UseSeedSignature", UseSeedSignature, pkgca.UseSeedSignature},
		{"UseDevicePolicyStatement", UseDevicePolicyStatement, pkgca.UseDevicePolicyStatement},
		{"UseReferenceValue", UseReferenceValue, pkgca.UseReferenceValue},
		{"UseKeyServiceSignature", UseKeyServiceSignature, pkgca.UseKeyServiceSignature},
		{"UseDPoPProof", UseDPoPProof, pkgca.UseDPoPProof},
		{"UseAccessTokenSignature", UseAccessTokenSignature, pkgca.UseAccessTokenSignature},
		{"UseIDTokenSignature", UseIDTokenSignature, pkgca.UseIDTokenSignature},
		{"UseImageSignature", UseImageSignature, pkgca.UseImageSignature},
		{"UseProvenanceSignature", UseProvenanceSignature, pkgca.UseProvenanceSignature},
		{"UsePackageSignature", UsePackageSignature, pkgca.UsePackageSignature},
		{"UseIPsecKeyExchange", UseIPsecKeyExchange, pkgca.UseIPsecKeyExchange},
		{"UseIPsecAuthentication", UseIPsecAuthentication, pkgca.UseIPsecAuthentication},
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

// TestSDK_CryptoAgilityKeyAPI drives the key-filtered API through the SDK
// names: a Key from a public key, the allowed set under it, the default
// sources and the LUKS2 identifiers.
func TestSDK_CryptoAgilityKeyAPI(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := KeyFromPublic(pub)
	if err != nil {
		t.Fatal(err)
	}
	if want := (&Key{Algorithm: "Ed25519"}); !reflect.DeepEqual(key, want) {
		t.Errorf("KeyFromPublic(Ed25519) = %+v, want %+v", key, want)
	}
	supported := NewSet("Ed25519", "ECDSA-SHA256")
	allowed, err := Allowed(UseTransparencyLogSignature, supported, nil, nil, key)
	if err != nil || len(allowed) != 1 || !allowed.Contains("Ed25519") {
		t.Errorf("allowed under an Ed25519 key = %v, %v", allowed, err)
	}
	if _, err := KeyFromPublic(nil); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("KeyFromPublic(nil) err = %v, want ErrInvalidKey", err)
	}
	for u, want := range map[Use]DefaultSource{
		UseLUKS2Cipher:                DefaultFromFormat,
		UseCertificateIssuerSignature: DefaultFromKey,
		UseStoredSecret:               DefaultFromName,
	} {
		if got := u.DefaultSource(); got != want {
			t.Errorf("%s: default source %v, want %v", u, got, want)
		}
	}
	if _, err := Choose(UseLUKS2Cipher, NewSet("aes-xts-plain64"), nil, nil, nil); !errors.Is(err, ErrFormatDefault) {
		t.Errorf("Choose LUKS2 cipher err = %v, want ErrFormatDefault", err)
	}
	if len(LUKS2Identifiers()) == 0 {
		t.Error("no LUKS2 identifiers")
	}
	if len(FormatIdentifiers()) <= len(LUKS2Identifiers()) {
		t.Error("no ocicrypt identifier among the format identifiers")
	}
	for _, k := range []Kind{KindLUKS2Cipher, KindLUKS2KeySize, KindLUKS2KDF, KindLUKS2Integrity, KindOCICryptCipher} {
		if k.String() == "" {
			t.Errorf("kind %d has no name", int(k))
		}
	}
	for _, u := range []Use{UseImageLayerCipher, UseLUKS2KeySize, UseLUKS2KDF, UseLUKS2Integrity} {
		if _, err := ParseUse(string(u)); err != nil {
			t.Error(err)
		}
	}
}

// TestSDK_IPsecKeyExchangeRefusesRSA: a direct check of a policy on the
// key exchange refuses a name that is no key exchange, and a policy that
// lists it is invalid.
func TestSDK_IPsecKeyExchangeRefusesRSA(t *testing.T) {
	limit := &Policy{Uses: []UsePolicy{{Use: UseIPsecKeyExchange, MinStrength: 112}}}
	if err := Permit(UseIPsecKeyExchange, "RSA", limit, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Errorf("Permit(RSA) err = %v, want ErrNoAllowedAlgorithm", err)
	}
	listed := &Policy{Uses: []UsePolicy{{Use: UseIPsecKeyExchange, Allowed: []Name{"RSA"}}}}
	if err := listed.Validate(); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Errorf("a policy that allows RSA: err = %v, want ErrUnknownAlgorithm", err)
	}
}

// TestSDK_IPsecKeyExchangeRefusesRSAUnlisted: RSA is refused as a key
// exchange also where no policy lists the use, and where a policy retires
// it with a date until which it still verifies.
func TestSDK_IPsecKeyExchangeRefusesRSAUnlisted(t *testing.T) {
	now := time.Now()
	retired := &Policy{Uses: []UsePolicy{{Use: UseIPsecKeyExchange, Retired: []Retirement{{Name: "RSA", VerifyUntil: now.Add(time.Hour)}}}}}
	for what, err := range map[string]error{
		"Permit, no policy":        Permit(UseIPsecKeyExchange, "RSA", nil, nil),
		"PermitVerify, no policy":  PermitVerify(UseIPsecKeyExchange, "RSA", nil, nil, now),
		"PermitVerify, retirement": PermitVerify(UseIPsecKeyExchange, "RSA", retired, nil, now),
	} {
		if !errors.Is(err, ErrNoAllowedAlgorithm) {
			t.Errorf("%s: err = %v, want ErrNoAllowedAlgorithm", what, err)
		}
	}
	if err := Permit(UseIPsecKeyExchange, "P-384", nil, nil); err != nil {
		t.Errorf("Permit(P-384) = %v", err)
	}
}
