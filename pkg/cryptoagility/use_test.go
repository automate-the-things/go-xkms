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
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestEveryUseHasASupportedDefault: each use of contract §3 has a default
// that is a name of the use's kind, inside the FIPS module, and chosen
// when the build supports everything and no policy is set.
func TestEveryUseHasASupportedDefault(t *testing.T) {
	uses := Uses()
	if len(uses) == 0 {
		t.Fatal("no uses")
	}
	for _, u := range uses {
		defaults := u.Defaults()
		if len(defaults) == 0 {
			t.Errorf("%s: no default", u)
			continue
		}
		if len(u.Kinds()) == 0 {
			t.Errorf("%s: no kind", u)
		}
		supported := NewSet()
		for _, d := range defaults {
			kind, err := u.KindOf(d)
			if err != nil {
				t.Errorf("%s: default %q: %v", u, d, err)
				continue
			}
			if outsideFIPS(kind, d) {
				t.Errorf("%s: default %q is outside the FIPS module", u, d)
			}
			supported[d] = struct{}{}
		}
		for _, id := range Identifiers() {
			supported[id.Name] = struct{}{}
		}
		allowed, err := Allowed(u, supported, nil, nil, nil)
		if err != nil {
			t.Errorf("%s: Allowed: %v", u, err)
			continue
		}
		got, err := Choose(u, allowed)
		if err != nil || got != defaults[0] {
			t.Errorf("%s: Choose = %q, %v; want the default %q", u, got, err, defaults[0])
		}
		parsed, err := ParseUse(string(u))
		if err != nil || parsed != u {
			t.Errorf("ParseUse(%q) = %q, %v", u, parsed, err)
		}
	}
}

// TestUseDefaults_Contract pins the defaults of contract §3.
func TestUseDefaults_Contract(t *testing.T) {
	for _, tc := range []struct {
		use  Use
		want []Name
	}{
		{UseKeyReleaseWrap, []Name{"DHKEM-P-256/HKDF-SHA-256/AES-256-GCM"}},
		{UseEvidenceBindingDigest, []Name{Name(types.HashSHA512)}},
		{UseMeasurementLogDigest, []Name{Name(types.HashSHA384)}},
		{UseImageLayerKeyWrap, []Name{Name(types.WrapAES256KWP)}},
		{UseStateDataKey, []Name{Name(types.AEADAES256GCM)}},
		{UseSignedDocument, []Name{Name(types.SigECDSAWithSHA384)}},
		{UseUnitCertificateKey, []Name{Name(types.AlgorithmECDSA)}},
		{UseUnitCertificateCurve, []Name{Name(types.CurveP256)}},
		{UseServiceAccountToken, []Name{Name(types.SigECDSAWithSHA256)}},
		{UseStoredSecret, []Name{Name(types.AEADAES256GCM)}},
		{UseKeyServiceWrap, []Name{Name(types.WrapAES256KWP), Name(types.WrapRSAOAEPSHA256)}},
	} {
		got := tc.use.Defaults()
		if len(got) != len(tc.want) {
			t.Errorf("%s: defaults %v, want %v", tc.use, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: defaults %v, want %v", tc.use, got, tc.want)
			}
		}
	}
}

// TestUses_TheContractsRows pins the uses to the rows of contract §3 that
// name one, in the contract's order: a row of §3 dropped from the table, or
// one the policy verbs cannot set on its own, fails here.
func TestUses_TheContractsRows(t *testing.T) {
	want := []Use{
		"key-release-wrap",        // Key release wrap (attested-key-release)
		"evidence-binding-digest", // Evidence binding digest
		"measurement-log-digest",  // Measurement log digests
		"image-layer-key-wrap",    // Image layer key wrap (image-key-wrap)
		"state-data-key",          // OpenTofu state and plan data key (state-key-provider)
		"signed-document",         // Signed documents
		"unit-certificate-key",    // Unit and node certificates: key algorithm
		"unit-certificate-curve",  // Unit and node certificates: curve
		"service-account-token",   // Kubernetes service-account tokens
		"stored-secret",           // Stored secrets and sealed blobs
		"key-service-wrap",        // Wrapping between keys in the key service
	}
	got := Uses()
	if len(got) != len(want) {
		t.Fatalf("Uses() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Uses()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestParseUse_Unknown(t *testing.T) {
	for _, s := range []string{"", "Stored-Secret", "stored-secret ", "no-such-use"} {
		if _, err := ParseUse(s); !errors.Is(err, ErrUnknownUse) {
			t.Errorf("ParseUse(%q) err = %v, want ErrUnknownUse", s, err)
		}
	}
	if Use("no-such-use").Defaults() != nil || Use("no-such-use").Kinds() != nil {
		t.Error("an unknown use has defaults or kinds")
	}
}

func TestUseKindOf(t *testing.T) {
	for _, tc := range []struct {
		use  Use
		name Name
		want Kind
		err  error
	}{
		{UseImageLayerKeyWrap, Name(types.WrapAES256KWP), KindKeyWrap, nil},
		{UseImageLayerKeyWrap, "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM", KindSuite, nil},
		{UseSignedDocument, "ECDSA-SHA384+ML-DSA-65", KindSignature, nil},
		{UseSignedDocument, Name(types.SigEd25519), KindSignature, nil},
		{UseUnitCertificateCurve, Name(types.CurveEd25519), KindCurve, nil},
		{UseStoredSecret, Name(types.HashSHA256), 0, ErrUnknownAlgorithm},
		{Use("no-such-use"), Name(types.HashSHA256), 0, ErrUnknownUse},
	} {
		got, err := tc.use.KindOf(tc.name)
		if tc.err != nil {
			if !errors.Is(err, tc.err) {
				t.Errorf("%s.KindOf(%q) err = %v, want %v", tc.use, tc.name, err, tc.err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s.KindOf(%q) = %v, %v; want %v", tc.use, tc.name, got, err, tc.want)
		}
	}
}
