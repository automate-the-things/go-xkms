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
	"slices"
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
		parsed, err := ParseUse(string(u))
		if err != nil || parsed != u {
			t.Errorf("ParseUse(%q) = %q, %v", u, parsed, err)
		}
		if err := (&Policy{Uses: []UsePolicy{{Use: u, MinStrength: 128}}}).Validate(); err != nil {
			t.Errorf("%s: a policy naming the use: %v", u, err)
		}
		defaults := u.Defaults()
		switch u.DefaultSource() {
		case DefaultFromFormat:
			if len(defaults) != 0 {
				t.Errorf("%s: format default with names %v", u, defaults)
			}
			if _, err := Choose(u, NewSet()); !errors.Is(err, ErrFormatDefault) {
				t.Errorf("%s: Choose err = %v, want ErrFormatDefault", u, err)
			}
			continue
		case DefaultFromKey:
			if len(defaults) != 0 || len(u.Kinds()) == 0 {
				t.Errorf("%s: key default with names %v, kinds %v", u, defaults, u.Kinds())
			}
			continue
		}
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
	}
}

// TestUseDefaults_Contract pins the defaults of contract §3.
func TestUseDefaults_Contract(t *testing.T) {
	// The rows of docs/crypto-agility/engineering.md §3, in order, one
	// entry per parameter, written out here and not taken from Uses, so a
	// use missing from the table fails.
	type row struct {
		use    string
		source DefaultSource
		names  []Name
		format string
	}
	contract := []row{
		{"key-release-wrap", DefaultFromName, []Name{"DHKEM-P-256/HKDF-SHA-256/AES-256-GCM"}, ""},
		{"evidence-binding-digest", DefaultFromName, []Name{"SHA-512"}, ""},
		{"measurement-log-digest", DefaultFromName, []Name{"SHA-384"}, ""},
		{"image-layer-key-wrap", DefaultFromName, []Name{"AES_256_KWP"}, ""},
		{"state-data-key", DefaultFromName, []Name{"AES-256-GCM"}, ""},
		{"image-layer-cipher", DefaultFromFormat, nil, "AES_256_CTR_HMAC_SHA256"},
		{"signed-document", DefaultFromName, []Name{"ECDSA-SHA384"}, ""},
		{"unit-certificate-key", DefaultFromName, []Name{"ECDSA"}, ""},
		{"unit-certificate-curve", DefaultFromName, []Name{"P-256"}, ""},
		{"certificate-issuer-signature", DefaultFromKey, nil, ""},
		{"service-account-token", DefaultFromName, []Name{"ECDSA-SHA256"}, ""},
		{"transparency-log-signature", DefaultFromKey, nil, ""},
		{"luks2-cipher", DefaultFromFormat, nil, "aes-xts-plain64"},
		{"luks2-key-size", DefaultFromFormat, nil, ""},
		{"luks2-kdf", DefaultFromFormat, nil, ""},
		{"luks2-integrity", DefaultFromFormat, nil, "none"},
		{"stored-secret", DefaultFromName, []Name{"AES-256-GCM"}, ""},
		{"key-service-wrap", DefaultFromName, []Name{"AES_256_KWP", "RSAES_OAEP_SHA_256"}, ""},
	}
	uses := Uses()
	if len(uses) != len(contract) {
		t.Errorf("Uses() has %d uses, the contract %d: %v", len(uses), len(contract), uses)
	}
	for i, c := range contract {
		u, err := ParseUse(c.use)
		if err != nil {
			t.Errorf("contract use %q: %v", c.use, err)
			continue
		}
		if i < len(uses) && uses[i] != u {
			t.Errorf("Uses()[%d] = %s, want %s", i, uses[i], u)
		}
		if u.DefaultSource() != c.source {
			t.Errorf("%s: source %s, want %s", u, u.DefaultSource(), c.source)
		}
		if !slices.Equal(u.Defaults(), c.names) {
			t.Errorf("%s: defaults %v, want %v", u, u.Defaults(), c.names)
		}
		if u.FormatDefault() != c.format {
			t.Errorf("%s: format default %q, want %q", u, u.FormatDefault(), c.format)
		}
	}
}

// TestUses_TheContractsRows pins the uses to the rows of contract §3 that
// name one, in the contract's order: a row of §3 dropped from the table, or
// one the policy verbs cannot set on its own, fails here.
func TestUses_TheContractsRows(t *testing.T) {
	want := []Use{
		"key-release-wrap",             // Key release wrap (attested-key-release)
		"evidence-binding-digest",      // Evidence binding digest
		"measurement-log-digest",       // Measurement log digests
		"image-layer-key-wrap",         // Image layer key wrap (image-key-wrap)
		"state-data-key",               // OpenTofu state and plan data key (state-key-provider)
		"image-layer-cipher",           // Image layer cipher (ocicrypt format default)
		"signed-document",              // Signed documents
		"unit-certificate-key",         // Unit and node certificates: key algorithm
		"unit-certificate-curve",       // Unit and node certificates: curve
		"certificate-issuer-signature", // Certificate issuer signature (the issuer key)
		"service-account-token",        // Kubernetes service-account tokens
		"transparency-log-signature",   // Transparency-log head signatures (the log key)
		"luks2-cipher",                 // LUKS2 cipher (luks-key-release)
		"luks2-key-size",               // LUKS2 volume key size
		"luks2-kdf",                    // LUKS2 keyslot KDF
		"luks2-integrity",              // LUKS2 integrity mode
		"stored-secret",                // Stored secrets and sealed blobs
		"key-service-wrap",             // Wrapping between keys in the key service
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
		{UseTransparencyLogSignature, Name(types.QuantumAlgorithmMLDSA65), KindSignature, nil},
		{UseImageLayerCipher, Name(types.AEADAES256GCM), KindAEAD, nil},
		{UseLUKS2Cipher, Name(types.AEADAES256GCM), 0, ErrUnknownAlgorithm},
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

// TestKeyDerivedDefault: a use whose default is the key's algorithm takes
// the key's own name when Allowed runs under the key.
func TestKeyDerivedDefault(t *testing.T) {
	supported := NewSet()
	for _, id := range Identifiers() {
		supported[id.Name] = struct{}{}
	}
	for _, u := range []Use{UseTransparencyLogSignature, UseCertificateIssuerSignature} {
		key := &Key{Names: NewSet(Name(types.SigEd25519)), Algorithm: Name(types.AlgorithmEd25519)}
		allowed, err := Allowed(u, supported, nil, nil, key)
		if err != nil {
			t.Fatalf("%s: Allowed: %v", u, err)
		}
		if got, err := Choose(u, allowed); err != nil || got != Name(types.SigEd25519) {
			t.Errorf("%s: Choose = %q, %v; want the key's %q", u, got, err, types.SigEd25519)
		}
	}
}
