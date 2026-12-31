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
	"crypto/fips140"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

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
		if err := (&Policy{Uses: []UsePolicy{{Use: u}}}).Validate(); err != nil {
			t.Errorf("%s: a policy naming the use: %v", u, err)
		}
		if err := (&Policy{Uses: []UsePolicy{{Use: u, MinStrength: 128}}}).Validate(); (err == nil) != (len(u.Kinds()) > 0) {
			t.Errorf("%s: a minimum on the use: %v", u, err)
		}
		defaults := u.Defaults()
		switch u.DefaultSource() {
		case DefaultFromFormat:
			if len(defaults) != 0 {
				t.Errorf("%s: format default with names %v", u, defaults)
			}
			if _, err := Choose(u, formatDefaultSet(u), nil, nil, nil); !errors.Is(err, ErrFormatDefault) {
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
		got, err := Choose(u, allowed, nil, nil, nil)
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
		{"luks2-key-size", DefaultFromFormat, nil, "512"},
		{"luks2-kdf", DefaultFromFormat, nil, luks2KDFDefault()},
		{"luks2-integrity", DefaultFromFormat, nil, "none"},
		{"stored-secret", DefaultFromName, []Name{"AES-256-GCM"}, ""},
		{"key-service-wrap", DefaultFromName, []Name{"AES_256_KWP", "RSAES_OAEP_SHA_256"}, ""},
		{"channel-key-exchange", DefaultFromName, []Name{channelGroupDefault()}, ""},
		{"seed-signature", DefaultFromName, []Name{"ECDSA-SHA384"}, ""},
		{"device-policy-statement", DefaultFromName, []Name{"Ed25519"}, ""},
		{"reference-value", DefaultFromName, []Name{"ECDSA-SHA384"}, ""},
		{"key-service-signature", DefaultFromName, []Name{"ECDSA-SHA256", "ECDSA-SHA384"}, ""},
		{"dpop-proof", DefaultFromName, []Name{"ECDSA-SHA256"}, ""},
		{"access-token-signature", DefaultFromName, []Name{"ECDSA-SHA384+ML-DSA-65"}, ""},
		{"id-token-signature", DefaultFromName, []Name{"ECDSA-SHA384+ML-DSA-65"}, ""},
		{"image-signature", DefaultFromName, []Name{"ECDSA-SHA384+ML-DSA-65"}, ""},
		{"provenance-signature", DefaultFromName, []Name{"ECDSA-SHA384+ML-DSA-65"}, ""},
		{"package-signature", DefaultFromName, []Name{"ECDSA-SHA384+ML-DSA-65"}, ""},
		{"ipsec-key-exchange", DefaultFromName, []Name{"P-384+ML-KEM-768"}, ""},
		{"ipsec-authentication", DefaultFromName, []Name{"ECDSA-SHA384"}, ""},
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
		"signed-document",              // Signed documents in DSSE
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
		"channel-key-exchange",         // TLS and QUIC channels: key-exchange group
		"seed-signature",               // Seeds
		"device-policy-statement",      // Device-share policy statement
		"reference-value",              // Reference values
		"key-service-signature",        // Signing with a key in the key service
		"dpop-proof",                   // Proofs of possession
		"access-token-signature",       // Access tokens
		"id-token-signature",           // ID tokens
		"image-signature",              // Image signatures
		"provenance-signature",         // Provenance
		"package-signature",            // Packages
		"ipsec-key-exchange",           // IPsec between nodes: the key exchange
		"ipsec-authentication",         // IPsec between nodes: the tunnel certificate's signature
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
		{UseChannelKeyExchange, Name(types.CurveP256), KindKeyExchangeGroup, nil},
		{UseChannelKeyExchange, Name(types.QuantumAlgorithmMLKEM1024), 0, ErrUnknownAlgorithm},
		{UseUnitCertificateCurve, "X25519MLKEM768", 0, ErrUnknownAlgorithm},
		{UseIPsecKeyExchange, "P-384", KindCurve, nil},
		{UseIPsecKeyExchange, "ML-KEM-768", KindKeyAlgorithm, nil},
		{UseIPsecKeyExchange, "P-384+ML-KEM-768", kindKeyExchangePair, nil},
		{UseIPsecKeyExchange, "P-256+ML-KEM-768", 0, ErrUnknownAlgorithm},
		{UseUnitCertificateKey, "P-384+ML-KEM-768", 0, ErrUnknownAlgorithm},
		{UseAccessTokenSignature, "ECDSA-SHA384+ML-DSA-65", KindSignature, nil},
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
		if got, err := Choose(u, allowed, nil, nil, key); err != nil || got != Name(types.SigEd25519) {
			t.Errorf("%s: Choose = %q, %v; want the key's %q", u, got, err, types.SigEd25519)
		}
	}
}

// TestKeyDerivedAllowed_FilteredByKeyAlgorithm: with a key that names no
// set of names, a use whose default is the key's algorithm allows only
// the names that sign with that algorithm.
func TestKeyDerivedAllowed_FilteredByKeyAlgorithm(t *testing.T) {
	supported := NewSet()
	for _, id := range Identifiers() {
		supported[id.Name] = struct{}{}
	}
	// The issuer signs with the one name pkg/ca selects for its key, the
	// log head signer (pkg/ca/tlog) with Ed25519 or ECDSA P-256 only.
	for _, tc := range []struct {
		key           *Key
		issuer, tlogs Set
	}{
		{&Key{Algorithm: Name(types.AlgorithmEd25519)}, NewSet(Name(types.SigEd25519)), NewSet(Name(types.SigEd25519))},
		{&Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP256)},
			NewSet(Name(types.SigECDSAWithSHA256)), NewSet(Name(types.SigECDSAWithSHA256))},
		{&Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP384)},
			NewSet(Name(types.SigECDSAWithSHA384)), NewSet()},
		{&Key{Algorithm: Name(types.QuantumAlgorithmMLDSA65)}, NewSet(), NewSet()},
		{&Key{Algorithm: Name(types.AlgorithmRSA), Bits: 3072}, NewSet(Name(types.SigSHA256WithRSA)), NewSet()},
	} {
		for u, want := range map[Use]Set{UseCertificateIssuerSignature: tc.issuer, UseTransparencyLogSignature: tc.tlogs} {
			allowed, err := Allowed(u, supported, nil, nil, tc.key)
			if err != nil {
				t.Fatalf("%s under %s: Allowed: %v", u, tc.key.Algorithm, err)
			}
			if len(allowed) != len(want) {
				t.Errorf("%s under %s %s: allowed %v, want %v", u, tc.key.Algorithm, tc.key.Curve, allowed, want)
				continue
			}
			for n := range want {
				if !allowed.Contains(n) {
					t.Errorf("%s under %s %s: allowed %v, want %v", u, tc.key.Algorithm, tc.key.Curve, allowed, want)
				}
			}
		}
	}
}

// TestSignerCapabilities_ChooseAndKeyless: Choose never picks a name the
// use's signer cannot make (an RSA CA issues with SHA-256 with RSA, not
// RSA-PSS), and a keyless Allowed holds only names the signer makes.
// TestChoose_KeyDerivedUseWithoutKeyHasNoDefault: the certificate issuer
// and log head signatures are the key's own, so with no key Choose
// returns no default (ErrNoAllowedAlgorithm), as discovery does, even
// over a nonempty allowed set (finding 9 of #3319 round 11).
func TestChoose_KeyDerivedUseWithoutKeyHasNoDefault(t *testing.T) {
	allowed := NewSet(Name(types.SigECDSAWithSHA256), Name(types.SigSHA256WithRSA))
	for _, u := range []Use{UseCertificateIssuerSignature, UseTransparencyLogSignature} {
		if got, err := Choose(u, allowed, nil, nil, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
			t.Errorf("%s: Choose with no key = %q, %v; want ErrNoAllowedAlgorithm", u, got, err)
		}
	}
}

// TestAllowed_IPsecKeyExchangeNamesExchangesOnly: an IPsec key exchange is
// an elliptic-curve group or an ML-KEM parameter set, never a signing key
// algorithm or curve.
func TestAllowed_IPsecKeyExchangeNamesExchangesOnly(t *testing.T) {
	got := mustAllowed(t, UseIPsecKeyExchange, supportedAll(), nil, nil, nil)
	for _, n := range []Name{"P-384", "ML-KEM-768"} {
		if !got.Contains(n) {
			t.Errorf("allowed %v lacks %s", got, n)
		}
	}
	for _, n := range []Name{"RSA", "ECDSA", "Ed25519", "ML-DSA-65"} {
		if got.Contains(n) {
			t.Errorf("allowed %v holds %s, no key exchange", got, n)
		}
	}
}

// TestChoose_IPsecKeyExchangeIsOneHybrid: contract §3 gives the exchange
// one default, P-384 with ML-KEM-768 in one proposal, also where a policy
// requires the hybrid class; one half alone never meets that class.
func TestChoose_IPsecKeyExchangeIsOneHybrid(t *testing.T) {
	const pair = Name("P-384+ML-KEM-768")
	supported := supportedAll()
	supported[pair] = struct{}{}
	hybrid := &Policy{Uses: []UsePolicy{{Use: UseIPsecKeyExchange, RequiredClass: ClassHybrid, MinStrength: 192}}}
	for what, op := range map[string]*Policy{"no policy": nil, "hybrid required": hybrid} {
		allowed := mustAllowed(t, UseIPsecKeyExchange, supported, op, nil, nil)
		if got, err := Choose(UseIPsecKeyExchange, allowed, op, nil, nil); err != nil || got != pair {
			t.Errorf("%s: Choose = %q, %v; want %q", what, got, err, pair)
		}
		if op != nil && len(allowed) != 1 {
			t.Errorf("%s: allowed %v, want %s alone", what, sortedNames(allowed), pair)
		}
	}
	halves := mustAllowed(t, UseIPsecKeyExchange, supportedAll(), hybrid, nil, nil)
	if got, err := Choose(UseIPsecKeyExchange, halves, hybrid, nil, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Errorf("without the pair: Choose = %q, %v; want ErrNoAllowedAlgorithm", got, err)
	}
	p384 := &Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP384)}
	if mustAllowed(t, UseIPsecKeyExchange, supported, nil, nil, p384).Contains(pair) {
		t.Error("one key runs both exchanges of the pair")
	}
}

// TestIPsecKeyExchange_RefusesOtherNamesEverywhere: a name that is no key
// exchange is refused when a policy is written and when a name is checked
// directly, not only left out of the allowed set.
func TestIPsecKeyExchange_RefusesOtherNamesEverywhere(t *testing.T) {
	limit := &Policy{Uses: []UsePolicy{{Use: UseIPsecKeyExchange, MinStrength: 112}}}
	for _, n := range []Name{"RSA", "ECDSA", "Ed25519", "ML-DSA-65"} {
		if _, err := UseIPsecKeyExchange.KindOf(n); !errors.Is(err, ErrUnknownAlgorithm) {
			t.Errorf("KindOf(%s) err = %v, want ErrUnknownAlgorithm", n, err)
		}
		for what, up := range map[string]UsePolicy{
			"allowed": {Use: UseIPsecKeyExchange, Allowed: []Name{n}},
			"retired": {Use: UseIPsecKeyExchange, Retired: []Retirement{{Name: n}}},
		} {
			if err := (&Policy{Uses: []UsePolicy{up}}).Validate(); !errors.Is(err, ErrUnknownAlgorithm) {
				t.Errorf("policy with %s in %s: err = %v, want ErrUnknownAlgorithm", n, what, err)
			}
		}
		if err := Permit(UseIPsecKeyExchange, n, limit, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
			t.Errorf("Permit(%s) err = %v, want ErrNoAllowedAlgorithm", n, err)
		}
		if err := PermitVerify(UseIPsecKeyExchange, n, limit, nil, time.Now()); !errors.Is(err, ErrNoAllowedAlgorithm) {
			t.Errorf("PermitVerify(%s) err = %v, want ErrNoAllowedAlgorithm", n, err)
		}
	}
	if err := Permit(UseIPsecKeyExchange, "P-384", limit, nil); err != nil {
		t.Errorf("Permit(P-384) = %v", err)
	}
}

// TestIPsecKeyExchange_UpgradeRemedy: a stored policy with a name that is
// no key exchange refuses key operations of every use, and the replacements
// the upgrade steps give (docs/crypto-agility/api.md) end that without
// permitting an exchange the old list did not.
func TestIPsecKeyExchange_UpgradeRemedy(t *testing.T) {
	policy := func(up UsePolicy) *Policy {
		up.Use = UseIPsecKeyExchange
		return &Policy{Uses: []UsePolicy{up}}
	}
	unrelated := NewSet("Ed25519")
	for what, old := range map[string]*Policy{
		"allowed": policy(UsePolicy{Allowed: []Name{"RSA", "P-384"}}),
		"retired": policy(UsePolicy{Retired: []Retirement{{Name: "RSA"}}}),
	} {
		if _, err := Allowed(UseKeyServiceSignature, unrelated, old, nil, nil); !errors.Is(err, ErrUnknownAlgorithm) {
			t.Errorf("RSA in %s: signature err = %v, want ErrUnknownAlgorithm", what, err)
		}
	}
	for what, tc := range map[string]struct {
		fixed *Policy
		want  Set
	}{
		"a name remains": {policy(UsePolicy{Allowed: []Name{"P-384"}}), NewSet("P-384")},
		"none remains":   {policy(UsePolicy{Allowed: []Name{"P-384"}, Retired: []Retirement{{Name: "P-384"}}}), NewSet()},
	} {
		if got := mustAllowed(t, UseKeyServiceSignature, unrelated, tc.fixed, nil, nil); !got.Contains("Ed25519") {
			t.Errorf("%s: signature allowed %v, want Ed25519", what, got)
		}
		if got := mustAllowed(t, UseIPsecKeyExchange, supportedAll(), tc.fixed, nil, nil); !maps.Equal(got, tc.want) {
			t.Errorf("%s: exchange allowed %v, want %v", what, got, tc.want)
		}
	}
	if got := mustAllowed(t, UseIPsecKeyExchange, supportedAll(), policy(UsePolicy{}), nil, nil); len(got) < 2 {
		t.Errorf("an empty list allows %v, want every exchange", got)
	}
}

// TestIPsecKeyExchange_RefusesOtherNamesWithoutAListedUse: the name is
// checked before the answers that need no name, the one of a use neither
// policy lists and the one of a retirement that still verifies.
func TestIPsecKeyExchange_RefusesOtherNamesWithoutAListedUse(t *testing.T) {
	now := time.Now()
	other := &Policy{Uses: []UsePolicy{{Use: UseReferenceValue, MinStrength: 112}}}
	for _, n := range []Name{"RSA", "ECDSA", "Ed25519", "ML-DSA-65"} {
		retired := &Policy{Uses: []UsePolicy{{Use: UseIPsecKeyExchange, Retired: []Retirement{{Name: n, VerifyUntil: now.Add(time.Hour)}}}}}
		for what, op := range map[string]*Policy{"no policy": nil, "another use": other, "retired, still verifies": retired} {
			for call, err := range map[string]error{
				"Permit":       Permit(UseIPsecKeyExchange, n, op, nil),
				"PermitVerify": PermitVerify(UseIPsecKeyExchange, n, op, nil, now),
				"PermitAny":    PermitAny(UseIPsecKeyExchange, []Name{n}, op, nil),
			} {
				if !errors.Is(err, ErrNoAllowedAlgorithm) {
					t.Errorf("%s: %s(%s) err = %v, want ErrNoAllowedAlgorithm", what, call, n, err)
				}
			}
		}
	}
	if err := errors.Join(Permit(UseIPsecKeyExchange, "P-384", nil, nil),
		PermitVerify(UseIPsecKeyExchange, "P-384+ML-KEM-768", nil, nil, now),
		PermitAny(UseIPsecKeyExchange, []Name{"RSA", "P-384"}, nil, nil)); err != nil {
		t.Errorf("a key exchange without a policy: %v", err)
	}
}

func TestSignerCapabilities_ChooseAndKeyless(t *testing.T) {
	rsaKey := &Key{Algorithm: Name(types.AlgorithmRSA), Bits: 3072}
	pss := Name(types.SigSHA256WithRSAPSS)
	got, err := Choose(UseCertificateIssuerSignature, NewSet(pss, Name(types.SigSHA256WithRSA)), nil, nil, rsaKey)
	if err != nil || got != Name(types.SigSHA256WithRSA) {
		t.Fatalf("Choose for an RSA issuer = %q, %v; want SHA256-RSA", got, err)
	}
	if got, err := Choose(UseCertificateIssuerSignature, NewSet(pss), nil, nil, rsaKey); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("Choose of RSA-PSS for an RSA issuer = %q, %v; want ErrNoAllowedAlgorithm", got, err)
	}
	p384 := &Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP384)}
	if got, err := Choose(UseServiceAccountToken, NewSet(Name(types.SigECDSAWithSHA256)), nil, nil, p384); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("Choose of ES256 for a P-384 token key = %q, %v; want ErrNoAllowedAlgorithm", got, err)
	}
	supported := NewSet()
	for _, id := range Identifiers() {
		supported[id.Name] = struct{}{}
	}
	for u, want := range map[Use][]Name{
		UseServiceAccountToken: {Name(types.SigSHA256WithRSA), Name(types.SigECDSAWithSHA256),
			Name(types.SigECDSAWithSHA384), Name(types.SigECDSAWithSHA512)},
		UseTransparencyLogSignature: {Name(types.SigEd25519), Name(types.SigECDSAWithSHA256)},
		UseCertificateIssuerSignature: {Name(types.SigSHA256WithRSA), Name(types.SigECDSAWithSHA256),
			Name(types.SigECDSAWithSHA384), Name(types.SigECDSAWithSHA512), Name(types.SigEd25519)},
	} {
		allowed, err := Allowed(u, supported, nil, nil, nil)
		if err != nil {
			t.Fatalf("%s: Allowed: %v", u, err)
		}
		if len(allowed) != len(want) {
			t.Errorf("%s: keyless allowed %v, want %v", u, allowed, want)
		}
		for _, n := range want {
			if !allowed.Contains(n) {
				t.Errorf("%s: keyless allowed %v lacks %s", u, allowed, n)
			}
		}
	}
}

// TestChoose_FormatDefaultUnderPolicy: the format's own default of the
// image layer cipher is taken only when the policies permit it; one that
// leaves it out gets the strongest allowed name, or nothing. The default
// is a name of its own kind, so an operator allows or retires it by name,
// and one the build does not support is never the default.
func TestChoose_FormatDefaultUnderPolicy(t *testing.T) {
	supported := NewSet()
	for _, id := range slices.Concat(Identifiers(), FormatIdentifiers()) {
		supported[id.Name] = struct{}{}
	}
	u := UseImageLayerCipher
	ocicrypt := Name(u.FormatDefault())
	for _, tc := range []struct {
		desc     string
		operator *Policy
		tenant   *Policy
		want     Name
		err      error
	}{
		{"no policy", nil, nil, "", ErrFormatDefault},
		{"minimum the default meets", &Policy{Uses: []UsePolicy{{Use: u, MinStrength: 256}}}, nil, "", ErrFormatDefault},
		// No layer format implements a registry AEAD (finding 7 of #3319
		// round 11): a policy that leaves out the ocicrypt cipher leaves
		// the layer no cipher, never an AEAD the format cannot carry.
		{"operator allowed list", &Policy{Uses: []UsePolicy{{Use: u, Allowed: []Name{Name(types.AEADAES128GCM)}}}}, nil,
			"", ErrNoAllowedAlgorithm},
		{"tenant hash minimum", nil, &Policy{Uses: []UsePolicy{{Use: u, MinHashOutput: 384}}}, "", ErrNoAllowedAlgorithm},
		{"class the default lacks", &Policy{Uses: []UsePolicy{{Use: u, RequiredClass: ClassPostQuantum}}}, nil,
			"", ErrNoAllowedAlgorithm},
		{"operator allows it by name", &Policy{Uses: []UsePolicy{{Use: u, Allowed: []Name{ocicrypt}}}}, nil,
			"", ErrFormatDefault},
		{"tenant retires it by name", nil, &Policy{Uses: []UsePolicy{{Use: u, Retired: []Retirement{{Name: ocicrypt}}}}},
			"", ErrNoAllowedAlgorithm},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			allowed, err := Allowed(u, supported, tc.operator, tc.tenant, nil)
			if err != nil {
				t.Fatalf("Allowed: %v", err)
			}
			got, err := Choose(u, allowed, tc.operator, tc.tenant, nil)
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("Choose = %q, %v; want %v", got, err, tc.err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Choose = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
	bad := &Policy{Uses: []UsePolicy{{Use: u}, {Use: u}}}
	if _, err := Choose(u, NewSet(), bad, nil, nil); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("invalid operator policy: err = %v, want ErrInvalidPolicy", err)
	}
}

// TestFormatDefaultsAreRegisteredNames: every format default is concrete,
// a name of one of its use's kinds and an entry of FormatIdentifiers, so
// a policy addresses it by name and discovery lists it as supported.
func TestFormatDefaultsAreRegisteredNames(t *testing.T) {
	registered := NewSet()
	for _, id := range FormatIdentifiers() {
		registered[id.Name] = struct{}{}
	}
	for _, u := range Uses() {
		fd := Name(u.FormatDefault())
		if u.DefaultSource() != DefaultFromFormat {
			continue
		}
		kind, err := u.KindOf(fd)
		if err != nil {
			t.Errorf("%s: format default %q is no name of the use: %v", u, fd, err)
			continue
		}
		if !registered.Contains(fd) {
			t.Errorf("%s: format default %q is not a format identifier", u, fd)
		}
		if _, err := Strength(kind, fd); err != nil {
			t.Errorf("%s: format default %q is not rated: %v", u, fd, err)
		}
	}
}

// luks2KDFDefault is the KDF go-luks2 formats a keyslot with when the call
// names none: PBKDF2 in FIPS 140 mode, Argon2id otherwise.
func luks2KDFDefault() string {
	if fips140.Enabled() {
		return "pbkdf2"
	}
	return "argon2id"
}

// channelGroupDefault is the hybrid group a channel uses when neither side
// states a preference: the P-256 one in FIPS 140 mode, the X25519 one
// otherwise.
func channelGroupDefault() Name {
	if fips140.Enabled() {
		return "SecP256r1MLKEM768"
	}
	return "X25519MLKEM768"
}

// supportedGroups is the supported set of key-exchange groups as a caller
// builds it from the identifier table: every group, less one outside the
// FIPS module in FIPS 140 mode.
func supportedGroups() Set {
	s := NewSet()
	for _, id := range Identifiers() {
		if id.Kind != KindKeyExchangeGroup || (id.OutsideFIPSModule && fips140.Enabled()) {
			continue
		}
		s[id.Name] = struct{}{}
	}
	return s
}

// TestUse_ChannelKeyExchangeDefault: the use's default is the hybrid group
// of the mode the process runs in, and in FIPS 140 mode the allowed set
// has no X25519 group.
func TestUse_ChannelKeyExchangeDefault(t *testing.T) {
	want := channelGroupDefault()
	if got := UseChannelKeyExchange.Defaults(); !slices.Equal(got, []Name{want}) {
		t.Errorf("Defaults() = %v, want [%s]", got, want)
	}
	if got := UseChannelKeyExchange.DefaultSource(); got != DefaultFromName {
		t.Errorf("DefaultSource() = %s, want %s", got, DefaultFromName)
	}
	if class, err := ClassOf(KindKeyExchangeGroup, want); err != nil || class != ClassHybrid {
		t.Errorf("ClassOf(%s) = %s, %v; want hybrid", want, class, err)
	}
	allowed := mustAllowed(t, UseChannelKeyExchange, supportedGroups(), nil, nil, nil)
	if got, err := Choose(UseChannelKeyExchange, allowed, nil, nil, nil); err != nil || got != want {
		t.Errorf("Choose = %q, %v; want %q", got, err, want)
	}
	groups := []Name{"MLKEM1024", "P-256", "P-384", "P-521", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519MLKEM768"}
	if !fips140.Enabled() {
		groups = append(groups, "X25519")
	}
	slices.Sort(groups)
	if got := sortedNames(allowed); !slices.Equal(got, groups) {
		t.Errorf("allowed = %v, want %v", got, groups)
	}
	// A policy that takes the default away leaves the strongest group.
	policy := &Policy{Uses: []UsePolicy{{Use: UseChannelKeyExchange, Allowed: []Name{"P-256", "SecP384r1MLKEM1024"}}}}
	if got, err := Choose(UseChannelKeyExchange, allowed, policy, nil, nil); err != nil || got != "SecP384r1MLKEM1024" {
		t.Errorf("Choose without the default = %q, %v; want SecP384r1MLKEM1024", got, err)
	}
}

// TestChoose_LUKS2KeySizeAndKDFDefaults: the LUKS2 key size and KDF
// defaults are the values go-luks2 writes, judged against the allowed set
// as any name is: in the set they are the format default, left out the
// strongest allowed name is chosen, and an empty set allows nothing.
func TestChoose_LUKS2KeySizeAndKDFDefaults(t *testing.T) {
	for _, tc := range []struct {
		use   Use
		all   Set
		other Name
	}{
		{UseLUKS2KeySize, NewSet("256", "512"), "256"},
		{UseLUKS2KDF, NewSet("argon2id", "argon2i", "pbkdf2"), ""},
	} {
		fd := Name(tc.use.FormatDefault())
		if _, err := Choose(tc.use, tc.all, nil, nil, nil); !errors.Is(err, ErrFormatDefault) {
			t.Errorf("%s: Choose with %q supported: %v, want ErrFormatDefault", tc.use, fd, err)
		}
		if _, err := Choose(tc.use, NewSet(), nil, nil, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
			t.Errorf("%s: Choose with nothing allowed: %v, want ErrNoAllowedAlgorithm", tc.use, err)
		}
		retired := &Policy{Uses: []UsePolicy{{Use: tc.use, Retired: []Retirement{{Name: fd}}}}}
		allowed, err := Allowed(tc.use, tc.all, retired, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Choose(tc.use, allowed, retired, nil, nil)
		if err != nil || got == fd || !allowed.Contains(got) {
			t.Errorf("%s: Choose with %q retired = %q, %v, want another allowed name", tc.use, fd, got, err)
		}
		if tc.other != "" && got != tc.other {
			t.Errorf("%s: Choose with %q retired = %q, want %q", tc.use, fd, got, tc.other)
		}
	}
}

// TestPolicyValidate_LUKS2Names: the LUKS2 uses take the header values
// pkg/luks accepts as names, so a policy's allow-lists, retirements and
// minimums validate and apply for them, and other values are refused.
func TestPolicyValidate_LUKS2Names(t *testing.T) {
	uses := map[Use][]Name{
		UseLUKS2Cipher:    {"aes-xts-plain64", "aes-cbc-essiv:sha256", "aes-gcm-random"},
		UseLUKS2KeySize:   {"256", "512"},
		UseLUKS2KDF:       {"argon2id", "argon2i", "pbkdf2"},
		UseLUKS2Integrity: {"none", "hmac(sha256)", "hmac(sha512)", "aead"},
	}
	unknown := map[Use]Name{
		UseLUKS2Cipher:    "serpent-xts-plain64",
		UseLUKS2KeySize:   "1024",
		UseLUKS2KDF:       "scrypt",
		UseLUKS2Integrity: "hmac-sha256",
	}
	for u, names := range uses {
		up := UsePolicy{Use: u, Allowed: names, MinStrength: 128, RequiredClass: ClassNone,
			Retired: []Retirement{{Name: names[len(names)-1]}}}
		if u == UseLUKS2Integrity {
			up.MinStrength = 0 // "none" protects nothing
		}
		if err := (&Policy{Uses: []UsePolicy{up}}).Validate(); err != nil {
			t.Errorf("%s: allow-list, retirement and minimum: %v", u, err)
		}
		for _, bad := range []UsePolicy{
			{Use: u, Allowed: []Name{unknown[u]}},
			{Use: u, Retired: []Retirement{{Name: unknown[u]}}},
			{Use: u, Allowed: []Name{Name(types.AEADAES256GCM)}},
		} {
			if err := (&Policy{Uses: []UsePolicy{bad}}).Validate(); !errors.Is(err, ErrUnknownAlgorithm) {
				t.Errorf("%+v: err = %v, want ErrUnknownAlgorithm", bad, err)
			}
		}
		if _, err := Choose(u, formatDefaultSet(u), &Policy{Uses: []UsePolicy{{Use: u}}}, nil, nil); !errors.Is(err, ErrFormatDefault) {
			t.Errorf("%s: Choose err = %v, want ErrFormatDefault", u, err)
		}
	}

	// A minimum rates the LUKS2 names: AES-XTS is rated with the 512-bit
	// key (AES-256 halves) go-luks2 also formats it with, so a 192-bit
	// cipher minimum keeps it and its format default, while the key size
	// rating leaves only a 512-bit key; a retired KDF is out of new use.
	supported := NewSet("aes-xts-plain64", "aes-cbc-essiv:sha256")
	pol := &Policy{Uses: []UsePolicy{{Use: UseLUKS2Cipher, MinStrength: 192}}}
	if got, err := Allowed(UseLUKS2Cipher, supported, pol, nil, nil); err != nil ||
		!got.Contains("aes-cbc-essiv:sha256") || !got.Contains("aes-xts-plain64") {
		t.Errorf("cipher under 192: %v, %v", got, err)
	}
	if bits, err := Strength(KindLUKS2Cipher, "aes-xts-plain64"); err != nil || bits != 256 {
		t.Errorf("Strength(aes-xts-plain64) = %d, %v, want 256", bits, err)
	}
	if _, err := Choose(UseLUKS2Cipher, supported, pol, nil, nil); !errors.Is(err, ErrFormatDefault) {
		t.Errorf("Choose cipher under 192: err = %v, want ErrFormatDefault", err)
	}
	pol = &Policy{Uses: []UsePolicy{{Use: UseLUKS2KeySize, MinStrength: 192}}}
	// 512 bits (AES-256 in XTS) meets it and is go-luks2's default.
	if got, err := Choose(UseLUKS2KeySize, NewSet("256", "512"), pol, nil, nil); !errors.Is(err, ErrFormatDefault) {
		t.Errorf("Choose key size under 192 = %q, %v, want ErrFormatDefault (512)", got, err)
	}
	if got, err := Allowed(UseLUKS2KeySize, NewSet("256", "512"), pol, nil, nil); err != nil || got.Contains("256") || !got.Contains("512") {
		t.Errorf("Allowed key size under 192 = %v, %v", got, err)
	}
	pol = &Policy{Uses: []UsePolicy{{Use: UseLUKS2KDF, Retired: []Retirement{{Name: "pbkdf2"}}}}}
	if got, err := Allowed(UseLUKS2KDF, NewSet("pbkdf2", "argon2id"), pol, nil, nil); err != nil ||
		got.Contains("pbkdf2") || !got.Contains("argon2id") {
		t.Errorf("KDF with pbkdf2 retired: %v, %v", got, err)
	}
}

// TestAllowed_LUKS2Integrity: a minimum strength or hash output rates the
// integrity modes, "none" stays the default, and a policy that leaves
// "none" out takes a mode and never brings "none" back.
func TestAllowed_LUKS2Integrity(t *testing.T) {
	all := NewSet("none", "hmac(sha256)", "hmac(sha512)", "aead")
	if _, err := Choose(UseLUKS2Integrity, all, nil, nil, nil); !errors.Is(err, ErrFormatDefault) {
		t.Errorf("Choose with no policy: err = %v, want ErrFormatDefault", err)
	}
	for name, tc := range map[string]struct {
		use  UsePolicy
		want Set
	}{
		"strength":    {UsePolicy{MinStrength: 128}, NewSet("hmac(sha256)", "hmac(sha512)", "aead")},
		"hash output": {UsePolicy{MinHashOutput: 512}, NewSet("none", "hmac(sha512)", "aead")},
		"allowed":     {UsePolicy{Allowed: []Name{"hmac(sha512)"}}, NewSet("hmac(sha512)")},
	} {
		tc.use.Use = UseLUKS2Integrity
		got, err := Allowed(UseLUKS2Integrity, all, &Policy{Uses: []UsePolicy{tc.use}}, nil, nil)
		if err != nil || !slices.Equal(sortedNames(got), sortedNames(tc.want)) {
			t.Errorf("%s: Allowed = %v, %v, want %v", name, sortedNames(got), err, sortedNames(tc.want))
		}
	}
	for _, id := range LUKS2Identifiers() {
		aead := id.Name == "aead" || id.Name == "aes-gcm-random"
		if (id.Kind == KindLUKS2Integrity || id.Kind == KindLUKS2Cipher) && id.OutsideFIPSModule != aead {
			t.Errorf("%s %q: OutsideFIPSModule = %v, want %v", id.Kind, id.Name, id.OutsideFIPSModule, aead)
		}
	}
}

// formatDefaultSet is the allowed set holding a use's format default when
// that default is a name, empty otherwise.
func formatDefaultSet(u Use) Set {
	if fd := u.FormatDefault(); fd != "" {
		if _, err := u.KindOf(Name(fd)); err == nil {
			return NewSet(Name(fd))
		}
	}
	return NewSet()
}

// TestChoose_LUKS2FormatDefaultRetiredOrUnsupported: a LUKS2 format
// default is a name, so Choose reports it only when it is in the allowed
// set and admitted: a retired or unsupported cipher is never the default,
// and a KDF the format leaves to its implementation is not reported once
// a policy limits the use.
func TestChoose_LUKS2FormatDefaultRetiredOrUnsupported(t *testing.T) {
	supported := NewSet("aes-xts-plain64", "aes-cbc-essiv:sha256")
	if _, err := Choose(UseLUKS2Cipher, supported, nil, nil, nil); !errors.Is(err, ErrFormatDefault) {
		t.Fatalf("no policy: Choose err = %v, want ErrFormatDefault", err)
	}
	retired := &Policy{Uses: []UsePolicy{{Use: UseLUKS2Cipher, Retired: []Retirement{{Name: "aes-xts-plain64"}}}}}
	allowed, err := Allowed(UseLUKS2Cipher, supported, retired, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, pol := range []struct{ op, tn *Policy }{{retired, nil}, {nil, retired}} {
		if got, err := Choose(UseLUKS2Cipher, allowed, pol.op, pol.tn, nil); err != nil || got != "aes-cbc-essiv:sha256" {
			t.Errorf("retired default: Choose = %q, %v, want aes-cbc-essiv:sha256", got, err)
		}
		// Even a caller set that still lists it does not bring it back.
		if got, err := Choose(UseLUKS2Cipher, supported, pol.op, pol.tn, nil); err != nil || got != "aes-cbc-essiv:sha256" {
			t.Errorf("retired default in the caller's set: Choose = %q, %v", got, err)
		}
	}
	if got, err := Choose(UseLUKS2Cipher, NewSet("aes-cbc-essiv:sha256"), nil, nil, nil); err != nil || got != "aes-cbc-essiv:sha256" {
		t.Errorf("unsupported default: Choose = %q, %v", got, err)
	}
	if _, err := Choose(UseLUKS2Cipher, NewSet(), nil, nil, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Errorf("nothing supported: Choose err = %v, want ErrNoAllowedAlgorithm", err)
	}
	// PBKDF2 is the format default in FIPS 140 mode, so Choose defers to
	// the format there; otherwise it names PBKDF2 itself.
	kdf := &Policy{Uses: []UsePolicy{{Use: UseLUKS2KDF, Retired: []Retirement{{Name: "argon2id"}, {Name: "argon2i"}}}}}
	got, err := Choose(UseLUKS2KDF, NewSet("pbkdf2"), kdf, nil, nil)
	if fips140.Enabled() {
		if !errors.Is(err, ErrFormatDefault) {
			t.Errorf("KDF under retirements in FIPS mode: Choose = %q, %v, want ErrFormatDefault", got, err)
		}
	} else if err != nil || got != "pbkdf2" {
		t.Errorf("KDF under retirements: Choose = %q, %v, want pbkdf2", got, err)
	}
}

// A keyed LUKS2 cipher check rates AES-XTS by the volume key size's XTS
// reading and admits a cipher only under a key size it is formatted with,
// as discovery pairs them (finding 5 of #3319 round 11): under a 256-bit
// volume key AES-XTS is 128 bits, below a 192-bit minimum.
func TestAllowed_LUKS2CipherKeyedByVolumeKeySize(t *testing.T) {
	supported := NewSet("aes-xts-plain64", "aes-cbc-essiv:sha256")
	pol := &Policy{Uses: []UsePolicy{{Use: UseLUKS2Cipher, MinStrength: 192}}}
	key := &Key{Algorithm: Name(types.AlgorithmAES), Bits: 256}
	got, err := Allowed(UseLUKS2Cipher, supported, pol, nil, key)
	if err != nil || got.Contains("aes-xts-plain64") || !got.Contains("aes-cbc-essiv:sha256") {
		t.Errorf("Allowed under a 256-bit volume key and 192-bit minimum = %v, %v, want aes-cbc-essiv:sha256 only", got, err)
	}
	if c, err := Choose(UseLUKS2Cipher, supported, pol, nil, key); err != nil || c != "aes-cbc-essiv:sha256" {
		t.Errorf("Choose = %q, %v, want aes-cbc-essiv:sha256", c, err)
	}
	got, err = Allowed(UseLUKS2Cipher, supported, nil, nil, &Key{Algorithm: Name(types.AlgorithmAES), Bits: 128})
	if err != nil || len(got) != 0 {
		t.Errorf("Allowed under a 128-bit volume key = %v, %v, want none (no cipher is formatted with it)", got, err)
	}
}

// The default LUKS2 volume, aes-xts-plain64 with a 512-bit volume key, is
// rated under that key: the two-key XTS shape is a LUKS2 volume key, so a
// keyed cipher and key size check admits it and reports the format
// default, while other AES operations keep their key sizes (finding 2 of
// #3319 round 12).
func TestAllowed_LUKS2DefaultVolumeKey512(t *testing.T) {
	key := &Key{Algorithm: Name(types.AlgorithmAES), Bits: 512}
	ciphers := NewSet("aes-xts-plain64", "aes-cbc-essiv:sha256")
	got, err := Allowed(UseLUKS2Cipher, ciphers, nil, nil, key)
	if err != nil || !got.Contains("aes-xts-plain64") || got.Contains("aes-cbc-essiv:sha256") {
		t.Fatalf("Allowed LUKS2 ciphers under a 512-bit volume key = %v, %v, want aes-xts-plain64 only", got, err)
	}
	if _, err := Choose(UseLUKS2Cipher, got, nil, nil, key); !errors.Is(err, ErrFormatDefault) {
		t.Errorf("Choose LUKS2 cipher under a 512-bit volume key = %v, want ErrFormatDefault", err)
	}
	pol := &Policy{Uses: []UsePolicy{{Use: UseLUKS2Cipher, MinStrength: 256}}}
	if got, err := Allowed(UseLUKS2Cipher, ciphers, pol, nil, key); err != nil || !got.Contains("aes-xts-plain64") {
		t.Errorf("Allowed under a 512-bit volume key and 256-bit minimum = %v, %v, want aes-xts-plain64", got, err)
	}
	sizes := NewSet("256", "512")
	got, err = Allowed(UseLUKS2KeySize, sizes, nil, nil, key)
	if err != nil || !got.Contains("512") || got.Contains("256") {
		t.Fatalf("Allowed LUKS2 key sizes under a 512-bit volume key = %v, %v, want 512 only", got, err)
	}
	if _, err := Choose(UseLUKS2KeySize, got, nil, nil, key); !errors.Is(err, ErrFormatDefault) {
		t.Errorf("Choose LUKS2 key size under a 512-bit volume key = %v, want ErrFormatDefault", err)
	}
	if _, err := Allowed(UseImageLayerCipher, NewSet(ocicryptDefaultCipher), nil, nil, key); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("Allowed image layer cipher under a 512-bit AES key = %v, want ErrInvalidKey", err)
	}
}

// A keyed LUKS2 key size check admits only the supplied volume key's own
// size: a policy allowing "512" leaves nothing under a 256-bit volume key,
// and no 512-bit format default is reported (finding 3 of #3319 round 12).
func TestAllowed_LUKS2KeySizeIsTheVolumeKeySize(t *testing.T) {
	key := &Key{Algorithm: Name(types.AlgorithmAES), Bits: 256}
	sizes := NewSet("256", "512")
	pol := &Policy{Uses: []UsePolicy{{Use: UseLUKS2KeySize, Allowed: []Name{"512"}}}}
	got, err := Allowed(UseLUKS2KeySize, sizes, pol, nil, key)
	if err != nil || len(got) != 0 {
		t.Fatalf("Allowed under a 256-bit volume key and a 512-only policy = %v, %v, want none", got, err)
	}
	if c, err := Choose(UseLUKS2KeySize, sizes, pol, nil, key); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Errorf("Choose = %q, %v, want ErrNoAllowedAlgorithm", c, err)
	}
	got, err = Allowed(UseLUKS2KeySize, sizes, nil, nil, key)
	if err != nil || !got.Contains("256") || got.Contains("512") {
		t.Errorf("Allowed under a 256-bit volume key = %v, %v, want 256 only", got, err)
	}
}
