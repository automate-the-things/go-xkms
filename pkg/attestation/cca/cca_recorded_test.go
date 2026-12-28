package cca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// The recorded token is a CCA attestation token TF-RMM produced on the Arm
// FVP, with the public half of the platform attestation key (CPAK) it was
// signed under. Both come from github.com/veraison/ccatoken
// (realm/testvectors/tf-rmm, Apache-2.0, commit 56aad633). No private key
// is committed.
const (
	recordedToken = "testdata/tf-rmm-cca-token.cbor"
	recordedCPAK  = "testdata/tf-rmm-cpak.pub"
)

// recordedChallenge is the realm challenge TF-RMM recorded in the token:
// the nonce the verifier that asked for it would pass.
var recordedChallenge = bytes.Repeat([]byte{0xab}, 64)

// recordedVendor issues a certificate for the recorded CPAK public key
// under a vendor root generated at test time: the FVP CPAK has no vendor
// certificate, so the test stands in for the vendor that would issue one.
func recordedVendor(t *testing.T) (*x509.CertPool, *x509.Certificate) {
	t.Helper()
	raw, err := os.ReadFile(recordedCPAK)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatalf("%s: no PEM block", recordedCPAK)
	}
	cpakPub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	rootKey := mustKey(t, elliptic.P256())
	root := issue(t, "CCA vendor root", rootKey, nil, nil, true)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "CCA platform attestation key (FVP)"},
		NotBefore:    testNow.Add(-time.Hour),
		NotAfter:     testNow.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, cpakPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	cpakCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return roots, cpakCert
}

func readRecordedToken(t *testing.T) []byte {
	t.Helper()
	token, err := os.ReadFile(recordedToken)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// readRecordedCPAK returns the recorded public CPAK as an ECDSA key.
func readRecordedCPAK(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	b, err := os.ReadFile(recordedCPAK)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		t.Fatalf("%s is not PEM", recordedCPAK)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("%s is %T, want an ECDSA key", recordedCPAK, pub)
	}
	return k
}

// endorse returns a vendor root generated at test time and a CPAK
// certificate it issued over pub: the vendor's endorsement of a CPAK it
// holds only the public half of.
func endorse(t *testing.T, pub *ecdsa.PublicKey) (*x509.Certificate, *x509.Certificate) {
	t.Helper()
	rootKey := mustKey(t, elliptic.P384())
	root := issue(t, "CCA vendor root", rootKey, nil, nil, true)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "CCA platform attestation key"},
		NotBefore:             testNow.Add(-time.Hour),
		NotAfter:              testNow.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, pub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return root, cert
}

// recordedOptions trusts root, presents cpak as the platform chain and
// admits the legacy profile the recorded token carries.
func recordedOptions(root, cpak *x509.Certificate) VerifyOptions {
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return VerifyOptions{Roots: pool, PlatformChain: []*x509.Certificate{cpak}, Now: testNow, Challenge: recordedChallenge, AllowLegacyProfile: true}
}

func TestVerifyRecordedTokenYieldsRealmMeasurementAsMeasured(t *testing.T) {
	roots, cpakCert := recordedVendor(t)
	ev, err := Verify(readRecordedToken(t), VerifyOptions{
		Roots:              roots,
		PlatformChain:      []*x509.Certificate{cpakCert},
		Now:                testNow,
		Challenge:          recordedChallenge,
		AllowLegacyProfile: true,
	})
	if err != nil {
		t.Fatalf("Verify recorded token: %v", err)
	}
	rim, ok := ev.Claim(ClaimRealmInitialMeasurement)
	if !ok {
		t.Fatalf("no %s claim in %+v", ClaimRealmInitialMeasurement, ev.Claims)
	}
	if rim.Class != ClassMeasured {
		t.Fatalf("realm initial measurement class = %q, want measured", rim.Class)
	}
	if len(rim.Value) == 0 {
		t.Fatal("realm initial measurement is empty")
	}
	if ev.PlatformProfile != profilePlatformLegacy || ev.RealmProfile != "" {
		t.Fatalf("profiles = %q, %q; want the legacy pair", ev.PlatformProfile, ev.RealmProfile)
	}
}

// TestVerifyRecordedTokenYieldsRecordedClaims verifies the token TF-RMM
// recorded, with its CPAK endorsed by a vendor root, and checks each
// recorded claim and its class.
func TestVerifyRecordedTokenYieldsRecordedClaims(t *testing.T) {
	root, cpak := endorse(t, readRecordedCPAK(t))
	ev, err := Verify(readRecordedToken(t), recordedOptions(root, cpak))
	if err != nil {
		t.Fatalf("Verify recorded token: %v", err)
	}
	if ev.PlatformProfile != profilePlatformLegacy {
		t.Fatalf("platform profile = %q, want %q", ev.PlatformProfile, profilePlatformLegacy)
	}
	if ev.RealmProfile != "" {
		t.Fatalf("realm profile = %q, want none", ev.RealmProfile)
	}
	if ev.RealmHashAlgorithm != "sha-256" {
		t.Fatalf("realm hash algorithm = %q, want sha-256", ev.RealmHashAlgorithm)
	}
	if !bytes.Equal(ev.RealmChallenge, bytes.Repeat([]byte{0xab}, 64)) {
		t.Fatalf("realm challenge = %x, want the recorded 0xab bytes", ev.RealmChallenge)
	}
	rim, ok := ev.Claim(ClaimRealmInitialMeasurement)
	if !ok {
		t.Fatal("no realm initial measurement claim")
	}
	if rim.Class != ClassMeasured {
		t.Fatalf("realm initial measurement class = %q, want %q", rim.Class, ClassMeasured)
	}
	if !bytes.Equal(rim.Value, make([]byte, 32)) {
		t.Fatalf("realm initial measurement = %x, want the recorded 32 zero bytes", rim.Value)
	}
	for _, name := range []string{"BL", "M1", "M2", "M3"} {
		c, ok := ev.Claim(ClaimPlatformSwComponent + name)
		if !ok || c.Class != ClassMeasured {
			t.Fatalf("platform component %s = %+v (found %v), want a measured claim", name, c, ok)
		}
	}
	for i := 0; i < 4; i++ {
		name := ClaimRealmExtensibleMeasurement + string(rune('0'+i))
		if c, ok := ev.Claim(name); !ok || c.Class != ClassRuntime {
			t.Fatalf("%s = %+v (found %v), want a runtime claim", name, c, ok)
		}
	}
}

func TestVerifyRecordedTokenRefusesBrokenChain(t *testing.T) {
	token := readRecordedToken(t)
	roots, cpakCert := recordedVendor(t)

	t.Run("CPAK certificate from another vendor root", func(t *testing.T) {
		otherRoots, _ := recordedVendor(t)
		_, err := Verify(token, VerifyOptions{Roots: otherRoots, PlatformChain: []*x509.Certificate{cpakCert}, Now: testNow, Challenge: recordedChallenge, AllowLegacyProfile: true})
		if !errors.Is(err, ErrPlatformChain) {
			t.Fatalf("err = %v, want ErrPlatformChain", err)
		}
	})

	t.Run("platform token not signed by the certified CPAK", func(t *testing.T) {
		v := newVendor(t)
		_, err := Verify(token, VerifyOptions{Roots: v.roots(), PlatformChain: []*x509.Certificate{v.cpakCert}, Now: testNow, Challenge: recordedChallenge, AllowLegacyProfile: true})
		if !errors.Is(err, ErrSignature) {
			t.Fatalf("err = %v, want ErrSignature", err)
		}
	})

	t.Run("recorded token with a flipped signature byte", func(t *testing.T) {
		broken := append([]byte(nil), token...)
		broken[len(broken)-1] ^= 0x01
		_, err := Verify(broken, VerifyOptions{Roots: roots, PlatformChain: []*x509.Certificate{cpakCert}, Now: testNow, Challenge: recordedChallenge, AllowLegacyProfile: true})
		if !errors.Is(err, ErrSignature) {
			t.Fatalf("err = %v, want ErrSignature", err)
		}
	})
}

// TestVerifyRecordedTokenRefusesEachBrokenLink breaks each link of the
// recorded token's chain: vendor root, CPAK, platform token signature and
// realm token signature.
func TestVerifyRecordedTokenRefusesEachBrokenLink(t *testing.T) {
	root, cpak := endorse(t, readRecordedCPAK(t))
	_, otherCPAK := endorse(t, readRecordedCPAK(t))
	wrongKeyRoot, wrongKeyCPAK := endorse(t, &mustKey(t, elliptic.P384()).PublicKey)

	tampered := func(t *testing.T, at func(tok []byte) int) []byte {
		tok := bytes.Clone(readRecordedToken(t))
		i := at(tok)
		if i < 0 {
			t.Fatal("recorded token lacks the byte to alter")
		}
		tok[i] ^= 0x01
		return tok
	}

	cases := []struct {
		name  string
		token func(t *testing.T) []byte
		opts  VerifyOptions
		want  error
	}{
		{
			name:  "CPAK certificate from another vendor root",
			token: readRecordedToken,
			opts:  recordedOptions(root, otherCPAK),
			want:  ErrPlatformChain,
		},
		{
			name:  "CPAK certificate expired",
			token: readRecordedToken,
			opts: func() VerifyOptions {
				o := recordedOptions(root, cpak)
				o.Now = testNow.Add(48 * time.Hour)
				return o
			}(),
			want: ErrPlatformChain,
		},
		{
			name:  "platform token not signed by the endorsed CPAK",
			token: readRecordedToken,
			opts:  recordedOptions(wrongKeyRoot, wrongKeyCPAK),
			want:  ErrSignature,
		},
		{
			// The last byte of the token is the last byte of the realm
			// token's signature.
			name: "realm token signature altered",
			token: func(t *testing.T) []byte {
				return tampered(t, func(tok []byte) int { return len(tok) - 1 })
			},
			opts: recordedOptions(root, cpak),
			want: ErrSignature,
		},
		{
			name: "platform token payload altered",
			token: func(t *testing.T) []byte {
				return tampered(t, func(tok []byte) int {
					return bytes.Index(tok, []byte("whatever.com"))
				})
			},
			opts: recordedOptions(root, cpak),
			want: ErrSignature,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := Verify(tc.token(t), tc.opts)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify error = %v, want %v", err, tc.want)
			}
			if ev != nil {
				t.Fatalf("refused token yielded evidence %+v", ev)
			}
		})
	}
}

// TestVerifyRecordedTokenRefusesReplay: the recorded token verifies only
// against the challenge it was made for. Without a verifier challenge, or
// with another one, it is refused as a replay.
func TestVerifyRecordedTokenRefusesReplay(t *testing.T) {
	root, cpak := endorse(t, readRecordedCPAK(t))
	t.Run("no verifier challenge", func(t *testing.T) {
		o := recordedOptions(root, cpak)
		o.Challenge = nil
		if _, err := Verify(readRecordedToken(t), o); !errors.Is(err, ErrNoChallenge) {
			t.Fatalf("Verify error = %v, want ErrNoChallenge", err)
		}
	})
	t.Run("another verifier challenge", func(t *testing.T) {
		o := recordedOptions(root, cpak)
		o.Challenge = bytes.Repeat([]byte{0xcd}, 64)
		if _, err := Verify(readRecordedToken(t), o); !errors.Is(err, ErrChallenge) {
			t.Fatalf("Verify error = %v, want ErrChallenge", err)
		}
	})
}

// TestVerifyRefusesLegacyProfileByDefault: without AllowLegacyProfile the
// recorded RMM 1.0 beta token is refused as malformed.
func TestVerifyRefusesLegacyProfileByDefault(t *testing.T) {
	roots, cpakCert := recordedVendor(t)
	_, err := Verify(readRecordedToken(t), VerifyOptions{Roots: roots, PlatformChain: []*x509.Certificate{cpakCert}, Now: testNow, Challenge: recordedChallenge})
	if !errors.Is(err, ErrMalformed) || !errors.Is(err, errLegacyProfile) {
		t.Fatalf("Verify error = %v, want ErrMalformed for the legacy profile", err)
	}
}

// TestVerifyRefusesLegacyProfileBeforeTheRealmKey shows the opt-in guard
// runs before the RAK is parsed: a legacy pair, correctly bound, whose RAK
// is a COSE_Key rather than the raw point the legacy token carries, is
// refused for its profile by default and for its RAK only with the option.
func TestVerifyRefusesLegacyProfileBeforeTheRealmKey(t *testing.T) {
	v := newVendor(t)
	p := newParts(v, t)
	p.legacyPlatform, p.noRealmProfile = true, true
	token := p.build(t)

	_, err := Verify(token, v.options(testChallenge))
	if !errors.Is(err, errLegacyProfile) || errors.Is(err, errRealmKey) {
		t.Fatalf("default Verify error = %v, want the legacy-profile refusal", err)
	}

	opts := v.options(testChallenge)
	opts.AllowLegacyProfile = true
	_, err = Verify(token, opts)
	if !errors.Is(err, ErrMalformed) || !errors.Is(err, errRealmKey) || errors.Is(err, errLegacyProfile) {
		t.Fatalf("opt-in Verify error = %v, want the RAK parsing error", err)
	}
}

// TestVerifyRefusesMalformedCurrentRealmKey: a current-profile realm token
// whose RAK does not decode as a COSE_Key, or decodes to a key that yields
// no public key, is refused as malformed with the realm-key cause.
func TestVerifyRefusesMalformedCurrentRealmKey(t *testing.T) {
	v := newVendor(t)
	symmetric, err := cbor.Marshal(map[int]any{1: 4, -1: []byte("0123456789abcdef")})
	if err != nil {
		t.Fatal(err)
	}
	for name, rak := range map[string][]byte{
		"not a COSE_Key": {0xff},
		"no public key":  symmetric,
	} {
		t.Run(name, func(t *testing.T) {
			p := newParts(v, t)
			p.rakClaim = rak
			_, err := Verify(p.build(t), v.options(testChallenge))
			if !errors.Is(err, ErrMalformed) || !errors.Is(err, errRealmKey) {
				t.Fatalf("Verify error = %v, want ErrMalformed and the realm-key cause", err)
			}
		})
	}
}

// TestVerifyRefusesMixedProfiles: the legacy platform profile goes only
// with a realm token without a profile claim, and the current platform
// profile only with the current realm profile.
func TestVerifyRefusesMixedProfiles(t *testing.T) {
	v := newVendor(t)
	// AllowLegacyProfile is set so the legacy cases reach the pairing
	// check rather than the legacy-profile opt-in refusal.
	opts := v.options(testChallenge)
	opts.AllowLegacyProfile = true
	for name, set := range map[string]func(*tokenParts){
		"legacy platform, current realm profile": func(p *tokenParts) { p.legacyPlatform = true },
		"current platform, no realm profile":     func(p *tokenParts) { p.noRealmProfile = true },
		"legacy platform, empty realm profile": func(p *tokenParts) {
			p.legacyPlatform, p.emptyRealmProfile = true, true
		},
		"current platform, empty realm profile": func(p *tokenParts) { p.emptyRealmProfile = true },
	} {
		t.Run(name, func(t *testing.T) {
			p := newParts(v, t)
			set(p)
			// The pairing check runs before the RAK is parsed, so the
			// refusal is not the legacy RAK's.
			if _, err := Verify(p.build(t), opts); !errors.Is(err, ErrMalformed) || errors.Is(err, errRealmKey) {
				t.Fatalf("Verify error = %v, want ErrMalformed for the profile pair", err)
			}
		})
	}
	t.Run("legacy pair with a COSE_Key RAK", func(t *testing.T) {
		p := newParts(v, t)
		p.legacyPlatform, p.noRealmProfile = true, true
		if _, err := Verify(p.build(t), opts); !errors.Is(err, ErrMalformed) {
			t.Fatalf("Verify error = %v, want ErrMalformed (legacy RAK is a raw point)", err)
		}
	})
}

// TestVerifyRefusesNullRealmProfileOnLegacyPair: the legacy realm token
// carries no profile claim, so a present one is refused even when its
// value is empty text, CBOR null or CBOR undefined, on a legacy pair
// that otherwise verifies.
func TestVerifyRefusesNullRealmProfileOnLegacyPair(t *testing.T) {
	v := newVendor(t)
	opts := v.options(testChallenge)
	opts.AllowLegacyProfile = true

	p := newParts(v, t)
	p.legacyPlatform, p.noRealmProfile, p.rawRAK = true, true, true
	ev, err := Verify(p.build(t), opts)
	if err != nil {
		t.Fatalf("legacy pair without a realm profile: Verify: %v", err)
	}
	if ev.RealmProfile != "" {
		t.Fatalf("realm profile = %q, want none", ev.RealmProfile)
	}

	for name, set := range map[string]func(*tokenParts){
		"empty":     func(p *tokenParts) { p.emptyRealmProfile = true },
		"null":      func(p *tokenParts) { p.nullRealmProfile = true },
		"undefined": func(p *tokenParts) { p.undefinedRealmProfile = true },
	} {
		t.Run(name, func(t *testing.T) {
			p := newParts(v, t)
			p.legacyPlatform, p.rawRAK = true, true
			set(p)
			ev, err := Verify(p.build(t), opts)
			if !errors.Is(err, ErrMalformed) || errors.Is(err, errRealmKey) {
				t.Fatalf("Verify error = %v, want ErrMalformed for the %s realm profile", err, name)
			}
			if ev != nil {
				t.Fatalf("refused token yielded evidence %+v", ev)
			}
		})
	}
}

// TestVerifyAcceptsTextLabelsOnLegacyPair: claims under text labels, which
// this package does not read, do not stop a legacy pair whose platform
// token carries its profile in claim 265 from verifying, and a null realm
// profile beside them is still refused.
func TestVerifyAcceptsTextLabelsOnLegacyPair(t *testing.T) {
	v := newVendor(t)
	opts := v.options(testChallenge)
	opts.AllowLegacyProfile = true

	p := newParts(v, t)
	p.legacyPlatform, p.noRealmProfile, p.rawRAK, p.textLabels = true, true, true, true
	ev, err := Verify(p.build(t), opts)
	if err != nil {
		t.Fatalf("legacy pair with text-labelled claims: Verify: %v", err)
	}
	if ev.PlatformProfile != profilePlatformLegacy || ev.RealmProfile != "" {
		t.Fatalf("profiles = %q, %q, want %q and none", ev.PlatformProfile, ev.RealmProfile, profilePlatformLegacy)
	}

	p = newParts(v, t)
	p.legacyPlatform, p.nullRealmProfile, p.rawRAK, p.textLabels = true, true, true, true
	ev, err = Verify(p.build(t), opts)
	if !errors.Is(err, ErrMalformed) || errors.Is(err, errRealmKey) {
		t.Fatalf("Verify error = %v, want ErrMalformed for the null realm profile", err)
	}
	if ev != nil {
		t.Fatalf("refused token yielded evidence %+v", ev)
	}
}

// TestVerifyAcceptsTextLabelsOnCurrentPair: claims under text labels, which
// this package does not read, do not stop a current-profile pair from
// verifying, and the realm profile in claim 265 beside them is still read.
func TestVerifyAcceptsTextLabelsOnCurrentPair(t *testing.T) {
	v := newVendor(t)
	p := newParts(v, t)
	p.textLabels = true
	ev, err := Verify(p.build(t), v.options(testChallenge))
	if err != nil {
		t.Fatalf("current pair with text-labelled claims: Verify: %v", err)
	}
	if ev.PlatformProfile != ProfilePlatform || ev.RealmProfile == "" {
		t.Fatalf("profiles = %q, %q, want %q and a realm profile", ev.PlatformProfile, ev.RealmProfile, ProfilePlatform)
	}
}
