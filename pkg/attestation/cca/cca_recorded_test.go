package cca

import (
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

func TestVerifyRecordedTokenYieldsRealmMeasurementAsMeasured(t *testing.T) {
	roots, cpakCert := recordedVendor(t)
	ev, err := Verify(readRecordedToken(t), VerifyOptions{
		Roots:              roots,
		PlatformChain:      []*x509.Certificate{cpakCert},
		Now:                testNow,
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

func TestVerifyRecordedTokenRefusesBrokenChain(t *testing.T) {
	token := readRecordedToken(t)
	roots, cpakCert := recordedVendor(t)

	t.Run("CPAK certificate from another vendor root", func(t *testing.T) {
		otherRoots, _ := recordedVendor(t)
		_, err := Verify(token, VerifyOptions{Roots: otherRoots, PlatformChain: []*x509.Certificate{cpakCert}, Now: testNow, AllowLegacyProfile: true})
		if !errors.Is(err, ErrPlatformChain) {
			t.Fatalf("err = %v, want ErrPlatformChain", err)
		}
	})

	t.Run("platform token not signed by the certified CPAK", func(t *testing.T) {
		v := newVendor(t)
		_, err := Verify(token, VerifyOptions{Roots: v.roots(), PlatformChain: []*x509.Certificate{v.cpakCert}, Now: testNow, AllowLegacyProfile: true})
		if !errors.Is(err, ErrSignature) {
			t.Fatalf("err = %v, want ErrSignature", err)
		}
	})

	t.Run("recorded token with a flipped signature byte", func(t *testing.T) {
		broken := append([]byte(nil), token...)
		broken[len(broken)-1] ^= 0x01
		_, err := Verify(broken, VerifyOptions{Roots: roots, PlatformChain: []*x509.Certificate{cpakCert}, Now: testNow, AllowLegacyProfile: true})
		if !errors.Is(err, ErrSignature) {
			t.Fatalf("err = %v, want ErrSignature", err)
		}
	})
}

// TestVerifyRefusesMixedProfiles: the legacy platform profile goes only
// with a realm token without a profile claim, and the current platform
// profile only with the current realm profile.
// TestVerifyRefusesLegacyProfileByDefault: without AllowLegacyProfile the
// recorded RMM 1.0 beta token is refused as malformed.
func TestVerifyRefusesLegacyProfileByDefault(t *testing.T) {
	roots, cpakCert := recordedVendor(t)
	_, err := Verify(readRecordedToken(t), VerifyOptions{Roots: roots, PlatformChain: []*x509.Certificate{cpakCert}, Now: testNow})
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("Verify error = %v, want ErrMalformed", err)
	}
}

func TestVerifyRefusesMixedProfiles(t *testing.T) {
	v := newVendor(t)
	// AllowLegacyProfile is set so the legacy cases reach the pairing
	// check rather than the legacy-profile opt-in refusal.
	opts := v.options(nil)
	opts.AllowLegacyProfile = true
	for name, set := range map[string]func(*tokenParts){
		"legacy platform, current realm profile": func(p *tokenParts) { p.legacyPlatform = true },
		"current platform, no realm profile":     func(p *tokenParts) { p.noRealmProfile = true },
	} {
		t.Run(name, func(t *testing.T) {
			p := newParts(v, t)
			set(p)
			if _, err := Verify(p.build(t), opts); !errors.Is(err, ErrMalformed) {
				t.Fatalf("Verify error = %v, want ErrMalformed", err)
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
