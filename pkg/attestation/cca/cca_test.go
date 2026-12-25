package cca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// testNow is the verification time every test uses; the certificates the
// tests issue are valid around it.
var testNow = time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)

// testChallenge is the realm challenge of every token newParts builds:
// the verifier's nonce the tests pass in VerifyOptions.Challenge.
var testChallenge = bytes.Repeat([]byte{0xC1}, 64)

// vendor is a test CCA vendor: a root CA and a CPAK certificate it issued.
// Keys are generated at test time; no key material is committed.
type vendor struct {
	root     *x509.Certificate
	cpak     *ecdsa.PrivateKey
	cpakCert *x509.Certificate
}

func newVendor(t *testing.T) *vendor {
	t.Helper()
	rootKey := mustKey(t, elliptic.P256())
	root := issue(t, "CCA vendor root", rootKey, nil, nil, true)
	cpak := mustKey(t, elliptic.P256())
	cpakCert := issue(t, "CCA platform attestation key", cpak, root, rootKey, false)
	return &vendor{root: root, cpak: cpak, cpakCert: cpakCert}
}

func (v *vendor) roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(v.root)
	return p
}

func (v *vendor) options(challenge []byte) VerifyOptions {
	return VerifyOptions{
		Roots:         v.roots(),
		PlatformChain: []*x509.Certificate{v.cpakCert},
		Now:           testNow,
		Challenge:     challenge,
	}
}

func mustKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func issue(t *testing.T, cn string, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, ca bool) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             testNow.Add(-time.Hour),
		NotAfter:              testNow.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  ca,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if ca {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// tokenParts are the inputs of one CCA attestation token, in the layout
// of the Arm CCA token (RMM specification, CCA attestation token): a
// CBOR tag-399 collection of a platform token signed by the CPAK and a
// realm token signed by the RAK, the platform challenge being the hash
// of the RAK public key claim.
type tokenParts struct {
	cpak        *ecdsa.PrivateKey
	rak         *ecdsa.PrivateKey
	realmSigner *ecdsa.PrivateKey // signs the realm token; rak when nil
	bindKey     *ecdsa.PublicKey  // hashed into the platform challenge; rak's when nil
	challenge   []byte
	rim         []byte
	rems        [4][]byte
	rpv         []byte
	swMeasure   []byte
	// legacyPlatform signs the legacy platform profile; noRealmProfile
	// leaves the realm profile claim out, as the legacy realm token does.
	// platformProfile, when set, replaces the platform profile claim.
	legacyPlatform  bool
	noRealmProfile  bool
	platformProfile string
	// emptyRealmProfile sets the realm profile claim to an empty string;
	// nullRealmProfile sets it to CBOR null; undefinedRealmProfile sets
	// it to CBOR undefined.
	emptyRealmProfile     bool
	nullRealmProfile      bool
	undefinedRealmProfile bool
	// rawRAK carries the RAK as the raw uncompressed P-384 point the
	// legacy realm token carries, not as a COSE_Key.
	rawRAK bool
	// rakClaim, when set, replaces the RAK claim's bytes (and the hash
	// the platform challenge binds), so a malformed RAK reaches parsing.
	rakClaim []byte
	// textLabels adds a claim with a text label to both claims maps, as
	// a token may carry claims this package does not read.
	textLabels bool
	// lifecycle, when set, replaces the secured (0x3000) platform
	// security lifecycle claim.
	lifecycle *uint64
}

func newParts(v *vendor, t *testing.T) *tokenParts {
	t.Helper()
	p := &tokenParts{
		cpak:      v.cpak,
		rak:       mustKey(t, elliptic.P384()),
		challenge: testChallenge,
		rim:       sha512Sum([]byte("realm initial measurement")),
		rpv:       bytes.Repeat([]byte{0x50}, 64),
		swMeasure: sha256Sum([]byte("rmm firmware")),
	}
	for i := range p.rems {
		p.rems[i] = bytes.Repeat([]byte{byte(0xE0 + i)}, 64)
	}
	return p
}

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
func sha512Sum(b []byte) []byte { s := sha512.Sum512(b); return s[:] }

func coseKey(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	k, err := cose.NewKeyFromPublic(pub)
	if err != nil {
		t.Fatal(err)
	}
	b, err := k.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sign1(t *testing.T, key *ecdsa.PrivateKey, payload any) []byte {
	t.Helper()
	body, err := cbor.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	alg := cose.AlgorithmES256
	if key.Curve == elliptic.P384() {
		alg = cose.AlgorithmES384
	}
	signer, err := cose.NewSigner(alg, key)
	if err != nil {
		t.Fatal(err)
	}
	msg := cose.NewSign1Message()
	msg.Headers.Protected.SetAlgorithm(alg)
	msg.Payload = body
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		t.Fatal(err)
	}
	out, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (p *tokenParts) build(t *testing.T) []byte {
	t.Helper()
	rakPub := coseKey(t, &p.rak.PublicKey)
	if p.rawRAK {
		raw, err := p.rak.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		rakPub = raw
	}
	if p.rakClaim != nil {
		rakPub = p.rakClaim
	}
	bindPub := rakPub
	if p.bindKey != nil {
		bindPub = coseKey(t, p.bindKey)
	}
	realmSigner := p.rak
	if p.realmSigner != nil {
		realmSigner = p.realmSigner
	}
	realm := map[int]any{
		claimProfile:                     ProfileRealm,
		claimChallenge:                   p.challenge,
		claimRealmPersonalization:        p.rpv,
		claimRealmInitialMeasurement:     p.rim,
		claimRealmExtensibleMeasurements: [][]byte{p.rems[0], p.rems[1], p.rems[2], p.rems[3]},
		claimRealmHashAlgorithm:          "sha-512",
		claimRealmPublicKey:              rakPub,
		claimRealmPublicKeyHashAlg:       "sha-256",
	}
	if p.noRealmProfile {
		delete(realm, claimProfile)
	}
	if p.emptyRealmProfile {
		realm[claimProfile] = ""
	}
	if p.nullRealmProfile {
		realm[claimProfile] = nil
	}
	if p.undefinedRealmProfile {
		realm[claimProfile] = cbor.RawMessage{0xf7}
	}
	platform := map[int]any{
		claimProfile:                  ProfilePlatform,
		claimChallenge:                sha256Sum(bindPub),
		claimPlatformImplementationID: bytes.Repeat([]byte{0xA1}, 32),
		claimPlatformInstanceID:       append([]byte{0x01}, bytes.Repeat([]byte{0xB2}, 32)...),
		claimPlatformConfig:           []byte{0xCF, 0xD1},
		claimPlatformLifecycle:        0x3000,
		claimPlatformSwComponents: []map[int]any{{
			swComponentType:        "RMM",
			swComponentMeasurement: p.swMeasure,
			swComponentSignerID:    bytes.Repeat([]byte{0x51}, 32),
			swComponentHashAlg:     "sha-256",
		}},
		claimPlatformVerificationService: "https://verifier.example/",
		claimPlatformHashAlgorithm:       "sha-256",
	}
	if p.legacyPlatform {
		platform[claimProfile] = profilePlatformLegacy
	}
	if p.platformProfile != "" {
		platform[claimProfile] = p.platformProfile
	}
	if p.lifecycle != nil {
		platform[claimPlatformLifecycle] = *p.lifecycle
	}
	var platformPayload, realmPayload any = platform, realm
	if p.textLabels {
		platformPayload = withTextLabel(platform, "vendor-note", "platform")
		realmPayload = withTextLabel(realm, "vendor-note", "realm")
	}
	token, err := cbor.Marshal(cbor.Tag{
		Number: tagCCAToken,
		Content: map[int][]byte{
			collectionPlatform: sign1(t, p.cpak, platformPayload),
			collectionRealm:    sign1(t, realmSigner, realmPayload),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// withTextLabel copies claims into a map that also carries a claim under
// the text label label.
func withTextLabel(claims map[int]any, label string, value any) map[any]any {
	out := make(map[any]any, len(claims)+1)
	for k, v := range claims {
		out[k] = v
	}
	out[label] = value
	return out
}

// TestVerifyYieldsRealmMeasurementAsMeasured is the row's acceptance: a CCA
// token in the recorded wire layout verifies against the vendor root and
// yields the realm initial measurement as a `measured` claim.
func TestVerifyYieldsRealmMeasurementAsMeasured(t *testing.T) {
	v := newVendor(t)
	p := newParts(v, t)
	ev, err := Verify(p.build(t), v.options(p.challenge))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if ev.PlatformProfile != ProfilePlatform || ev.RealmProfile != ProfileRealm {
		t.Fatalf("profiles = %q, %q", ev.PlatformProfile, ev.RealmProfile)
	}
	rim, ok := ev.Claim(ClaimRealmInitialMeasurement)
	if !ok {
		t.Fatalf("no %s claim in %+v", ClaimRealmInitialMeasurement, ev.Claims)
	}
	if rim.Class != ClassMeasured || string(rim.Class) != "measured" {
		t.Fatalf("realm initial measurement class = %q, want measured", rim.Class)
	}
	if !bytes.Equal(rim.Value, p.rim) {
		t.Fatalf("realm initial measurement = %x, want %x", rim.Value, p.rim)
	}
}

// TestVerifyClassifiesEveryClaim checks each realm and platform claim the
// token carries lands in the claim list with its class.
func TestVerifyClassifiesEveryClaim(t *testing.T) {
	v := newVendor(t)
	p := newParts(v, t)
	ev, err := Verify(p.build(t), v.options(testChallenge))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	want := map[string]struct {
		class Class
		value []byte
	}{
		ClaimRealmInitialMeasurement:          {ClassMeasured, p.rim},
		ClaimRealmExtensibleMeasurement + "0": {ClassRuntime, p.rems[0]},
		ClaimRealmExtensibleMeasurement + "3": {ClassRuntime, p.rems[3]},
		ClaimRealmPersonalization:             {ClassConfigured, p.rpv},
		ClaimPlatformConfig:                   {ClassConfigured, []byte{0xCF, 0xD1}},
		ClaimPlatformSwComponent + "RMM":      {ClassMeasured, p.swMeasure},
		ClaimPlatformImplementationID:         {ClassIdentity, bytes.Repeat([]byte{0xA1}, 32)},
	}
	for name, w := range want {
		c, ok := ev.Claim(name)
		if !ok {
			t.Errorf("claim %s missing", name)
			continue
		}
		if c.Class != w.class || !bytes.Equal(c.Value, w.value) {
			t.Errorf("claim %s = (%s, %x), want (%s, %x)", name, c.Class, c.Value, w.class, w.value)
		}
	}
	if ev.RealmHashAlgorithm != "sha-512" {
		t.Errorf("realm hash algorithm = %q", ev.RealmHashAlgorithm)
	}
}

// TestVerifyRefusesBrokenChain is the row's refusal: every break in the
// chain vendor root -> CPAK -> platform token -> RAK -> realm token is
// refused with its typed error.
func TestVerifyRefusesBrokenChain(t *testing.T) {
	v := newVendor(t)
	other := newVendor(t)

	cases := []struct {
		name  string
		token func(t *testing.T) []byte
		opts  func() VerifyOptions
		want  error
	}{
		{
			name:  "CPAK certificate from another vendor root",
			token: func(t *testing.T) []byte { return newParts(other, t).build(t) },
			opts: func() VerifyOptions {
				o := v.options(testChallenge)
				o.PlatformChain = []*x509.Certificate{other.cpakCert}
				return o
			},
			want: ErrPlatformChain,
		},
		{
			name: "platform token not signed by the CPAK",
			token: func(t *testing.T) []byte {
				p := newParts(v, t)
				p.cpak = mustKey(t, elliptic.P256())
				return p.build(t)
			},
			opts: func() VerifyOptions { return v.options(testChallenge) },
			want: ErrSignature,
		},
		{
			name: "realm key not bound to the platform challenge",
			token: func(t *testing.T) []byte {
				p := newParts(v, t)
				p.bindKey = &mustKey(t, elliptic.P384()).PublicKey
				return p.build(t)
			},
			opts: func() VerifyOptions { return v.options(testChallenge) },
			want: ErrRealmBinding,
		},
		{
			name: "realm token not signed by the RAK",
			token: func(t *testing.T) []byte {
				p := newParts(v, t)
				p.realmSigner = mustKey(t, elliptic.P384())
				return p.build(t)
			},
			opts: func() VerifyOptions { return v.options(testChallenge) },
			want: ErrSignature,
		},
		{
			name:  "expired CPAK certificate",
			token: func(t *testing.T) []byte { return newParts(v, t).build(t) },
			opts: func() VerifyOptions {
				o := v.options(testChallenge)
				o.Now = testNow.Add(48 * time.Hour)
				return o
			},
			want: ErrPlatformChain,
		},
		{
			name:  "realm challenge differs from the verifier's",
			token: func(t *testing.T) []byte { return newParts(v, t).build(t) },
			opts:  func() VerifyOptions { return v.options(bytes.Repeat([]byte{0x00}, 64)) },
			want:  ErrChallenge,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := Verify(tc.token(t), tc.opts())
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify error = %v, want %v", err, tc.want)
			}
			if ev != nil {
				t.Fatalf("refused token yielded evidence %+v", ev)
			}
		})
	}
}

// TestVerifyRefusesMalformed covers input that is not a CCA token and an
// options set with no vendor root.
func TestVerifyRefusesMalformed(t *testing.T) {
	v := newVendor(t)
	good := newParts(v, t).build(t)

	notTagged, err := cbor.Marshal(map[int][]byte{collectionPlatform: {0x01}})
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string][]byte{
		"empty":         nil,
		"not CBOR":      []byte("not a token"),
		"no tag 399":    notTagged,
		"truncated":     good[:len(good)/2],
		"trailing data": append(append([]byte{}, good...), 0x00),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(token, v.options(testChallenge)); !errors.Is(err, ErrMalformed) {
				t.Fatalf("Verify error = %v, want ErrMalformed", err)
			}
		})
	}

	t.Run("no vendor root", func(t *testing.T) {
		o := v.options(testChallenge)
		o.Roots = nil
		if _, err := Verify(good, o); !errors.Is(err, ErrTrustSource) {
			t.Fatalf("Verify error = %v, want ErrTrustSource", err)
		}
	})
	t.Run("no CPAK certificate", func(t *testing.T) {
		o := v.options(testChallenge)
		o.PlatformChain = nil
		if _, err := Verify(good, o); !errors.Is(err, ErrTrustSource) {
			t.Fatalf("Verify error = %v, want ErrTrustSource", err)
		}
	})
}

// TestVerifyRefusesMismatchedProfiles refuses a realm token in another
// profile than its platform token's, even when every signature verifies
// and the legacy profile is allowed.
func TestVerifyRefusesMismatchedProfiles(t *testing.T) {
	v := newVendor(t)
	cases := map[string]func(p *tokenParts){
		"SSD platform with a 2023 realm token":               func(p *tokenParts) { p.legacyPlatform = true },
		"2023 platform with a realm token naming no profile": func(p *tokenParts) { p.noRealmProfile = true },
		"unknown platform profile":                           func(p *tokenParts) { p.platformProfile = "tag:arm.com,2099:cca_platform#9.0.0" },
		"SSD realm token whose RAK is a COSE_Key, not a raw point": func(p *tokenParts) {
			p.legacyPlatform = true
			p.noRealmProfile = true
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := newParts(v, t)
			mutate(p)
			// AllowLegacyProfile is set so the SSD cases reach the pairing
			// checks rather than the opt-in refusal.
			opts := v.options(testChallenge)
			opts.AllowLegacyProfile = true
			ev, err := Verify(p.build(t), opts)
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("Verify error = %v, want ErrMalformed", err)
			}
			if ev != nil {
				t.Fatalf("refused token yielded evidence %+v", ev)
			}
		})
	}
}

// TestVerifyRefusesMissingChallenge: with no verifier challenge a token
// recorded earlier would replay, so Verify refuses options without one
// unless the caller sets SkipChallenge.
func TestVerifyRefusesMissingChallenge(t *testing.T) {
	v := newVendor(t)
	token := newParts(v, t).build(t)
	for name, challenge := range map[string][]byte{"nil": nil, "empty": {}} {
		t.Run(name+" challenge refused", func(t *testing.T) {
			ev, err := Verify(token, v.options(challenge))
			if !errors.Is(err, ErrNoChallenge) {
				t.Fatalf("Verify error = %v, want ErrNoChallenge", err)
			}
			if ev != nil {
				t.Fatalf("refused token yielded evidence %+v", ev)
			}
		})
	}
	for name, challenge := range map[string][]byte{"nil": nil, "empty": {}} {
		t.Run("SkipChallenge admits a token with a "+name+" challenge", func(t *testing.T) {
			o := v.options(challenge)
			o.SkipChallenge = true
			ev, err := Verify(token, o)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if ev == nil {
				t.Fatal("Verify returned no evidence")
			}
			if !bytes.Equal(ev.RealmChallenge, testChallenge) {
				t.Fatalf("realm challenge = %x, want %x", ev.RealmChallenge, testChallenge)
			}
		})
	}
	t.Run("SkipChallenge still compares a challenge that is set", func(t *testing.T) {
		o := v.options(bytes.Repeat([]byte{0x00}, 64))
		o.SkipChallenge = true
		if _, err := Verify(token, o); !errors.Is(err, ErrChallenge) {
			t.Fatalf("Verify error = %v, want ErrChallenge", err)
		}
	})
}

// TestVerifyAppraisesLifecycle admits only a secured platform (0x3000 to
// 0x30ff, the low byte implementation defined) and refuses every other
// state of the Arm CCA platform token profile.
func TestVerifyAppraisesLifecycle(t *testing.T) {
	v := newVendor(t)
	cases := []struct {
		name  string
		state uint64
		want  error
	}{
		{"unknown", 0x0000, ErrLifecycle},
		{"assembly and test", 0x1000, ErrLifecycle},
		{"CCA platform RoT provisioning", 0x2000, ErrLifecycle},
		{"secured", 0x3000, nil},
		{"secured, implementation-defined low byte", 0x30ff, nil},
		{"first value above the secured range", 0x3100, ErrLifecycle},
		{"non-CCA platform RoT debug", 0x4000, ErrLifecycle},
		{"recoverable CCA platform RoT debug", 0x5003, ErrLifecycle},
		{"decommissioned", 0x6000, ErrLifecycle},
		{"undefined state", 0x7000, ErrLifecycle},
		{"secured shifted out of range", 0x13000, ErrLifecycle},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newParts(v, t)
			state := tc.state
			p.lifecycle = &state
			ev, err := Verify(p.build(t), v.options(testChallenge))
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify error = %v, want %v", err, tc.want)
			}
			if tc.want == nil && ev.PlatformLifecycle != state {
				t.Fatalf("platform lifecycle = %#x, want %#x", ev.PlatformLifecycle, state)
			}
			if tc.want != nil && ev != nil {
				t.Fatalf("refused token yielded evidence %+v", ev)
			}
		})
	}
}
