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
	"path/filepath"
	"testing"
	"time"
)

// recordedDir holds the token TF-RMM recorded and its public CPAK
// (testdata/tf-rmm/README.md).
const recordedDir = "testdata/tf-rmm"

func recordedToken(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(recordedDir, "cca_token.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func recordedCPAK(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(recordedDir, "cca_platform.pub"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		t.Fatal("cca_platform.pub is not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("cca_platform.pub is %T, want an ECDSA key", pub)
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

func recordedOptions(root, cpak *x509.Certificate) VerifyOptions {
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return VerifyOptions{Roots: pool, PlatformChain: []*x509.Certificate{cpak}, Now: testNow}
}

// TestVerifyRecordedTokenYieldsRealmMeasurementAsMeasured verifies the
// token TF-RMM recorded, with its CPAK endorsed by a vendor root.
func TestVerifyRecordedTokenYieldsRealmMeasurementAsMeasured(t *testing.T) {
	root, cpak := endorse(t, recordedCPAK(t))
	ev, err := Verify(recordedToken(t), recordedOptions(root, cpak))
	if err != nil {
		t.Fatalf("Verify recorded token: %v", err)
	}
	if ev.PlatformProfile != ProfilePlatformSSD {
		t.Fatalf("platform profile = %q, want %q", ev.PlatformProfile, ProfilePlatformSSD)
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

// TestVerifyRecordedTokenRefusesBrokenChain breaks each link of the
// recorded token's chain: vendor root, CPAK, platform token signature and
// realm token signature.
func TestVerifyRecordedTokenRefusesBrokenChain(t *testing.T) {
	root, cpak := endorse(t, recordedCPAK(t))
	_, otherCPAK := endorse(t, recordedCPAK(t))
	wrongKeyRoot, wrongKeyCPAK := endorse(t, &mustKey(t, elliptic.P384()).PublicKey)

	tampered := func(t *testing.T, at func(tok []byte) int) []byte {
		tok := bytes.Clone(recordedToken(t))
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
			token: recordedToken,
			opts:  recordedOptions(root, otherCPAK),
			want:  ErrPlatformChain,
		},
		{
			name:  "CPAK certificate expired",
			token: recordedToken,
			opts: func() VerifyOptions {
				o := recordedOptions(root, cpak)
				o.Now = testNow.Add(48 * time.Hour)
				return o
			}(),
			want: ErrPlatformChain,
		},
		{
			name:  "platform token not signed by the endorsed CPAK",
			token: recordedToken,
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
