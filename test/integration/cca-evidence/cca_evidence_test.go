//go:build integration

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

// Package ccaevidence_test drives the cca-evidence row end to end, in
// process: a recorded Arm CCA token (TF-RMM on the Arm FVP, from
// github.com/veraison/ccatoken, see pkg/attestation/cca/testdata/README.md)
// is verified against a vendor root through a CPAK certificate chain, with
// and without an intermediate, and yields the realm initial measurement as
// a `measured` claim; every broken chain is refused.
package ccaevidence_test

import (
	"bytes"
	"crypto"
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
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/cca"
)

var (
	testdata = filepath.Join("..", "..", "..", "pkg", "attestation", "cca", "testdata")
	now      = time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

	// recordedChallenge is the realm challenge TF-RMM recorded in the
	// token: the nonce the verifier that asked for it passes, so the token
	// is fresh to that verifier and a replay to any other.
	recordedChallenge = bytes.Repeat([]byte{0xab}, 64)
)

// vendor is a CCA vendor root with an intermediate, generated at test
// time: the FVP CPAK has no vendor certificate, so the test stands in for
// the vendor that would issue one.
type vendor struct {
	root     *x509.Certificate
	inter    *x509.Certificate
	interKey *ecdsa.PrivateKey
	rootKey  *ecdsa.PrivateKey
}

func newVendor(t *testing.T) *vendor {
	t.Helper()
	v := &vendor{rootKey: newKey(t), interKey: newKey(t)}
	v.root = issue(t, "CCA vendor root", &v.rootKey.PublicKey, nil, v.rootKey, true, now.Add(-time.Hour), now.Add(24*time.Hour))
	v.inter = issue(t, "CCA vendor intermediate", &v.interKey.PublicKey, v.root, v.rootKey, true, now.Add(-time.Hour), now.Add(24*time.Hour))
	return v
}

func (v *vendor) roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(v.root)
	return p
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

// issue signs a certificate for pub under parent (self-signed when parent
// is nil).
func issue(t *testing.T, cn string, pub crypto.PublicKey, parent *x509.Certificate, parentKey crypto.Signer, ca bool, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if ca {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	if err != nil {
		t.Fatalf("issue %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse %s: %v", cn, err)
	}
	return cert
}

func recordedToken(t *testing.T) []byte {
	t.Helper()
	token, err := os.ReadFile(filepath.Join(testdata, "tf-rmm-cca-token.cbor"))
	if err != nil {
		t.Fatalf("read recorded token: %v", err)
	}
	return token
}

func recordedCPAK(t *testing.T) crypto.PublicKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(testdata, "tf-rmm-cpak.pub"))
	if err != nil {
		t.Fatalf("read recorded CPAK: %v", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("recorded CPAK: no PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse recorded CPAK: %v", err)
	}
	return pub
}

func verify(token []byte, roots *x509.CertPool, chain ...*x509.Certificate) (*cca.Evidence, error) {
	return cca.Verify(token, cca.VerifyOptions{
		Roots:              roots,
		PlatformChain:      chain,
		Now:                now,
		Challenge:          recordedChallenge,
		AllowLegacyProfile: true,
	})
}

func assertMeasured(t *testing.T, ev *cca.Evidence) {
	t.Helper()
	rim, ok := ev.Claim(cca.ClaimRealmInitialMeasurement)
	if !ok {
		t.Fatalf("no %s claim in %+v", cca.ClaimRealmInitialMeasurement, ev.Claims)
	}
	if rim.Class != cca.ClassMeasured {
		t.Fatalf("realm initial measurement class = %q, want %q", rim.Class, cca.ClassMeasured)
	}
	if len(rim.Value) == 0 {
		t.Fatal("realm initial measurement is empty")
	}
	var rems int
	for _, c := range ev.Claims {
		if strings.HasPrefix(c.Name, cca.ClaimRealmExtensibleMeasurement) {
			rems++
			if c.Class != cca.ClassRuntime {
				t.Fatalf("%s class = %q, want %q", c.Name, c.Class, cca.ClassRuntime)
			}
		}
	}
	if rems == 0 {
		t.Fatalf("no realm extensible measurement claim in %+v", ev.Claims)
	}
}

func TestCCAEvidence_RecordedTokenYieldsRealmMeasurementAsMeasured(t *testing.T) {
	token := recordedToken(t)
	cpak := recordedCPAK(t)
	v := newVendor(t)

	t.Run("CPAK certified by the vendor root", func(t *testing.T) {
		cert := issue(t, "CCA CPAK (FVP)", cpak, v.root, v.rootKey, false, now.Add(-time.Hour), now.Add(time.Hour))
		ev, err := verify(token, v.roots(), cert)
		if err != nil {
			t.Fatalf("verify recorded token: %v", err)
		}
		assertMeasured(t, ev)
	})

	t.Run("CPAK certified through an intermediate", func(t *testing.T) {
		cert := issue(t, "CCA CPAK (FVP)", cpak, v.inter, v.interKey, false, now.Add(-time.Hour), now.Add(time.Hour))
		ev, err := verify(token, v.roots(), cert, v.inter)
		if err != nil {
			t.Fatalf("verify recorded token: %v", err)
		}
		assertMeasured(t, ev)
	})
}

func TestCCAEvidence_BrokenChainRefused(t *testing.T) {
	token := recordedToken(t)
	cpak := recordedCPAK(t)
	v := newVendor(t)
	good := issue(t, "CCA CPAK (FVP)", cpak, v.inter, v.interKey, false, now.Add(-time.Hour), now.Add(time.Hour))

	cases := []struct {
		name  string
		roots *x509.CertPool
		chain []*x509.Certificate
		want  error
	}{
		{"intermediate missing", v.roots(), []*x509.Certificate{good}, cca.ErrPlatformChain},
		{"another vendor root", newVendor(t).roots(), []*x509.Certificate{good, v.inter}, cca.ErrPlatformChain},
		{"CPAK certificate expired", v.roots(), []*x509.Certificate{
			issue(t, "CCA CPAK (FVP)", cpak, v.inter, v.interKey, false, now.Add(-2*time.Hour), now.Add(-time.Hour)), v.inter,
		}, cca.ErrPlatformChain},
		{"certificate for another CPAK", v.roots(), []*x509.Certificate{
			issue(t, "CCA CPAK (other)", &newKey(t).PublicKey, v.inter, v.interKey, false, now.Add(-time.Hour), now.Add(time.Hour)), v.inter,
		}, cca.ErrSignature},
		{"no vendor root", nil, []*x509.Certificate{good, v.inter}, cca.ErrTrustSource},
		{"no CPAK certificate", v.roots(), nil, cca.ErrTrustSource},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := verify(token, tc.roots, tc.chain...)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if ev != nil {
				t.Fatalf("refused token returned evidence %+v", ev)
			}
		})
	}

	t.Run("token with a flipped signature byte", func(t *testing.T) {
		broken := append([]byte(nil), token...)
		broken[len(broken)-1] ^= 0x01
		if _, err := verify(broken, v.roots(), good, v.inter); !errors.Is(err, cca.ErrSignature) {
			t.Fatalf("err = %v, want %v", err, cca.ErrSignature)
		}
	})

	t.Run("challenge other than the verifier's", func(t *testing.T) {
		_, err := cca.Verify(token, cca.VerifyOptions{
			Roots: v.roots(), PlatformChain: []*x509.Certificate{good, v.inter},
			Now: now, Challenge: make([]byte, 64), AllowLegacyProfile: true,
		})
		if !errors.Is(err, cca.ErrChallenge) {
			t.Fatalf("err = %v, want %v", err, cca.ErrChallenge)
		}
	})
}
