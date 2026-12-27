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

package ca_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/publicsurface"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// The golden certificate per profile is the public-surface-stability guard
// for the certificate profiles (docs/SPEC.md row public-surface-stability):
// each built-in profile of the default registry issues one certificate
// through Issuer.Issue from a fixed spec, and the certificate must match the
// profile's golden in pkg/ca/testdata/profile-golden byte for byte. The
// issuer key is Ed25519 (deterministic signatures: the reader passed to
// Issue is never read) and the subject key a
// fixed P-256 scalar, so the same profile always yields the same DER: a
// changed key usage, extended key usage, basic constraint, policy or
// extension fails the build. Before the release-candidate freeze a profile
// may change: regenerate with -update-profile-golden.
var updateProfileGolden = flag.Bool("update-profile-golden", false,
	"rewrite pkg/ca/testdata/profile-golden from the profiles of the default registry")

const profileGoldenDir = "testdata/profile-golden"

// profileGoldenTenantCAProfiles issue only under a recorded cluster CA of the
// issuing tenant, never under the fixed root here, and only the kubernetes
// build tag registers them: their goldens are in
// testdata/profile-golden/kubernetes, guarded by
// pkg/ca/profile_kubernetes_golden_test.go under that tag.
var profileGoldenTenantCAProfiles = map[string]bool{
	"kubernetes-client":  true,
	"kubernetes-serving": true,
}

// profileGoldenNames lists the profiles of the default registry this file
// guards: all of them but profileGoldenTenantCAProfiles.
func profileGoldenNames() []string {
	var names []string
	for _, name := range ca.NewDefaultProfileRegistry().List() {
		if !profileGoldenTenantCAProfiles[name] {
			names = append(names, name)
		}
	}
	return names
}

const profileGoldenHeader = `Golden certificate of the %q certificate profile (docs/SPEC.md row
public-surface-stability), issued by Issuer.Issue from the fixed spec of
pkg/ca/profile_golden_test.go. Regenerate with -update-profile-golden; from
the release-candidate freeze only an additive change is allowed.

`

// profileGoldenTime is the fixed notBefore of every golden certificate.
var profileGoldenTime = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

// profileGoldenSubjectKey is the fixed P-256 key every golden certifies.
func profileGoldenSubjectKey(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	scalar := sha256.Sum256([]byte("go-xkms public-surface-stability profile golden subject key"))
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar[:])
	if err != nil {
		t.Fatalf("fixed P-256 subject key: %v", err)
	}
	return &key.PublicKey
}

// profileGoldenSerial derives a golden's serial from its profile name, so a
// profile added to the registry leaves every other golden as it was.
func profileGoldenSerial(name string) int64 {
	sum := sha256.Sum256([]byte(name))
	return int64(binary.BigEndian.Uint32(sum[:4]))
}

// profileGoldenIssuer is a fixed self-signed Ed25519 root.
func profileGoldenIssuer(t *testing.T) *ca.Issuer {
	t.Helper()
	seed := sha256.Sum256([]byte("go-xkms public-surface-stability profile golden issuer key"))
	signer := ed25519.NewKeyFromSeed(seed[:])
	root, err := (&ca.Issuer{Signer: signer}).Issue(rand.Reader, &ca.CertificateSpec{
		Serial:    big.NewInt(1),
		Subject:   pkix.Name{CommonName: "go-xkms profile golden root", Country: []string{"US"}, Organization: []string{"go-xkms golden"}},
		NotBefore: profileGoldenTime,
		NotAfter:  profileGoldenTime.AddDate(10, 0, 0),
		Profile:   ca.NewCAProfile(),
		Request:   &ca.CertificateRequest{},
	})
	if err != nil {
		t.Fatalf("profile golden root: %v", err)
	}
	return &ca.Issuer{Signer: signer, Certificate: root}
}

// profileGoldenSpec is the fixed spec each profile issues its golden from:
// a common name and an organizational unit, plus the names and evidence a
// profile requires.
func profileGoldenSpec(t *testing.T, serial int64, profile ca.ProfileProvider) *ca.CertificateSpec {
	t.Helper()
	name := profile.Name()
	spec := &ca.CertificateSpec{
		Serial:    big.NewInt(serial),
		Subject:   pkix.Name{CommonName: name + " golden", OrganizationalUnit: []string{"golden"}},
		NotBefore: profileGoldenTime,
		NotAfter:  profileGoldenTime.AddDate(0, 0, max(profile.DefaultValidity(), 1)),
		PublicKey: profileGoldenSubjectKey(t),
		Profile:   profile,
		Request:   &ca.CertificateRequest{},
	}
	switch name {
	case ca.ProfileNameIPsecVTEP:
		spec.IPAddresses = []net.IP{net.ParseIP("192.0.2.1")}
	case ca.ProfileNamePublisher:
		spec.Subject.CommonName = "publisher.golden.example"
		spec.DNSNames = []string{"publisher.golden.example"}
	case ca.ProfileNameX509SVID:
		spec.URIs = []*url.URL{{Scheme: "spiffe", Host: "golden", Path: "/workload"}}
	case ca.ProfileNameDICEDeviceIdentity:
		layer, svn := 1, 3
		ext, err := dice.CreateTcbInfoExtension(&dice.TcbInfo{
			Vendor: "golden", Model: "golden", Version: "1.0.0", SVN: &svn, Layer: &layer,
			FWIDs: []dice.FWID{{HashAlg: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Digest: make([]byte, 32)}},
		})
		if err != nil {
			t.Fatalf("DICE TcbInfo extension: %v", err)
		}
		spec.Request.CSRExtensions = []pkix.Extension{ext}
	case ca.ProfileNameFIDO2Attestation:
		value, err := asn1.Marshal(ca.XKeyAAGUID[:])
		if err != nil {
			t.Fatalf("AAGUID extension: %v", err)
		}
		spec.Request.CSRExtensions = []pkix.Extension{{Id: ca.OIDFIDOGenCEAAGUID, Value: value}}
	}
	return spec
}

// renderCertificate renders the elements of cert a relying party depends on
// as surface lines, so a golden mismatch names what changed.
func renderCertificate(cert *x509.Certificate) []string {
	lines := []string{
		fmt.Sprintf("version %d", cert.Version),
		"serial " + cert.SerialNumber.String(),
		"signature-algorithm " + cert.SignatureAlgorithm.String(),
		"public-key-algorithm " + cert.PublicKeyAlgorithm.String(),
		"issuer " + cert.Issuer.String(),
		"subject " + cert.Subject.String(),
		"not-before " + cert.NotBefore.UTC().Format(time.RFC3339),
		"not-after " + cert.NotAfter.UTC().Format(time.RFC3339),
	}
	for _, ext := range cert.Extensions {
		lines = append(lines, fmt.Sprintf("extension %s critical=%t %s", ext.Id, ext.Critical, hex.EncodeToString(ext.Value)))
	}
	return lines
}

// readProfileGolden returns the certificate of a golden PEM file.
func readProfileGolden(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- golden path under testdata
	if err != nil {
		return nil, fmt.Errorf("read profile golden %s: %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("profile golden %s holds no CERTIFICATE block", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse profile golden %s: %w", path, err)
	}
	return cert, nil
}

// checkProfileGolden compares cert against the golden certificate at path.
func checkProfileGolden(name, path string, cert *x509.Certificate) error {
	golden, err := readProfileGolden(path)
	if err != nil {
		return err
	}
	if err := publicsurface.Check("certificate profile "+name, renderCertificate(golden), renderCertificate(cert)); err != nil {
		return err
	}
	if !bytes.Equal(golden.Raw, cert.Raw) {
		return fmt.Errorf("%w: certificate profile %s: DER differs from its golden", publicsurface.ErrSurfaceChanged, name)
	}
	return nil
}

func TestProfileGolden_EveryProfileIssuesItsGoldenCertificate(t *testing.T) {
	registry := ca.NewDefaultProfileRegistry()
	names := profileGoldenNames()
	if len(names) == 0 {
		t.Fatal("the default profile registry lists no profiles")
	}
	issuer := profileGoldenIssuer(t)

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			profile, err := registry.Get(name)
			if err != nil {
				t.Fatalf("get profile: %v", err)
			}
			cert, err := issuer.Issue(rand.Reader, profileGoldenSpec(t, profileGoldenSerial(name), profile))
			if err != nil {
				t.Fatalf("issue the golden certificate of profile %s: %v", name, err)
			}
			path := filepath.Join(profileGoldenDir, name+".pem")
			if *updateProfileGolden {
				body := fmt.Sprintf(profileGoldenHeader, name) +
					string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
				if err := os.MkdirAll(profileGoldenDir, 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := checkProfileGolden(name, path, cert); err != nil {
				t.Fatalf("an incompatible change of a certificate profile (docs/SPEC.md row public-surface-stability); "+
					"before the release-candidate freeze regenerate with -update-profile-golden: %v", err)
			}
		})
	}
}

// TestProfileGolden_EveryGoldenNamesARegisteredProfile refuses a golden
// whose profile left the registry: removing a profile is an incompatible
// change.
func TestProfileGolden_EveryGoldenNamesARegisteredProfile(t *testing.T) {
	entries, err := os.ReadDir(profileGoldenDir)
	if err != nil {
		t.Fatalf("read %s: %v", profileGoldenDir, err)
	}
	var goldens []string
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".pem"); ok {
			goldens = append(goldens, name)
		}
	}
	sort.Strings(goldens)
	if err := publicsurface.Check("certificate profiles", goldens, profileGoldenNames()); err != nil {
		t.Fatalf("the registered certificate profiles differ from their goldens: %v", err)
	}
}

// TestProfileGolden_RefusesAChangedProfile proves the guard fails: a
// certificate that differs from the golden in one extension, or that carries
// one extension more, is refused, and a missing golden is refused.
func TestProfileGolden_RefusesAChangedProfile(t *testing.T) {
	issuer := profileGoldenIssuer(t)
	profile := ca.NewServerProfile()
	golden, err := issuer.Issue(rand.Reader, profileGoldenSpec(t, 7, profile))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "server.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: golden.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkProfileGolden("server", path, golden); err != nil {
		t.Fatalf("an unchanged certificate must match its golden: %v", err)
	}

	changed, err := issuer.Issue(rand.Reader, profileGoldenSpec(t, 7, ca.NewClientProfile()))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkProfileGolden("server", path, changed); !errors.Is(err, publicsurface.ErrSurfaceChanged) {
		t.Fatalf("a changed extended key usage must be refused, got %v", err)
	}

	spec := profileGoldenSpec(t, 7, profile)
	spec.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: []byte{0x05, 0x00}}}
	added, err := issuer.Issue(rand.Reader, spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkProfileGolden("server", path, added); !errors.Is(err, publicsurface.ErrSurfaceChanged) {
		t.Fatalf("an added extension must be refused, got %v", err)
	}

	if err := checkProfileGolden("server", filepath.Join(dir, "missing.pem"), golden); err == nil {
		t.Fatal("a missing golden must be refused")
	}
}
