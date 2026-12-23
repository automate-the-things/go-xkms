//go:build tpm_simulator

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

package deviceattest01_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/android"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format/formattest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/require"
)

// startupFixtures are the conformance fixtures of the start-up formats this
// package does not verify itself, by name.
var startupFixtures = map[format.Name]func(*testing.T) formattest.Fixture{
	format.Name(attestation.FormatAndroidKey): androidConformanceFixture,
}

// androidConformanceFixture is two Android devices, each an attestation key
// certified under one root, as the Android test chains build them
// (appraisaltest): each piece of evidence is a new key the device's
// attestation key certifies with the key attestation extension made for the
// nonce, presented as a SignCSR request for that key. The anchors are a
// server whose android-key-attestation anchor is that root and whose
// enrollment policy allows the fixture application; the untrusted server's
// anchor is another root.
func androidConformanceFixture(t *testing.T) formattest.Fixture {
	t.Helper()
	newAuthority := func(parent *appraisaltest.Authority, name string) *appraisaltest.Authority {
		var (
			a   *appraisaltest.Authority
			err error
		)
		if parent == nil {
			a, err = appraisaltest.NewAuthority(name)
		} else {
			a, err = appraisaltest.NewIntermediateAuthority(parent, name)
		}
		require.NoError(t, err)
		return a
	}
	root := newAuthority(nil, "conformance android root")
	stranger := newAuthority(nil, "conformance untrusted android root")
	device := newAuthority(root, "conformance android device")
	other := newAuthority(root, "conformance android other device")
	return formattest.Fixture{
		Evidence:        androidEvidence(device, root),
		OtherDevice:     androidEvidence(other, root),
		Device:          androidDeviceName(device),
		OtherDeviceName: androidDeviceName(other),
		Anchors:         androidServer(t, root),
		Untrusted:       androidServer(t, stranger),
	}
}

// androidDeviceName is the identity of the device whose attestation key a
// is: the hex SHA-256 of the key's SubjectPublicKeyInfo.
func androidDeviceName(a *appraisaltest.Authority) string {
	sum := sha256.Sum256(a.Certificate.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// androidEvidence returns the SignCSR request of a new key the attestation
// key attester certifies for the nonce, with its chain to root.
func androidEvidence(attester, root *appraisaltest.Authority) func([]byte) ([]byte, error) {
	return func(nonce []byte) ([]byte, error) {
		ext, err := android.BuildAttestationExtensionWithOptions(4, android.SecurityLevelTrustedEnvironment,
			4, android.SecurityLevelTrustedEnvironment, nonce, nil,
			&android.AttestationExtensionOptions{
				RootOfTrust:   appraisaltest.LockedVerifiedBoot(),
				Origin:        android.OriginGenerated,
				HasOrigin:     true,
				Purpose:       []int{android.PurposeSign},
				ApplicationID: appraisaltest.FixtureApplication(),
			})
		if err != nil {
			return nil, err
		}
		// local-keygen-ok: stands in for a key a handset's KeyMint generated; the server only verifies its attestation.
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
		if err != nil {
			return nil, err
		}
		leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber:    serial,
			Subject:         pkix.Name{CommonName: "Android Keystore Key"},
			NotBefore:       time.Now().Add(-time.Hour),
			NotAfter:        time.Now().Add(24 * time.Hour),
			KeyUsage:        x509.KeyUsageDigitalSignature,
			ExtraExtensions: []pkix.Extension{{Id: android.AndroidKeyAttestationOID, Value: ext}},
		}, attester.Certificate, &key.PublicKey, attester.Key)
		if err != nil {
			return nil, err
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "android conformance"},
		}, key)
		if err != nil {
			return nil, err
		}
		return json.Marshal(&transport.SignCSRRequest{
			CSRPEM:            pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}),
			AttestationFormat: attestation.FormatAndroidKey,
			AttestationChain:  [][]byte{leaf, attester.Certificate.Raw, root.Certificate.Raw},
		})
	}
}

// androidServer is a server whose android-key-attestation anchor is root and
// whose enrollment policy, the defaults otherwise, allows the fixture
// application.
func androidServer(t *testing.T, root *appraisaltest.Authority) *xkms.XKMSService {
	t.Helper()
	svc := &xkms.XKMSService{}
	require.NoError(t, svc.SetAttestationVerifiers(map[string]*attestation.Verifier{
		attestation.FormatAndroidKey: attestation.NewVerifier([]*x509.Certificate{root.Certificate}),
	}))
	policy := xkms.NewAndroidEnrollmentPolicy()
	policy.AllowedPackages[appraisaltest.FixtureApplicationPackage] = []string{appraisaltest.FixtureApplicationDigest}
	svc.SetAndroidEnrollmentPolicy(policy)
	return svc
}
