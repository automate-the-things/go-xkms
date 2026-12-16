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

package ca

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// oidExtensionExtKeyUsage is id-ce-extKeyUsage (RFC 5280 §4.2.1.12).
var oidExtensionExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}

// issueTestEK issues an EK certificate over ekPub through IssueEKCertificate.
func issueTestEK(t *testing.T, ekPub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	ca := createTestCAForTCG(t)
	signerKey := generateTestECDSAKey(t)
	request := createTestCertRequest(t, signerKey, createSelfSignedEndorsementCACert(t, signerKey))
	request.Subject.CommonName = "EK profile test"
	cert, err := ca.IssueEKCertificate(context.Background(), request, ekPub)
	require.NoError(t, err)
	return cert
}

// TestEKCertificate_ECCKeyAgreementOnly_TCGEKProfile_3_2_15: TCG EK Credential
// Profile v2.6 §3.2.15 gives an ECC endorsement key keyAgreement and no other
// key usage; keyEncipherment belongs to an RSA EK.
func TestEKCertificate_ECCKeyAgreementOnly_TCGEKProfile_3_2_15(t *testing.T) {
	t.Parallel()
	cert := issueTestEK(t, generateTestECDSAKey(t).Public())

	assert.Equal(t, x509.KeyUsageKeyAgreement, cert.KeyUsage)
	assert.Zero(t, cert.KeyUsage&x509.KeyUsageKeyEncipherment, "an ECC EK must not carry keyEncipherment (§3.2.15)")
}

// TestEKCertificate_RSAKeyEnciphermentOnly_TCGEKProfile_3_2_15: §3.2.15 gives
// an RSA endorsement key keyEncipherment and no other key usage.
func TestEKCertificate_RSAKeyEnciphermentOnly_TCGEKProfile_3_2_15(t *testing.T) {
	t.Parallel()
	cert := issueTestEK(t, generateTestRSAKey(t).Public())

	assert.Equal(t, x509.KeyUsageKeyEncipherment, cert.KeyUsage)
	assert.Zero(t, cert.KeyUsage&x509.KeyUsageKeyAgreement, "an RSA EK must not carry keyAgreement (§3.2.15)")
}

// TestEKCertificate_EKUIsEKCertificateOnly_TCGEKProfile_3_2_16: §3.2.16 asks
// for tcg-kp-EKCertificate alone, non-critical. An endorsement key signs
// nothing, so neither TLS purpose may be present.
func TestEKCertificate_EKUIsEKCertificateOnly_TCGEKProfile_3_2_16(t *testing.T) {
	t.Parallel()
	for name, pub := range map[string]crypto.PublicKey{
		"ecc": generateTestECDSAKey(t).Public(),
		"rsa": generateTestRSAKey(t).Public(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cert := issueTestEK(t, pub)

			assert.NotContains(t, cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth, "serverAuth on an EK certificate (§3.2.16)")
			assert.NotContains(t, cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth, "clientAuth on an EK certificate (§3.2.16)")
			assert.Empty(t, cert.ExtKeyUsage, "no standard EKU purpose on an EK certificate (§3.2.16)")
			require.Len(t, cert.UnknownExtKeyUsage, 1)
			assert.True(t, cert.UnknownExtKeyUsage[0].Equal(OIDTCGKpEKCertificate))

			var found bool
			for _, ext := range cert.Extensions {
				if ext.Id.Equal(oidExtensionExtKeyUsage) {
					found = true
					assert.False(t, ext.Critical, "the EKU extension is non-critical (§3.2.16)")
				}
			}
			assert.True(t, found, "the EK certificate carries an EKU extension")
		})
	}
}

// TestEKProfile_RefusesUnknownKey_TCGEKProfile_3_2_15: the key usage of
// §3.2.15 is decided by the key's algorithm, so a template with no key, or a
// key that is neither RSA nor ECC, is refused rather than given a guessed key
// usage.
func TestEKProfile_RefusesUnknownKey_TCGEKProfile_3_2_15(t *testing.T) {
	t.Parallel()
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for name, pub := range map[string]crypto.PublicKey{
		"no key":  nil,
		"ed25519": edPub,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			template := &x509.Certificate{PublicKey: pub}
			err := NewTCGEndorsementKeyProfile().Apply(template, nil)
			assert.ErrorIs(t, err, ErrInvalidProfile)
			assert.Zero(t, template.KeyUsage, "a refused template carries no key usage")
		})
	}
}
