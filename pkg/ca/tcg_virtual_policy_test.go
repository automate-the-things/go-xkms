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

package ca

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
)

// certificatePoliciesExt is a certificatePolicies extension that names oids.
func certificatePoliciesExt(t *testing.T, oids ...asn1.ObjectIdentifier) pkix.Extension {
	t.Helper()
	type policy struct{ ID asn1.ObjectIdentifier }
	policies := make([]policy, 0, len(oids))
	for _, oid := range oids {
		policies = append(policies, policy{ID: oid})
	}
	value, err := asn1.Marshal(policies)
	require.NoError(t, err)
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 32}, Value: value}
}

// virtualTPMPolicyOID is evidence.OIDVirtualTPMPolicy as an
// asn1.ObjectIdentifier.
func virtualTPMPolicyOID(t *testing.T) asn1.ObjectIdentifier {
	t.Helper()
	oid := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 29377, 101, 30}
	require.True(t, evidence.OIDVirtualTPMPolicy.EqualASN1OID(oid))
	return oid
}

func TestIssueEKCertificate_VirtualTPMPolicyReserved(t *testing.T) {
	other := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 7}
	issue := func(t *testing.T, ext pkix.Extension) (*CA, *x509.Certificate, error) {
		t.Helper()
		testCA, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
		cert, err := issueEKActivated(t, testCA, context.Background(), withTestEKTPM(&CertificateRequest{
			TenantID:        testTenant,
			Subject:         Subject{CommonName: "ek-policy"},
			TPMManufacturer: softwareCSRManufacturer,
			ExtraExtensions: []pkix.Extension{ext},
		}), generateTestECDSAKey(t).Public())
		return testCA, cert, err
	}

	for name, ext := range map[string]pkix.Extension{
		"only policy":  certificatePoliciesExt(t, virtualTPMPolicyOID(t)),
		"later policy": certificatePoliciesExt(t, other, virtualTPMPolicyOID(t)),
	} {
		t.Run(name, func(t *testing.T) {
			testCA, cert, err := issue(t, ext)
			require.ErrorIs(t, err, ErrInvalidCertificate)
			assert.Nil(t, cert)
			stored, err := testCA.storedCertificate("ek-policy")
			require.NoError(t, err)
			assert.Nil(t, stored)
		})
	}

	t.Run("another policy is signed", func(t *testing.T) {
		_, cert, err := issue(t, certificatePoliciesExt(t, other))
		require.NoError(t, err)
		assert.False(t, evidence.HasVirtualTPMPolicy(cert))
	})
}

// TestIssuer_VirtualTPMPolicyReserved covers the two generic signing entry
// points, with the policy in each field crypto/x509 encodes it from.
func TestIssuer_VirtualTPMPolicyReserved(t *testing.T) {
	key := generateTestECDSAKey(t)
	iss := &Issuer{Signer: key, Certificate: createSelfSignedCACert(t, key)}
	leaf := generateTestECDSAKey(t).Public()
	policy := certificatePoliciesExt(t, virtualTPMPolicyOID(t))

	for name, set := range map[string]func(*x509.Certificate){
		"Policies":          func(c *x509.Certificate) { c.Policies = []x509.OID{evidence.OIDVirtualTPMPolicy} },
		"PolicyIdentifiers": func(c *x509.Certificate) { c.PolicyIdentifiers = []asn1.ObjectIdentifier{virtualTPMPolicyOID(t)} },
		"ExtraExtensions":   func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{policy} },
		"unparseable extension": func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: policy.Id, Value: []byte{0x30, 0x05, 0x01}}}
		},
	} {
		t.Run("Sign "+name, func(t *testing.T) {
			template := &x509.Certificate{
				SerialNumber: big.NewInt(7),
				Subject:      pkix.Name{CommonName: "leaf"},
				NotBefore:    time.Now().Add(-time.Minute),
				NotAfter:     time.Now().Add(time.Hour),
			}
			_, err := iss.Sign(rand.Reader, template, leaf)
			require.NoError(t, err)
			set(template)
			der, err := iss.Sign(rand.Reader, template, leaf)
			require.ErrorIs(t, err, ErrInvalidCertificate)
			assert.Nil(t, der)
		})
	}

	spec := &CertificateSpec{
		Serial:    big.NewInt(8),
		Subject:   pkix.Name{CommonName: "leaf", OrganizationalUnit: []string{testTenant}},
		NotBefore: time.Now().Add(-time.Minute),
		NotAfter:  time.Now().Add(time.Hour),
		PublicKey: leaf,
		Profile:   &baseProfile{name: "leaf"},
	}
	_, err := iss.Template(spec)
	require.NoError(t, err)
	spec.ExtraExtensions = []pkix.Extension{policy}
	template, err := iss.Template(spec)
	require.ErrorIs(t, err, ErrInvalidCertificate)
	assert.Nil(t, template)
}
