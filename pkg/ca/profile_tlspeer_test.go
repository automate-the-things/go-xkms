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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTLSPeer_IssuesServerAndClientAuth checks that a certificate signed under
// tls-peer authenticates both ways, is not a CA, carries the names of the
// request and the caller's tenant, and has the client profile's default
// validity.
func TestTLSPeer_IssuesServerAndClientAuth(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	csr := codeSigningCSR(t, key, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "agent-01.fleet.example"},
		DNSNames: []string{"agent-01.fleet.example"},
		ExtraExtensions: []pkix.Extension{
			requestedExtension(t, oidBasicConstraintsExt, struct{}{}),
		},
	})

	cert, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Profile: ProfileNameTLSPeer})
	require.NoError(t, err)

	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, cert.ExtKeyUsage)
	assert.Equal(t, x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment, cert.KeyUsage)
	assert.True(t, cert.BasicConstraintsValid, "basic constraints are present")
	assert.False(t, cert.IsCA)
	assert.Equal(t, []string{"agent-01.fleet.example"}, cert.DNSNames)
	requireTenant(t, cert, testTenant)
	assert.Equal(t, NewClientProfile().DefaultValidity(), NewTLSPeerProfile().DefaultValidity())

	profile, err := NewDefaultProfileRegistry().Get("TLS-Peer")
	require.NoError(t, err, "tls-peer is a built-in profile")
	assert.Equal(t, ProfileNameTLSPeer, profile.Name())
}

// TestTLSPeer_RefusesACARequest checks that a CSR asking for a CA, or for a
// path length, and a certificate request asking for a CA are refused with
// ErrCARequestNotPermitted before anything is signed.
func TestTLSPeer_RefusesACARequest(t *testing.T) {
	type basicConstraints struct {
		IsCA       bool `asn1:"optional"`
		MaxPathLen int  `asn1:"optional,default:-1"`
	}
	csrs := map[string]pkix.Extension{
		"cA true":        requestedExtension(t, oidBasicConstraintsExt, basicConstraints{IsCA: true, MaxPathLen: -1}),
		"path length":    requestedExtension(t, oidBasicConstraintsExt, basicConstraints{MaxPathLen: 0}),
		"does not parse": {Id: oidBasicConstraintsExt, Value: []byte{0x01}},
		// SEQUENCE { INTEGER -1 }: an explicitly encoded negative path
		// length is invalid and still a path length.
		"negative path length":           {Id: oidBasicConstraintsExt, Value: []byte{0x30, 0x03, 0x02, 0x01, 0xff}},
		"cA false, negative path length": {Id: oidBasicConstraintsExt, Value: []byte{0x30, 0x06, 0x01, 0x01, 0x00, 0x02, 0x01, 0xff}},
	}
	for name, ext := range csrs {
		t.Run("csr/"+name, func(t *testing.T) {
			c := setupTestCA(t)
			csr := codeSigningCSR(t, newECKey(t, elliptic.P256()), &x509.CertificateRequest{
				Subject:         pkix.Name{CommonName: "agent-01"},
				ExtraExtensions: []pkix.Extension{ext},
			})
			cert, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Profile: ProfileNameTLSPeer})
			assert.Nil(t, cert)
			require.ErrorIs(t, err, ErrCARequestNotPermitted)
		})
	}

	requests := map[string]*CertificateRequest{
		"IsCA":          {IsCA: true, MaxPathLen: 1},
		"path length":   {MaxPathLen: 2},
		"path length 0": {MaxPathLenZero: true},
	}
	for name, request := range requests {
		t.Run("request/"+name, func(t *testing.T) {
			template := &x509.Certificate{}
			err := NewTLSPeerProfile().Apply(template, request)
			require.ErrorIs(t, err, ErrCARequestNotPermitted)
			assert.False(t, template.IsCA)
		})
	}

	t.Run("template", func(t *testing.T) {
		validator, ok := NewTLSPeerProfile().(TemplateValidator)
		require.True(t, ok)
		require.ErrorIs(t, validator.ValidateTemplate(&x509.Certificate{IsCA: true}), ErrCARequestNotPermitted)
		err := validator.ValidateTemplate(&x509.Certificate{ExtraExtensions: []pkix.Extension{{Id: oidBasicConstraintsExt}}})
		require.ErrorIs(t, err, ErrCARequestNotPermitted)
		require.NoError(t, validator.ValidateTemplate(&x509.Certificate{
			BasicConstraintsValid: true,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}))
	})
}

// TestTLSPeer_TenantSPIFFEAsClient checks that tls-peer and client stamp the
// same tenant SPIFFE SAN, and that both refuse a tenant equal to the cluster
// trust domain.
func TestTLSPeer_TenantSPIFFEAsClient(t *testing.T) {
	for _, profile := range []string{"client", ProfileNameTLSPeer} {
		t.Run(profile, func(t *testing.T) {
			c := setupTestCA(t)
			csrPEM, _ := makeLeafCSR(t, "agent-01")

			cert, err := c.SignCSRWithSPIFFE(context.Background(), csrPEM, profile, 30, "kms.example.com", "tenant-b", "", "")
			require.NoError(t, err)
			require.Len(t, cert.URIs, 1)
			assert.Equal(t, "spiffe://tenant-b/user/agent-01", cert.URIs[0].String())

			_, err = c.SignCSRWithSPIFFE(context.Background(), csrPEM, profile, 30, "kms.example.com", "kms.example.com", "", "")
			require.ErrorIs(t, err, spiffe.ErrTenantIsClusterTrustDomain)
		})
	}
}

// TestTLSPeer_RefusesExtKeyUsageOverride checks that a caller-supplied
// extended key usage extension, which crypto/x509 would sign in place of the
// profile's, is refused through Issuer.Issue, and that a template missing one
// of the two usages is refused.
func TestTLSPeer_RefusesExtKeyUsageOverride(t *testing.T) {
	key := newECKey(t, elliptic.P256())
	clientOnly, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 2}})
	require.NoError(t, err)

	cert, err := (&Issuer{Signer: key}).Issue(rand.Reader, &CertificateSpec{
		Serial:          big.NewInt(1),
		Subject:         pkix.Name{CommonName: "agent-01"},
		NotBefore:       time.Now(),
		NotAfter:        time.Now().Add(time.Hour),
		PublicKey:       key.Public(),
		Profile:         NewTLSPeerProfile(),
		ExtraExtensions: []pkix.Extension{{Id: oidExtKeyUsageExt, Value: clientOnly}},
	})
	assert.Nil(t, cert)
	require.ErrorIs(t, err, ErrExtKeyUsageNotPermitted)

	validator := NewTLSPeerProfile().(TemplateValidator)
	err = validator.ValidateTemplate(&x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	require.ErrorIs(t, err, ErrExtKeyUsageNotPermitted)
}

// TestTLSPeer_ValidityCap checks that tls-peer issues at most
// tlsPeerMaxLifetime on the sign route and through Issuer.Issue, refusing a
// longer request with ErrValidityExceedsProfile, and defaults to the client
// profile's validity.
func TestTLSPeer_ValidityCap(t *testing.T) {
	maxDays := int(tlsPeerMaxLifetime / (24 * time.Hour))
	bounded, ok := NewTLSPeerProfile().(LifetimeBoundedProfile)
	require.True(t, ok, "tls-peer is lifetime-bounded")
	assert.Equal(t, time.Duration(NewClientProfile().DefaultValidity())*24*time.Hour, bounded.DefaultLifetime())

	t.Run("sign route", func(t *testing.T) {
		c := setupTestCA(t)
		csrPEM, _ := makeLeafCSR(t, "agent-01")
		cert, err := c.SignCSR(context.Background(), csrPEM, &SignOptions{TenantID: testTenant, Profile: ProfileNameTLSPeer, ValidityDays: maxDays + 1})
		assert.Nil(t, cert)
		require.ErrorIs(t, err, ErrValidityExceedsProfile)

		cert, err = c.SignCSR(context.Background(), csrPEM, &SignOptions{TenantID: testTenant, Profile: ProfileNameTLSPeer, ValidityDays: maxDays})
		require.NoError(t, err)
		assert.Equal(t, tlsPeerMaxLifetime, cert.NotAfter.Sub(cert.NotBefore))
	})

	t.Run("issuer", func(t *testing.T) {
		key := newECKey(t, elliptic.P256())
		issue := func(days int) (*x509.Certificate, error) {
			now := time.Now()
			return (&Issuer{Signer: key}).Issue(rand.Reader, &CertificateSpec{
				Serial:    big.NewInt(1),
				Subject:   pkix.Name{CommonName: "agent-01"},
				NotBefore: now,
				NotAfter:  now.Add(time.Duration(days) * 24 * time.Hour),
				PublicKey: key.Public(),
				Profile:   NewTLSPeerProfile(),
			})
		}
		cert, err := issue(maxDays + 1)
		assert.Nil(t, cert)
		require.ErrorIs(t, err, ErrValidityExceedsProfile)

		_, err = issue(maxDays)
		require.NoError(t, err)
	})
}

// TestResolveLifetime_DayCountOverflow checks that a day count is checked
// before it becomes a Duration: 213504 days overflows int64 nanoseconds and
// wraps to about 25 minutes, which a lifetime-bounded profile must refuse
// and an unbounded one must leave to the day count rather than issue.
func TestResolveLifetime_DayCountOverflow(t *testing.T) {
	wrappingDays := 213504
	wrapped := time.Duration(wrappingDays) * 24 * time.Hour
	require.Positive(t, wrapped, "the day count wraps to a short positive lifetime")
	require.Less(t, wrapped, tlsPeerMaxLifetime)

	for _, days := range []int{wrappingDays, maxDurationDays + 1, math.MaxInt} {
		_, err := resolveLifetime(NewTLSPeerProfile(), 0, days)
		require.ErrorIs(t, err, ErrValidityExceedsProfile, "days %d", days)

		lifetime, err := resolveLifetime(NewClientProfile(), 0, days)
		require.NoError(t, err, "days %d", days)
		assert.Zero(t, lifetime, "an unbounded profile dates %d days by the day count", days)
	}

	lifetime, err := resolveLifetime(NewClientProfile(), 0, maxDurationDays)
	require.NoError(t, err)
	assert.Equal(t, time.Duration(maxDurationDays)*24*time.Hour, lifetime)

	t.Run("sign route", func(t *testing.T) {
		c := setupTestCA(t)
		csrPEM, _ := makeLeafCSR(t, "agent-01")
		cert, err := c.SignCSR(context.Background(), csrPEM, &SignOptions{TenantID: testTenant, Profile: ProfileNameTLSPeer, ValidityDays: wrappingDays})
		assert.Nil(t, cert)
		require.ErrorIs(t, err, ErrValidityExceedsProfile)
	})
}

// TestTLSPeer_RefusesBackwardsLifetime checks that ValidateTemplate refuses a
// certificate whose NotAfter is before its NotBefore, as a wrapped day count
// produces, rather than letting it under the maximum.
func TestTLSPeer_RefusesBackwardsLifetime(t *testing.T) {
	now := time.Now()
	err := NewTLSPeerProfile().(TemplateValidator).ValidateTemplate(&x509.Certificate{
		NotBefore:   now,
		NotAfter:    now.Add(-time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	})
	require.ErrorIs(t, err, ErrInvalidValidity)
}

// TestTLSPeer_RefusesBeforeKeyGeneration checks that IssueCertificateWithProfile
// refuses a CA request, a lifetime above the maximum, or a request carrying
// its own extended key usage or basic constraints extension, under tls-peer before
// the CA's keystore generates a key, so a refusal leaves the keystore
// unchanged; the same request asking for a leaf is issued.
func TestTLSPeer_RefusesBeforeKeyGeneration(t *testing.T) {
	c := setupTestCA(t)
	counting := countKeyGenerations(c)
	maxDays := int(tlsPeerMaxLifetime / (24 * time.Hour))
	attrsFor := func(cn string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:            cn,
			StoreType:     types.StoreSoftware,
			KeyType:       types.KeyTypeTLS,
			KeyAlgorithm:  x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		}
	}
	refused := map[string]struct {
		request  CertificateRequest
		sentinel error
	}{
		"IsCA":             {CertificateRequest{IsCA: true, Valid: 30}, ErrCARequestNotPermitted},
		"path length":      {CertificateRequest{MaxPathLen: 1, Valid: 30}, ErrCARequestNotPermitted},
		"path length zero": {CertificateRequest{MaxPathLenZero: true, Valid: 30}, ErrCARequestNotPermitted},
		"validity":         {CertificateRequest{Valid: maxDays + 1}, ErrValidityExceedsProfile},
		"extended key usage extension": {
			CertificateRequest{Valid: 30, ExtraExtensions: []pkix.Extension{{Id: oidExtKeyUsageExt, Value: []byte{0x30, 0x00}}}},
			ErrExtKeyUsageNotPermitted,
		},
		"basic constraints extension": {
			CertificateRequest{Valid: 30, ExtraExtensions: []pkix.Extension{{Id: oidBasicConstraintsExt, Value: []byte{0x30, 0x00}}}},
			ErrCARequestNotPermitted,
		},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			cn := "tls-peer-refused-" + strings.ReplaceAll(name, " ", "-")
			request := tc.request
			request.TenantID = testTenant
			request.Subject = Subject{CommonName: cn}
			request.KeyAttributes = attrsFor(cn)
			issued, err := c.IssueCertificateWithProfile(context.Background(), &request, ProfileNameTLSPeer)
			assert.Nil(t, issued)
			require.ErrorIs(t, err, tc.sentinel)
			assert.Zero(t, counting.generated.Load(), "a refused request generated a key")
			_, keyErr := c.keyStore.Signer(context.Background(), request.KeyAttributes)
			assert.Error(t, keyErr, "a refused request left a key in the keystore")
		})
	}

	// Control: a leaf request under the same profile generates its key, so
	// the absence above is the refusal's doing.
	attrs := attrsFor("tls-peer-control")
	issued, err := c.IssueCertificateWithProfile(context.Background(), &CertificateRequest{
		TenantID:      testTenant,
		Subject:       Subject{CommonName: attrs.CN},
		Valid:         30,
		KeyAttributes: attrs,
	}, ProfileNameTLSPeer)
	require.NoError(t, err)
	assert.False(t, issued.Certificate.IsCA)
	assert.EqualValues(t, 1, counting.generated.Load())
}
