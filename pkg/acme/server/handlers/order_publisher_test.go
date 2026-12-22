//go:build codec_json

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

package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

func dnsIdentifier(name string) entities.ACMEIdentifier {
	return entities.ACMEIdentifier{Type: common.AuthzTypeDNS, Value: name}
}

func TestPublisherIdentifier_AcceptsOneCanonicalName(t *testing.T) {
	name, err := publisherIdentifier([]entities.ACMEIdentifier{dnsIdentifier("plugins.example.com")})
	require.NoError(t, err)
	assert.Equal(t, "plugins.example.com", name)
}

func TestPublisherIdentifier_Refusals(t *testing.T) {
	for label, tc := range map[string]struct {
		identifiers []entities.ACMEIdentifier
		want        error
	}{
		"no identifier":  {nil, errPublisherIdentifierRequired},
		"two names":      {[]entities.ACMEIdentifier{dnsIdentifier("a.example.com"), dnsIdentifier("b.example.com")}, errPublisherIdentifierRequired},
		"an ip":          {[]entities.ACMEIdentifier{{Type: common.AuthzTypeIP, Value: "192.0.2.1"}}, errPublisherIdentifierRequired},
		"a wildcard":     {[]entities.ACMEIdentifier{dnsIdentifier("*.example.com")}, errPublisherWildcard},
		"upper case":     {[]entities.ACMEIdentifier{dnsIdentifier("Plugins.example.com")}, errPublisherIdentifierInvalid},
		"a trailing dot": {[]entities.ACMEIdentifier{dnsIdentifier("plugins.example.com.")}, errPublisherIdentifierInvalid},
		"an empty name":  {[]entities.ACMEIdentifier{dnsIdentifier("")}, errPublisherIdentifierInvalid},
	} {
		t.Run(label, func(t *testing.T) {
			_, err := publisherIdentifier(tc.identifiers)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

func TestPublisherChallenges_OffersOnlyDNS01(t *testing.T) {
	offered := []entities.ACMEChallenge{
		{ID: 1, Type: common.ChallengeTypeHTTP01},
		{ID: 2, Type: common.ChallengeTypeDNS01},
		{ID: 3, Type: common.ChallengeTypeDeviceAttest01},
	}
	kept, err := publisherChallenges(offered)
	require.NoError(t, err)
	require.Len(t, kept, 1)
	assert.Equal(t, common.ChallengeTypeDNS01, kept[0].Type)
	assert.Equal(t, uint64(2), kept[0].ID)
}

func TestPublisherChallenges_RefusesWithoutDNS01(t *testing.T) {
	_, err := publisherChallenges([]entities.ACMEChallenge{{Type: common.ChallengeTypeHTTP01}})
	assert.ErrorIs(t, err, errPublisherDNS01Unavailable)

	_, err = publisherChallenges(nil)
	assert.ErrorIs(t, err, errPublisherDNS01Unavailable)
}

// publisherAuthz is a valid authorization of name that the given
// challenges, each valid, validated.
func publisherAuthz(name string, validatedBy ...string) *entities.ACMEAuthorization {
	authz := &entities.ACMEAuthorization{Status: common.StatusValid, Identifier: dnsIdentifier(name)}
	for _, challengeType := range validatedBy {
		authz.Challenges = append(authz.Challenges, entities.ACMEChallenge{Type: challengeType, Status: common.StatusValid})
	}
	return authz
}

func TestRequirePublisherDNS01_AcceptsDNS01(t *testing.T) {
	authz := publisherAuthz("plugins.example.com", common.ChallengeTypeDNS01)
	// A challenge offered and never answered does not count against it.
	authz.Challenges = append(authz.Challenges, entities.ACMEChallenge{Type: common.ChallengeTypeHTTP01, Status: common.StatusPending})
	require.NoError(t, requirePublisherDNS01("plugins.example.com", []*entities.ACMEAuthorization{authz}))
}

func TestRequirePublisherDNS01_Refusals(t *testing.T) {
	const name = "plugins.example.com"
	pending := publisherAuthz(name, common.ChallengeTypeDNS01)
	pending.Status = common.StatusPending
	wildcard := publisherAuthz(name, common.ChallengeTypeDNS01)
	wildcard.Wildcard = true
	invalidDNS01 := publisherAuthz(name)
	invalidDNS01.Challenges = []entities.ACMEChallenge{{Type: common.ChallengeTypeDNS01, Status: common.StatusInvalid}}

	for label, authorizations := range map[string][]*entities.ACMEAuthorization{
		"no authorization":              nil,
		"a nil authorization":           {nil},
		"a pending authorization":       {pending},
		"validated by http-01":          {publisherAuthz(name, common.ChallengeTypeHTTP01)},
		"validated by device-attest-01": {publisherAuthz(name, common.ChallengeTypeDeviceAttest01)},
		"dns-01 and http-01 both":       {publisherAuthz(name, common.ChallengeTypeDNS01, common.ChallengeTypeHTTP01)},
		"no valid challenge":            {publisherAuthz(name)},
		"dns-01 failed":                 {invalidDNS01},
		"another name":                  {publisherAuthz("other.example.com", common.ChallengeTypeDNS01)},
		"a wildcard":                    {wildcard},
		"one of two not dns-01":         {publisherAuthz(name, common.ChallengeTypeDNS01), publisherAuthz(name, common.ChallengeTypeHTTP01)},
	} {
		t.Run(label, func(t *testing.T) {
			assert.ErrorIs(t, requirePublisherDNS01(name, authorizations), errPublisherNotDNS01Validated)
		})
	}
}

// A tenant with separate general and code-signing intermediates issues a
// publisher order under the code-signing one, and other orders under the
// general one.
func TestSigningPurpose_PublisherUsesCodeSigningIntermediate(t *testing.T) {
	tenantDAO := &mockTenantDAOSimple{tenants: map[string]*entities.Tenant{
		"tenant-1": {
			ID:     "tenant-1",
			Status: entities.TenantStatusActive,
			IntermediateCAs: []*entities.TenantIntermediateCA{
				{ID: "general", Purpose: entities.CAPurposeGeneral, Status: entities.CAStatusActive},
				{ID: "code-signing", Purpose: entities.CAPurposeCodeSigning, Status: entities.CAStatusActive},
			},
		},
	}}
	service, _, cleanup := setupTenantCAService(t, tenantDAO)
	defer cleanup()
	account := &entities.ACMEAccount{ID: 1, TenantID: "tenant-1"}

	publisher, err := service.resolveTenantSigningCA(context.Background(), account, signingPurpose(false, true))
	require.NoError(t, err)
	require.NotNil(t, publisher.IntermediateCA)
	assert.Equal(t, "code-signing", publisher.IntermediateCA.ID)

	general, err := service.resolveTenantSigningCA(context.Background(), account, signingPurpose(false, false))
	require.NoError(t, err)
	require.NotNil(t, general.IntermediateCA)
	assert.Equal(t, "general", general.IntermediateCA.ID)

	assert.Equal(t, entities.CAPurposeTPMEndorsement, signingPurpose(true, false))
}


// revocationCA is the global CA of a verifyIssuedPublisher test: it trusts
// one root and answers revocation lookups as told.
type revocationCA struct {
	*MockCA
	root       *x509.Certificate
	revoked    bool
	revokedErr error
	lookups    int
}

func (c *revocationCA) TrustedRootCertPool(_ *x509.Certificate) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	pool.AddCert(c.root)
	return pool, nil
}

func (c *revocationCA) IsRevoked(_ *big.Int) (bool, error) {
	c.lookups++
	return c.revoked, c.revokedErr
}

// publisherChain returns a root and a codeSigning leaf it signed.
func publisherChain(t *testing.T) (root, leaf *x509.Certificate) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "publisher test root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err = x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x3039),
		Subject:      pkix.Name{CommonName: publisherTestName},
		DNSNames:     []string{publisherTestName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey)
	require.NoError(t, err)
	leaf, err = x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	return root, leaf
}

// TestVerifyIssuedPublisher_GlobalChecksRevocation: a publisher
// certificate of the global CA is delivered only when the CA's revocation
// store answers and reports it unrevoked (review finding 6).
func TestVerifyIssuedPublisher_GlobalChecksRevocation(t *testing.T) {
	root, leaf := publisherChain(t)

	cases := []struct {
		name       string
		revoked    bool
		revokedErr error
		wantErr    bool
	}{
		{name: "unrevoked", wantErr: false},
		{name: "revoked", revoked: true, wantErr: true},
		{name: "store error", revokedErr: errors.New("revocation store unavailable"), wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			globalCA := &revocationCA{MockCA: &MockCA{}, root: root, revoked: tc.revoked, revokedErr: tc.revokedErr}
			s := &RestService{ca: globalCA}
			err := s.verifyIssuedPublisher(leaf, nil)
			assert.Equal(t, 1, globalCA.lookups, "the global CA's revocation store must be consulted")
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
