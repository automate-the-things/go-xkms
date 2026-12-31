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

package xkms_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// These tests run the real CA behind the service, so they live in the
// external test package: pkg/ca imports pkg/xkms.

const (
	refusalTenant       = "tenant-a"
	ekProfileAlias      = "device-endorsement"
	publisherAlias      = "package-publisher"
	unresolvableProfile = "no-such-profile"
)

// newRefusalService returns the service over an initialized CA with a P-256
// root, a crypto policy store and an alias registered for the tcg-ek and the
// publisher profile, and the CA's certificate store.
func newRefusalService(t *testing.T) (*xkms.XKMSService, certstore.CertStore) {
	t.Helper()
	keys, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: keys, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	certs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)

	config := ca.DefaultMultiIdentityCAConfig()
	config.Identity = []ca.Identity{{
		Subject: ca.Subject{CommonName: "Refusal Root CA", Organization: "Test Organization"},
		Valid:   ca.DefaultRootValidityYears,
		Keys: []*types.KeyConfig{{
			KeyAlgorithm:       types.AlgorithmECDSA,
			Hash:               types.HashSHA256,
			SignatureAlgorithm: types.SigECDSAWithSHA256,
			StoreType:          types.StoreSoftware,
			ECCConfig:          &types.ECCConfig{Curve: types.CurveP256},
			KeyType:            "CA",
		}},
		IsRoot:        true,
		MaxPathLength: 1,
	}}
	authority, err := ca.NewFromMultiIdentityConfig(&ca.MultiIdentityParams{
		Config:   config,
		KeyStore: backend,
		BackendForStore: func(string, types.StoreType) (xkms.Backend, error) {
			return backend, nil
		},
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        certs,
	})
	require.NoError(t, err)
	require.NoError(t, authority.Init(context.Background()))
	concrete, ok := authority.(*ca.CA)
	require.True(t, ok, "%T", authority)
	require.NoError(t, concrete.Profiles().Register(ekProfileAlias, ca.NewTCGEndorsementKeyProfile()))
	publisher, err := concrete.Profiles().Get(ca.ProfileNamePublisher)
	require.NoError(t, err)
	require.NoError(t, concrete.Profiles().Register(publisherAlias, publisher))

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"software": backend},
		DefaultBackend: "software",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	svc.SetCA(concrete)
	policies, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(policies)
	return svc, certs
}

func refusalCSR(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// TestCAIssuance_ProfileRefusalIsNotMaskedByTheIssuerPolicy: a profile
// generic issuance never issues is refused with its own error, wrapped as
// issuance wraps it, whether or not a policy has retired the issuer's
// signature. The policy still refuses a TLS profile and a name the CA cannot
// resolve, and no refused request leaves a certificate.
func TestCAIssuance_ProfileRefusalIsNotMaskedByTheIssuerPolicy(t *testing.T) {
	svc, certs := newRefusalService(t)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "user@" + refusalTenant, TenantID: refusalTenant, Roles: []string{"admin"},
	})
	verbs := []struct {
		name, operation string
		issue           func(t *testing.T, cn, profile string) error
	}{
		{"SignCSR", "sign csr", func(t *testing.T, cn, profile string) error {
			resp, err := svc.SignCSR(ctx, &transport.SignCSRRequest{
				CSRPEM: refusalCSR(t, cn), Profile: profile, ValidityDays: 1,
			})
			assert.Equal(t, err == nil, resp != nil, "a certificate is returned only without an error")
			return err
		}},
		{"IssueCertificate", "issue certificate", func(t *testing.T, cn, profile string) error {
			resp, err := svc.IssueCertificate(ctx, &transport.IssueCertificateRequest{
				CommonName: cn, SANs: []string{"DNS:" + cn}, Profile: profile, ValidityDays: 1,
			})
			assert.Equal(t, err == nil, resp != nil, "a certificate is returned only without an error")
			return err
		}},
	}
	refusals := []struct {
		name, profile string
		want          error
	}{
		{"tcg-ek", ca.ProfileNameTCGEndorsementKey, ca.ErrEKProfileRefused},
		{"tcg-ek in another case", " TCG-EK ", ca.ErrEKProfileRefused},
		{"tcg-ek alias", ekProfileAlias, ca.ErrEKProfileRefused},
		{"tcg-ak", ca.ProfileNameTCGAttestationKey, ca.ErrAKProfileRefused},
		{"publisher", ca.ProfileNamePublisher, ca.ErrPublisherProfileRefused},
		{"publisher alias", publisherAlias, ca.ErrPublisherProfileRefused},
	}
	checkRefusals := func(t *testing.T) {
		t.Helper()
		for _, verb := range verbs {
			for _, tt := range refusals {
				t.Run(verb.name+"/"+tt.name, func(t *testing.T) {
					const cn = "refused.example"
					err := verb.issue(t, cn, tt.profile)
					require.ErrorIs(t, err, tt.want)
					assert.NotErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
					var op *xkms.ErrCAOperation
					require.ErrorAs(t, err, &op)
					assert.Equal(t, verb.operation, op.Operation)
					_, err = certs.GetCertificate(cn)
					assert.Error(t, err, "a refused request stored a certificate")
				})
			}
		}
	}

	t.Run("no policy", func(t *testing.T) {
		checkRefusals(t)
		for _, verb := range verbs {
			assert.NoError(t, verb.issue(t, verb.name+".example", "server"), verb.name+": the CA issues")
			assert.ErrorIs(t, verb.issue(t, "unresolved.example", unresolvableProfile), ca.ErrProfileNotFound, verb.name)
		}
	})

	_, err := svc.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{
		Scope: transport.CryptoPolicyScopeTenant,
		Policy: &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
			Use:     string(cryptoagility.UseCertificateIssuerSignature),
			Retired: []transport.CryptoPolicyRetirement{{Name: string(types.SigECDSAWithSHA256)}},
		}}},
	})
	require.NoError(t, err)

	t.Run("issuer signature retired", func(t *testing.T) {
		checkRefusals(t)
		for _, verb := range verbs {
			for _, profile := range []string{"server", unresolvableProfile} {
				t.Run(verb.name+"/"+profile, func(t *testing.T) {
					const cn = "retired.example"
					require.ErrorIs(t, verb.issue(t, cn, profile), cryptoagility.ErrNoAllowedAlgorithm)
					_, err := certs.GetCertificate(cn)
					assert.Error(t, err, "a refused request stored a certificate")
				})
			}
		}
	})
}
