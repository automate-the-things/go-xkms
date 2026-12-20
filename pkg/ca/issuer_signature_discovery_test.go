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
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIssueCertificate_SignatureIsTheAdvertisedIssuerDefault: for each CA
// key type the certificate the CA issues is signed with the signature
// algorithm discovery advertises as the certificate-issuer default: the
// default XKMSService.Algorithms reports to a tenant caller of a service
// running this CA.
func TestIssueCertificate_SignatureIsTheAdvertisedIssuerDefault(t *testing.T) {
	x509Name := map[x509.SignatureAlgorithm]cryptoagility.Name{
		x509.ECDSAWithSHA256: cryptoagility.Name(types.SigECDSAWithSHA256),
		x509.ECDSAWithSHA384: cryptoagility.Name(types.SigECDSAWithSHA384),
		x509.ECDSAWithSHA512: cryptoagility.Name(types.SigECDSAWithSHA512),
		x509.SHA256WithRSA:   cryptoagility.Name(types.SigSHA256WithRSA),
		x509.PureEd25519:     cryptoagility.Name(types.SigEd25519),
	}
	for _, c := range []struct {
		desc string
		key  types.KeyConfig
	}{
		{"ECDSA P-256", types.KeyConfig{KeyAlgorithm: types.AlgorithmECDSA, Hash: types.HashSHA256,
			SignatureAlgorithm: types.SigECDSAWithSHA256, ECCConfig: &types.ECCConfig{Curve: types.CurveP256}}},
		{"ECDSA P-384", types.KeyConfig{KeyAlgorithm: types.AlgorithmECDSA, Hash: types.HashSHA384,
			SignatureAlgorithm: types.SigECDSAWithSHA384, ECCConfig: &types.ECCConfig{Curve: types.CurveP384}}},
		{"ECDSA P-521", types.KeyConfig{KeyAlgorithm: types.AlgorithmECDSA, Hash: types.HashSHA512,
			SignatureAlgorithm: types.SigECDSAWithSHA512, ECCConfig: &types.ECCConfig{Curve: types.CurveP521}}},
		{"RSA-2048", types.KeyConfig{KeyAlgorithm: types.AlgorithmRSA, Hash: types.HashSHA256,
			SignatureAlgorithm: types.SigSHA256WithRSA, RSAConfig: &types.RSAConfig{KeySize: 2048}}},
		{"Ed25519", types.KeyConfig{KeyAlgorithm: types.AlgorithmEd25519,
			SignatureAlgorithm: types.SigEd25519}},
	} {
		t.Run(c.desc, func(t *testing.T) {
			ca := setupTestCAWith(t, func(cfg *MultiIdentityCAConfig) {
				k := *cfg.Identity[0].Keys[0]
				k.KeyAlgorithm = c.key.KeyAlgorithm
				k.Hash = c.key.Hash
				k.SignatureAlgorithm = c.key.SignatureAlgorithm
				k.ECCConfig = c.key.ECCConfig
				k.RSAConfig = c.key.RSAConfig
				cfg.Identity[0].Keys = []*types.KeyConfig{&k}
			})
			caCert, err := ca.CACertificate()
			require.NoError(t, err)
			caKey, err := cryptoagility.KeyFromPublic(caCert.PublicKey)
			require.NoError(t, err)
			assert.Equal(t, cryptoagility.Name(c.key.KeyAlgorithm), caKey.Algorithm, "the CA runs the configured key")
			if c.key.ECCConfig != nil {
				assert.Equal(t, cryptoagility.Name(c.key.ECCConfig.Curve), caKey.Curve, "the CA runs the configured curve")
			}
			advertised := advertisedIssuerDefault(t, ca)
			require.NotEmpty(t, advertised, "the CA key has an issuer default")

			issued, err := ca.IssueCertificate(context.Background(), &CertificateRequest{
				TenantID: testTenant,
				Subject:  Subject{CommonName: "issuer-default.example.com"},
				SANS:     &SubjectAlternativeNames{DNS: []string{"issuer-default.example.com"}},
				Valid:    365,
			})
			require.NoError(t, err)
			require.NotNil(t, issued.Certificate)
			got, ok := x509Name[issued.Certificate.SignatureAlgorithm]
			require.True(t, ok, "issued signature %v has no name", issued.Certificate.SignatureAlgorithm)
			assert.Equal(t, advertised, got, "the issued certificate's signature is the advertised default")
		})
	}
}


// advertisedIssuerDefault is the certificate-issuer default algorithm
// discovery (XKMSService.Algorithms) reports to a tenant caller of a
// service with a software backend and c as its CA.
func advertisedIssuerDefault(t *testing.T, c *CA) cryptoagility.Name {
	t.Helper()
	svc, err := xkms.NewService(&xkms.ServiceConfig{Backends: map[string]xkms.Backend{"software": newMemoryTestBackend(t)}})
	require.NoError(t, err)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	svc.SetCA(c)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "caller", TenantID: testTenant})
	resp, err := svc.Algorithms(ctx)
	require.NoError(t, err)
	require.NotNil(t, resp.Allowed, "a tenant caller gets an allowed set")
	for _, u := range resp.Allowed.Uses {
		if u.Use == string(cryptoagility.UseCertificateIssuerSignature) {
			return cryptoagility.Name(u.Default)
		}
	}
	t.Fatal("discovery reports no certificate-issuer-signature use")
	return ""
}
