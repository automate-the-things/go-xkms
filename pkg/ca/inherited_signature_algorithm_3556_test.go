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
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rsaIntermediateParams is a hierarchy over s whose issuing intermediate is
// made from the default configuration with only its key changed to RSA, so its
// signature algorithm is still the default's. named, when set, replaces it.
func rsaIntermediateParams(t *testing.T, s *pinnedRootStores, named types.SignatureAlgorithmName) *MultiIdentityParams {
	t.Helper()
	params := newPinnedHierarchyParams(t, s, "")
	key := params.Config.Identity[1].Keys[0]
	require.Equal(t, types.SigECDSAWithSHA256, key.SignatureAlgorithm)
	key.KeyAlgorithm = types.AlgorithmRSA
	key.ECCConfig = nil
	key.RSAConfig = &types.RSAConfig{KeySize: 2048}
	if named != "" {
		key.SignatureAlgorithm = named
	}
	return params
}

// TestLoad_RSAIntermediateWithInheritedAlgorithmIssues: an RSA intermediate
// that is stored, and whose configuration still carries the default signature
// algorithm for an ECDSA key, issues with the one that fits its key.
func TestLoad_RSAIntermediateWithInheritedAlgorithmIssues(t *testing.T) {
	stores := newPinnedRootStores(t)
	first, err := NewHierarchicalCA(rsaIntermediateParams(t, stores, ""))
	require.NoError(t, err)
	require.NoError(t, first.Init(t.Context()))

	loaded, err := NewHierarchicalCA(rsaIntermediateParams(t, stores, ""))
	require.NoError(t, err)
	require.NoError(t, loaded.Load(t.Context()))
	assert.Equal(t, x509.SHA256WithRSA, loaded.(*CA).DefaultSignatureAlgorithm())

	csr := codeSigningCSR(t, newECKey(t, elliptic.P256()), &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "leaf.example.com"},
		DNSNames: []string{"leaf.example.com"},
	})
	cert, err := loaded.SignCSR(t.Context(), csr, &SignOptions{TenantID: testTenant})
	require.NoError(t, err)
	assert.Equal(t, x509.SHA256WithRSA, cert.SignatureAlgorithm)
	issuer, err := stores.certs.GetCertificate("Pinned Issuing CA")
	require.NoError(t, err)
	require.Equal(t, x509.RSA, issuer.PublicKeyAlgorithm)
	assert.NoError(t, cert.CheckSignatureFrom(issuer))
}

// TestNew_NamedAlgorithmOfAnotherKeyIsRefused: every constructor refuses a
// signature algorithm that was named for a key that cannot sign with it.
func TestNew_NamedAlgorithmOfAnotherKeyIsRefused(t *testing.T) {
	for name, build := range map[string]func(*MultiIdentityParams) (TrustedCA, error){
		"hierarchy":      NewHierarchicalCA,
		"multi-identity": NewFromMultiIdentityConfig,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := build(rsaIntermediateParams(t, newPinnedRootStores(t), types.SigECDSAWithSHA384))
			require.ErrorIs(t, err, ErrInvalidConfig)
			assert.ErrorContains(t, err, "Pinned Issuing CA")
			_, err = build(rsaIntermediateParams(t, newPinnedRootStores(t), types.SigSHA384WithRSAPSS))
			require.NoError(t, err, "one that fits the key is accepted")
		})
	}

	t.Run("key attributes", func(t *testing.T) {
		build := func(algo x509.SignatureAlgorithm) error {
			stores := newPinnedRootStores(t)
			backend := newSoftwareBackend3061(t, stores)
			_, err := New(&Params{
				Config: &CAConfig{Identity: "Keyed CA", StoreType: types.StoreSoftware},
				KeyAttributes: &types.KeyAttributes{
					CN: "Keyed CA", KeyType: types.KeyTypeCA, StoreType: types.StoreSoftware,
					KeyAlgorithm: x509.ECDSA, SignatureAlgorithm: algo,
					ECCAttributes: &types.ECCAttributes{Curve: elliptic.P384()},
				},
				KeyStore:         backend,
				CertStore:        stores.certs,
				BackendForStore:  singleBackendFactory(backend),
				RevocationStore:  storage.NewMemory(),
				UnloggedIssuance: true,
			})
			return err
		}
		require.ErrorIs(t, build(x509.SHA256WithRSA), ErrInvalidConfig)
		require.NoError(t, build(x509.ECDSAWithSHA256), "a P-384 key signs with SHA-256 too")
	})
}
