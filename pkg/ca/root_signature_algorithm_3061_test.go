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
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newKeyedRootCA builds a root-only CA over the stores through the server's
// constructor, with key as the configuration of its root key.
func newKeyedRootCA(t *testing.T, s *pinnedRootStores, key types.KeyConfig) *CA {
	t.Helper()
	swBackend, err := software.NewBackend(&software.Config{KeyStorage: s.keys})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: swBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)

	key.StoreType = types.StoreSoftware
	config := &MultiIdentityCAConfig{
		Identity: []Identity{{
			Subject: Subject{CommonName: "Keyed Root CA", Organization: "Organization", Country: "US"},
			Valid:   DefaultRootValidityYears,
			Keys:    []*types.KeyConfig{&key},
			IsRoot:  true,
		}},
		DefaultValidityDays: DefaultCertValidityDays,
	}
	caIface, err := NewFromMultiIdentityConfig(&MultiIdentityParams{
		Config:           config,
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        s.certs,
	})
	require.NoError(t, err)
	concrete, ok := caIface.(*CA)
	require.True(t, ok)
	return concrete
}

// requireRootSignedWith returns the CA's root certificate after checking that
// it verifies against its own key and carries the algorithm want.
func requireRootSignedWith(t *testing.T, c *CA, want x509.SignatureAlgorithm) *x509.Certificate {
	t.Helper()
	root, err := c.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, want, root.SignatureAlgorithm)
	require.NoError(t, root.CheckSignatureFrom(root))
	return root
}

// requireIssuesVerifiedLeaf issues a server certificate and verifies it
// against root.
func requireIssuesVerifiedLeaf(t *testing.T, c *CA, root *x509.Certificate) {
	t.Helper()
	issued, err := c.IssueCertificate(t.Context(), &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: "leaf.example.com"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"leaf.example.com"}},
		Valid:    30,
	})
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	_, err = issued.Certificate.Verify(x509.VerifyOptions{Roots: roots, DNSName: "leaf.example.com"})
	require.NoError(t, err)
}

func eccRootKey(curve types.EllipticCurve) types.KeyConfig {
	return types.KeyConfig{KeyAlgorithm: types.AlgorithmECDSA, ECCConfig: &types.ECCConfig{Curve: curve}}
}

func rsaRootKey() types.KeyConfig {
	return types.KeyConfig{KeyAlgorithm: types.AlgorithmRSA, RSAConfig: &types.RSAConfig{KeySize: 2048}}
}

// A root key whose configuration names no signature algorithm signs its root
// with the one that fits the key.
func TestInit_RootSignatureAlgorithmFitsKey(t *testing.T) {
	for name, tc := range map[string]struct {
		key  types.KeyConfig
		want x509.SignatureAlgorithm
	}{
		"RSA-2048": {rsaRootKey(), x509.SHA256WithRSA},
		"P-256":    {eccRootKey(types.CurveP256), x509.ECDSAWithSHA256},
		"P-384":    {eccRootKey(types.CurveP384), x509.ECDSAWithSHA384},
		"P-521":    {eccRootKey(types.CurveP521), x509.ECDSAWithSHA512},
		"Ed25519":  {types.KeyConfig{KeyAlgorithm: types.AlgorithmEd25519}, x509.PureEd25519},
	} {
		t.Run(name, func(t *testing.T) {
			c := newKeyedRootCA(t, newPinnedRootStores(t), tc.key)
			require.NoError(t, c.Init(t.Context()))
			root := requireRootSignedWith(t, c, tc.want)
			assert.Equal(t, tc.want, c.DefaultSignatureAlgorithm())
			requireIssuesVerifiedLeaf(t, c, root)
		})
	}
}

// A named signature algorithm is used, not the one derived from the key.
func TestInit_NamedRootSignatureAlgorithmIsUsed(t *testing.T) {
	rsaKey := rsaRootKey()
	rsaKey.SignatureAlgorithm = types.SigSHA512WithRSA
	p384Key := eccRootKey(types.CurveP384)
	p384Key.SignatureAlgorithm = types.SigECDSAWithSHA256

	for name, tc := range map[string]struct {
		key  types.KeyConfig
		want x509.SignatureAlgorithm
	}{
		"RSA with SHA-512":   {rsaKey, x509.SHA512WithRSA},
		"P-384 with SHA-256": {p384Key, x509.ECDSAWithSHA256},
	} {
		t.Run(name, func(t *testing.T) {
			c := newKeyedRootCA(t, newPinnedRootStores(t), tc.key)
			require.NoError(t, c.Init(t.Context()))
			requireRootSignedWith(t, c, tc.want)
		})
	}
}

// A P-384 root signed with SHA-256, as every P-384 root without a named
// algorithm once was, still loads and issues when the configuration names
// none. Loading leaves the stored root as it is.
func TestLoad_P384RootSignedWithSHA256(t *testing.T) {
	stores := newPinnedRootStores(t)
	key := eccRootKey(types.CurveP384)
	key.SignatureAlgorithm = types.SigECDSAWithSHA256
	first := newKeyedRootCA(t, stores, key)
	require.NoError(t, first.Init(t.Context()))
	stored := requireRootSignedWith(t, first, x509.ECDSAWithSHA256)

	again := newKeyedRootCA(t, stores, eccRootKey(types.CurveP384))
	require.NoError(t, again.Load(t.Context()))
	root := requireRootSignedWith(t, again, x509.ECDSAWithSHA256)
	assert.Equal(t, stored.Raw, root.Raw)
	requireIssuesVerifiedLeaf(t, again, root)
}

// An algorithm that is set but has no name is refused when the root is
// signed. It is neither replaced by ECDSA nor taken for an unset one.
func TestSignatureAlgorithmToName_UnnamedIsRefused(t *testing.T) {
	unnamed := x509.SignatureAlgorithm(9999)
	attrs := &types.KeyAttributes{KeyAlgorithm: x509.RSA, SignatureAlgorithm: unnamed}
	identity := caConfigToMultiIdentity(&CAConfig{Identity: "unnamed", IsRootCA: true}, attrs).Identity[0]

	_, err := identity.GetSignatureAlgorithm()
	require.ErrorIs(t, err, types.ErrUnknownSignatureAlgorithm)
}
