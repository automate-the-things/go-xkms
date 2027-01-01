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
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// schemeKeyStore states in its listing the signature algorithm each named key
// is fixed to, as the Cloud KMS and TPM 2.0 backends do.
type schemeKeyStore struct {
	xkms.Backend
	schemes map[string]x509.SignatureAlgorithm
	listErr error
}

func (k *schemeKeyStore) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if k.listErr != nil {
		return nil, k.listErr
	}
	keys, err := k.Backend.ListKeys(ctx)
	for _, key := range keys {
		key.SignatureAlgorithm = k.schemes[key.CN]
	}
	return keys, err
}

// TestCA_SchemeItsKeyCannotSignWith: a CA whose named signature algorithm is
// not the one its backend states for the key is refused before it is ready.
func TestCA_SchemeItsKeyCannotSignWith(t *testing.T) {
	const cn = "Pinned Issuing CA"
	for name, tc := range map[string]struct {
		named   types.SignatureAlgorithmName
		stated  x509.SignatureAlgorithm
		listErr error
		refused bool
	}{
		"PSS for a PKCS#1 v1.5 key": {named: types.SigSHA256WithRSAPSS, stated: x509.SHA256WithRSA, refused: true},
		"PKCS#1 v1.5 for a PSS key": {named: types.SigSHA256WithRSA, stated: x509.SHA256WithRSAPSS, refused: true},
		"another hash":              {named: types.SigSHA384WithRSAPSS, stated: x509.SHA256WithRSAPSS, refused: true},
		"no scheme the CA can name": {named: types.SigSHA256WithRSAPSS, stated: types.UnsupportedSignatureAlgorithm, refused: true},
		"the stated scheme":         {named: types.SigSHA256WithRSAPSS, stated: x509.SHA256WithRSAPSS},
		"nothing stated":            {named: types.SigSHA256WithRSAPSS},
		"a listing that fails":      {named: types.SigSHA256WithRSAPSS, listErr: errors.New("listing refused")},
		"the inherited default":     {stated: x509.SHA256WithRSA},
	} {
		t.Run(name, func(t *testing.T) {
			stores := newPinnedRootStores(t)
			build := func(named types.SignatureAlgorithmName, listErr error, stated x509.SignatureAlgorithm) TrustedCA {
				params := rsaIntermediateParams(t, stores, named)
				backend := &schemeKeyStore{Backend: params.KeyStore, listErr: listErr,
					schemes: map[string]x509.SignatureAlgorithm{cn: stated}}
				params.KeyStore, params.BackendForStore = backend, singleBackendFactory(backend)
				c, err := NewHierarchicalCA(params)
				require.NoError(t, err)
				return c
			}
			check := func(c TrustedCA, err error) {
				t.Helper()
				if !tc.refused {
					require.NoError(t, err)
					assert.True(t, c.IsInitialized())
					return
				}
				require.ErrorIs(t, err, ErrInvalidConfig)
				assert.ErrorContains(t, err, cn)
				assert.False(t, c.IsInitialized(), "the CA is not ready")
			}

			first := build(tc.named, tc.listErr, tc.stated)
			check(first, first.Init(t.Context()))
			loaded := build(tc.named, tc.listErr, tc.stated)
			check(loaded, loaded.Load(t.Context()))

			if tc.refused && tc.stated != types.UnsupportedSignatureAlgorithm {
				corrected := build(signatureAlgorithmToName(tc.stated), nil, tc.stated)
				require.NoError(t, corrected.Load(t.Context()), "the stored CA starts once its algorithm is corrected")
			}
		})
	}
}

// TestNewIntermediateCA_SchemeItsKeyCannotSignWith: the constructor of a single
// intermediate refuses the scheme before it stores the certificate.
func TestNewIntermediateCA_SchemeItsKeyCannotSignWith(t *testing.T) {
	const cn = "Scheme Intermediate"
	issuing := intermediateIdentity(cn, "Scheme Root")
	issuing.Keys[0].KeyAlgorithm = types.AlgorithmRSA
	issuing.Keys[0].ECCConfig = nil
	issuing.Keys[0].RSAConfig = &types.RSAConfig{KeySize: 2048}
	issuing.Keys[0].SignatureAlgorithm = types.SigSHA256WithRSAPSS
	backend := &schemeKeyStore{Backend: newInMemoryBackend(t),
		schemes: map[string]x509.SignatureAlgorithm{cn: x509.SHA256WithRSA}}
	params := &Params{
		Identity:         []Identity{rootIdentity("Scheme Root"), issuing},
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        newInMemoryCertStore(t),
	}
	root, err := NewParentCA(params)
	require.NoError(t, err)
	require.NoError(t, root.Init(t.Context()))

	_, err = NewIntermediateCA(t.Context(), params, root)
	require.ErrorIs(t, err, ErrInvalidConfig)
	_, err = params.CertStore.GetCertificate(cn)
	require.Error(t, err, "no certificate is stored")

	backend.schemes[cn] = x509.SHA256WithRSAPSS
	issued, err := NewIntermediateCA(t.Context(), params, root)
	require.NoError(t, err)
	assert.True(t, issued.IsInitialized())
}

// TestOfflineRoot_SchemeItsKeyCannotSignWith: a CA below an offline root does
// not become ready by its last import while an algorithm is refused.
func TestOfflineRoot_SchemeItsKeyCannotSignWith(t *testing.T) {
	f := newOfflineRootFixture(t)
	f.config.Identity[1].Keys[0].SignatureAlgorithm = types.SigECDSAWithSHA256
	_, requests := f.initWaiting(t)
	waiting := f.newCA(t)
	require.ErrorIs(t, waiting.Load(t.Context()), ErrAwaitingIssuedCA)
	require.NotEmpty(t, waiting.identityKeystores[offlineIssuingCN])
	for store, backend := range waiting.identityKeystores[offlineIssuingCN] {
		waiting.identityKeystores[offlineIssuingCN][store] = &schemeKeyStore{Backend: backend,
			schemes: map[string]x509.SignatureAlgorithm{offlineIssuingCN: x509.ECDSAWithSHA384}}
	}

	_, err := waiting.ImportIssuedCA(t.Context(), f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err, "a certificate is still awaited")
	_, err = waiting.ImportIssuedCA(t.Context(), f.root.sign(t, requests[offlineIssuingCN], nil))
	require.ErrorIs(t, err, ErrInvalidConfig)
	assert.ErrorContains(t, err, offlineIssuingCN)
	assert.False(t, waiting.IsInitialized(), "the CA is not ready")

	require.NoError(t, f.newCA(t).Load(t.Context()), "a key with no stated algorithm is not refused")
}
