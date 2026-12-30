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

//go:build tpm_simulator

package ca

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"io"
	"log/slog"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tpmbackend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmblobtest"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newScopedSimulatorCABackend is newSimulatorCABackend with tenant scopes:
// the backend records which tenant each key belongs to.
func newScopedSimulatorCABackend(t *testing.T) xkms.Backend {
	t.Helper()
	tpmBackend, err := tpmbackend.NewBackend(&tpmbackend.Config{
		UseSimulator: true, Keys: tpmblobtest.New(t), CN: "ca-scoped-keystore-test",
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, tpmBackend.Close()) })
	tpm, ok := tpmBackend.TPM().(*pkgtpm2.TPM2)
	require.True(t, ok)
	registry, err := tpmpolicy.NewRegistry(testutil.NewMemoryDAOFactory(), 0)
	require.NoError(t, err)
	svc, err := tpmpolicy.NewService(tpmpolicy.Config{
		Registry:    registry,
		TPM:         tpm,
		PlatformSRK: tpmBackend.SRKAttributes(),
		Keys:        tpmBackend.KeyBackend(),
		TenantKeys:  tpmblobtest.New(t),
		Sealer:      tpm,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, svc.Close()) })
	tpmBackend.SetScopeProvider(svc)

	backend, err := xkms.New(&xkms.BackendConfig{Backend: tpmBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	return backend
}

// TestSignPublisherCSR_KMSKeyWithoutScopes: a tpm2 backend without tenant
// scopes opens one key for every tenant and records no owner, so a tenant
// gets no certificate for it and the system tenant does.
func TestSignPublisherCSR_KMSKeyWithoutScopes(t *testing.T) {
	tpm, cleanup := newSimulatorCABackend(t)
	defer cleanup()
	c := setupTestCA(t)
	c.keyStore = tpm
	ctx := context.Background()
	attrs := types.KeyAttributes{
		CN: "publisher-tpm2-unscoped", TenantID: testTenant, StoreType: types.StoreTPM2, KeyType: types.KeyTypeSigning,
		KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	generated := attrs
	_, err := tpm.GenerateECDSA(ctx, &generated)
	require.NoError(t, err)

	issue := func(tenant string) (*x509.Certificate, error) {
		asked := attrs
		asked.TenantID = tenant
		opened := asked
		signer, err := tpm.Signer(ctx, &opened)
		require.NoError(t, err, "the backend opens the key for any tenant")
		csr := codeSigningCSR(t, signer, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})
		return c.SignPublisherCSR(ctx, csr, &SignOptions{TenantID: tenant, BoundKey: &asked})
	}
	for _, tenant := range []string{testTenant, "tenant-other"} {
		cert, err := issue(tenant)
		require.ErrorIs(t, err, ErrBoundKeyNotFound, tenant)
		assert.Nil(t, cert)
	}
	cert, err := issue("system")
	require.NoError(t, err)
	requireTenant(t, cert, "system")
}

// TestSignPublisherCSR_PersistentHandleOfAnotherKey: attributes that carry the
// name of a listed key and the persistent handle of another open the other
// key, which gets no certificate under the listed key's name.
func TestSignPublisherCSR_PersistentHandleOfAnotherKey(t *testing.T) {
	tpm, cleanup := newSimulatorCABackend(t)
	defer cleanup()
	c := setupTestCA(t)
	c.keyStore = tpm
	ctx := context.Background()
	generate := func(cn string, handle uint32) types.KeyAttributes {
		attrs := types.KeyAttributes{
			CN: cn, StoreType: types.StoreTPM2, KeyType: types.KeyTypeSigning,
			KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		}
		if handle != 0 {
			attrs.TPMAttributes = &types.TPMAttributes{PersistentHandle: tpm2.TPMHandle(handle)}
		}
		generated := attrs
		_, err := tpm.GenerateECDSA(ctx, &generated)
		require.NoError(t, err)
		return attrs
	}
	generate("publisher-tpm2-listed", 0)
	persisted := generate("publisher-tpm2-persisted", 0x81010020)

	issue := func(asked types.KeyAttributes) (*x509.Certificate, error) {
		opened := asked
		signer, err := tpm.Signer(ctx, &opened)
		require.NoError(t, err)
		csr := codeSigningCSR(t, signer, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})
		return c.SignPublisherCSR(ctx, csr, &SignOptions{TenantID: "system", BoundKey: &asked})
	}
	_, err := issue(persisted)
	require.NoError(t, err, "the handle of the listed key itself")

	renamed := persisted
	renamed.CN = "publisher-tpm2-listed"
	cert, err := issue(renamed)
	require.ErrorIs(t, err, ErrPublisherKeyResidency)
	assert.Nil(t, cert)
}

// TestSignPublisherCSR_KMSKey: a key the tpm2 backend holds is certified
// under the publisher profile, on the backend's own statement of its store.
func TestSignPublisherCSR_KMSKey(t *testing.T) {
	tpm := newScopedSimulatorCABackend(t)
	c := setupTestCA(t)
	c.keyStore = tpm
	ctx := context.Background()

	rsaAttrs := types.KeyAttributes{
		CN: "publisher-tpm2-rsa", TenantID: testTenant, StoreType: types.StoreTPM2, KeyType: types.KeyTypeSigning,
		KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
	generated := rsaAttrs
	_, err := tpm.GenerateRSA(ctx, &generated)
	require.NoError(t, err)
	ecAttrs := types.KeyAttributes{
		CN: "publisher-tpm2-ecdsa", TenantID: testTenant, StoreType: types.StoreTPM2, KeyType: types.KeyTypeSigning,
		KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	generated = ecAttrs
	_, err = tpm.GenerateECDSA(ctx, &generated)
	require.NoError(t, err)

	for _, attrs := range []types.KeyAttributes{rsaAttrs, ecAttrs} {
		t.Run(attrs.KeyAlgorithm.String(), func(t *testing.T) {
			opened := attrs
			signer, err := tpm.Signer(ctx, &opened)
			require.NoError(t, err)
			csr := codeSigningCSR(t, signer, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})

			boundKey := attrs
			opts := &SignOptions{TenantID: testTenant, BoundKey: &boundKey}
			cert, err := c.SignPublisherCSR(ctx, csr, opts)
			require.NoError(t, err)

			assert.Equal(t, mustMarshalPub(t, signer.Public()), cert.RawSubjectPublicKeyInfo)
			assert.Equal(t, publisherName, cert.Subject.CommonName)
			assert.Equal(t, []string{publisherName}, cert.DNSNames)
			requireTenant(t, cert, testTenant)
			assert.Equal(t, x509.KeyUsageDigitalSignature, cert.KeyUsage)
			assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, cert.ExtKeyUsage)
			assert.False(t, cert.IsCA)
			assert.Equal(t, codeSigningDefaultLifetime, cert.NotAfter.Sub(cert.NotBefore))

			assert.Equal(t, attrs, boundKey, "the caller's key attributes are not changed")
			assert.Nil(t, opts.resolvedProfile, "the caller's options are not changed")
		})
	}
}
