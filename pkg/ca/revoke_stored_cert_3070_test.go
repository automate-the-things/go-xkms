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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// replacingCertStore stores replacement under the revoked certificate's key
// just before the cleanup reaches the store, as an issuance running
// concurrently with the revocation would; GetCertificate does the same right
// after its read, where a separate read and delete would leave a window.
type replacingCertStore struct {
	certstore.CertStore
	replacement *x509.Certificate
}

func (r *replacingCertStore) GetCertificate(key string) (*x509.Certificate, error) {
	got, err := r.CertStore.GetCertificate(key)
	if storeErr := r.CertStore.StoreCertificate(r.replacement); storeErr != nil {
		return nil, storeErr
	}
	return got, err
}

func (r *replacingCertStore) DeleteCertificateIfStored(cert *x509.Certificate) (bool, error) {
	if err := r.CertStore.StoreCertificate(r.replacement); err != nil {
		return false, err
	}
	return r.CertStore.DeleteCertificateIfStored(cert)
}

// selfSignedStoreCert returns a self-signed leaf named cn (none when empty):
// the certificate store checks validity and revocation, not the issuer.
func selfSignedStoreCert(t *testing.T, cn string, serial int64) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// TestRevokeCert_DeleteKeysKeepsConcurrentReplacement proves the cleanup
// never deletes a certificate stored under the revoked certificate's key
// while the revocation runs.
func TestRevokeCert_DeleteKeysKeepsConcurrentReplacement(t *testing.T) {
	c := setupTestCA(t)
	revoked := issueTestLeafCert(t, c, "replaced.example.com")
	replacement := selfSignedStoreCert(t, "replaced.example.com", 3071)
	store := c.certStore
	c.certStore = &replacingCertStore{CertStore: store, replacement: replacement}

	require.NoError(t, c.RevokeCert(context.Background(), revoked, RevokeOptions{DeleteKeys: true}))

	got, err := store.GetCertificate("replaced.example.com")
	require.NoError(t, err, "the replacement must survive the revocation's cleanup")
	assert.Equal(t, replacement.Raw, got.Raw)
}

// TestRevokeCert_DeleteKeysRemovesCertificateWithoutCommonName proves the
// cleanup finds a certificate with no common name under its SPKI thumbprint
// (certstore.CertificateKey) and removes it, instead of reporting success
// and leaving it stored.
func TestRevokeCert_DeleteKeysRemovesCertificateWithoutCommonName(t *testing.T) {
	c := setupTestCA(t)
	lak := selfSignedStoreCert(t, "", 3070)
	require.Empty(t, lak.Subject.CommonName)
	require.NoError(t, c.certStore.StoreCertificate(lak))
	thumbprint := certstore.CertificateKey(lak)
	_, err := c.certStore.GetCertificate(thumbprint)
	require.NoError(t, err)

	require.NoError(t, c.RevokeCert(context.Background(), lak, RevokeOptions{DeleteKeys: true}))

	_, err = c.certStore.GetCertificate(thumbprint)
	assert.ErrorIs(t, err, certstore.ErrCertNotFound, "the certificate stored under its thumbprint must be deleted")
}
