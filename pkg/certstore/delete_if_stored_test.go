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

package certstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

func newDeleteIfStoredStore(t *testing.T) CertStore {
	t.Helper()
	cs, err := New(&Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// noSubjectCert returns a self-signed certificate with an empty subject,
// which the store keys by its SPKI thumbprint.
func noSubjectCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Empty(t, cert.Subject.CommonName)
	return cert
}

func TestDeleteCertificateIfStored_DeletesOnlyTheStoredCertificate(t *testing.T) {
	cs := newDeleteIfStoredStore(t)
	cert, _ := generateTestCert(t, "same.example.com", false, nil, nil)
	namesake, _ := generateTestCert(t, "same.example.com", false, nil, nil)

	t.Run("not stored", func(t *testing.T) {
		deleted, err := cs.DeleteCertificateIfStored(cert)
		require.NoError(t, err)
		assert.False(t, deleted)
	})

	t.Run("another certificate under the key stays", func(t *testing.T) {
		require.NoError(t, cs.StoreCertificate(namesake))
		deleted, err := cs.DeleteCertificateIfStored(cert)
		require.NoError(t, err)
		assert.False(t, deleted)
		got, err := cs.GetCertificate("same.example.com")
		require.NoError(t, err)
		assert.Equal(t, namesake.Raw, got.Raw)
	})

	t.Run("the stored certificate is deleted", func(t *testing.T) {
		require.NoError(t, cs.StoreCertificate(cert))
		deleted, err := cs.DeleteCertificateIfStored(cert)
		require.NoError(t, err)
		assert.True(t, deleted)
		_, err = cs.GetCertificate("same.example.com")
		assert.ErrorIs(t, err, ErrCertNotFound)
	})

	t.Run("a certificate without a common name is found by its thumbprint", func(t *testing.T) {
		lak := noSubjectCert(t)
		require.NoError(t, cs.StoreCertificate(lak))
		deleted, err := cs.DeleteCertificateIfStored(lak)
		require.NoError(t, err)
		assert.True(t, deleted)
		_, err = cs.GetCertificate(CertificateKey(lak))
		assert.ErrorIs(t, err, ErrCertNotFound)
	})

	t.Run("invalid input is refused", func(t *testing.T) {
		_, err := cs.DeleteCertificateIfStored(nil)
		assert.ErrorIs(t, err, ErrCertInvalid)
		_, err = cs.DeleteCertificateIfStored(&x509.Certificate{})
		assert.ErrorIs(t, err, ErrCertInvalid)
	})

	t.Run("a closed store is refused", func(t *testing.T) {
		closed := newDeleteIfStoredStore(t)
		require.NoError(t, closed.Close())
		_, err := closed.DeleteCertificateIfStored(cert)
		assert.ErrorIs(t, err, ErrStorageClosed)
	})
}

// TestDeleteCertificateIfStored_ConcurrentReplacementSurvives races the
// delete of one certificate against storing its replacement under the same
// key: whichever runs first, the replacement is what the store holds after
// both.
func TestDeleteCertificateIfStored_ConcurrentReplacementSurvives(t *testing.T) {
	for i := 0; i < 50; i++ {
		cs := newDeleteIfStoredStore(t)
		old, _ := generateTestCert(t, "node.example.com", false, nil, nil)
		replacement, _ := generateTestCert(t, "node.example.com", false, nil, nil)
		require.NoError(t, cs.StoreCertificate(old))

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err := cs.DeleteCertificateIfStored(old)
			assert.NoError(t, err)
		}()
		go func() {
			defer wg.Done()
			assert.NoError(t, cs.StoreCertificate(replacement))
		}()
		wg.Wait()

		got, err := cs.GetCertificate("node.example.com")
		require.NoError(t, err, "run %d: the replacement was deleted", i)
		assert.Equal(t, replacement.Raw, got.Raw)
	}
}
