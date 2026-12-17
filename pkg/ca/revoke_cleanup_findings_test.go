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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// foreignCertWithSerial returns a self-signed certificate, from an issuer
// other than the CA, carrying cn and serial.
func foreignCertWithSerial(t *testing.T, cn string, serial *big.Int) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).Set(serial),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: "foreign-issuer"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// TestRevokeCert_KeepsImportedCertificateWithTheSameSerial: a certificate of
// another issuer stored since under the revoked one's name, with the same
// serial, is not the revoked certificate and survives the cleanup (#3367).
func TestRevokeCert_KeepsImportedCertificateWithTheSameSerial(t *testing.T) {
	ca := setupTestCA(t)
	const cn = "same-serial.example.com"
	cert, _ := issueServerKeyedCert(t, ca, cn)

	imported := foreignCertWithSerial(t, cn, cert.SerialNumber)
	require.NoError(t, ca.certStore.StoreCertificate(imported))

	require.NoError(t, ca.RevokeCert(context.Background(), cert, RevokeOptions{DeleteKeys: true}))

	stored, err := ca.certStore.GetCertificate(cn)
	require.NoError(t, err, "the imported certificate must survive the cleanup")
	assert.True(t, stored.Equal(imported))
}

// TestRevokeCert_DeletesEmptySubjectCertificateByThumbprint: a certificate
// with an empty subject (the LAK certificate) is stored under its SPKI
// thumbprint, and the cleanup finds and deletes it there (#3367).
func TestRevokeCert_DeletesEmptySubjectCertificateByThumbprint(t *testing.T) {
	ca := setupTestCA(t)
	cert := foreignCertWithSerial(t, "", big.NewInt(424242))
	key := certstore.CertificateKey(cert)
	require.NotEmpty(t, key)
	require.NoError(t, ca.certStore.StoreCertificate(cert))

	require.NoError(t, ca.RevokeCert(context.Background(), cert, RevokeOptions{DeleteKeys: true}))

	_, err := ca.certStore.GetCertificate(key)
	assert.ErrorIs(t, err, certstore.ErrCertNotFound, "the revoked empty-subject certificate must be deleted")
}

// keyDeletedAfterCheckStore deletes the key right after the first GetKey
// returns it: a revocation cleanup that lands between SignCSR's early
// bound-key check and its issuance lock.
type keyDeletedAfterCheckStore struct {
	xkms.Backend
	once sync.Once
}

func (s *keyDeletedAfterCheckStore) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := s.Backend.GetKey(ctx, attrs)
	s.once.Do(func() { _ = s.Backend.DeleteKey(ctx, attrs) })
	return key, err
}

// TestSignCSR_ChecksTheBoundKeyInsideTheIssuanceLock: a bound key deleted
// after the early check is caught by the check inside the issuance lock,
// and no certificate is issued for it (#3367).
func TestSignCSR_ChecksTheBoundKeyInsideTheIssuanceLock(t *testing.T) {
	c := setupTestCA(t)
	attrs, signer := boundSoftwareKey(t, c, "boot-signer")
	csr := codeSigningCSR(t, signer, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "boot-signer"}})
	c.keyStore = &keyDeletedAfterCheckStore{Backend: c.keyStore}

	_, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Profile: ProfileNameCodeSigning, BoundKey: attrs})
	require.Error(t, err, "a certificate must not be issued for a bound key deleted before the signature")
}

// issuedKeyRecordWindowStore delays the first issued-key record write and
// runs onRecord in that window, after issuance has published the
// certificate and before it has recorded the key.
type issuedKeyRecordWindowStore struct {
	storage.Backend
	once     sync.Once
	onRecord func()
}

func (s *issuedKeyRecordWindowStore) Put(ctx context.Context, key string, value []byte) error {
	if strings.HasPrefix(key, issuedKeyPrefix) {
		s.once.Do(s.onRecord)
	}
	return s.Backend.Put(ctx, key, value)
}

// TestRevokeCert_WaitsForTheIssuedKeyRecord: a revocation of a certificate
// retrieved between its publication and its key record reads the record
// only once issuance has written it, and deletes the key (#3367).
func TestRevokeCert_WaitsForTheIssuedKeyRecord(t *testing.T) {
	ca := setupTestCA(t)
	const cn = "record-window.example.com"
	var (
		wg        sync.WaitGroup
		revokeErr error
	)
	ca.revocationStore = &issuedKeyRecordWindowStore{
		Backend: ca.revocationStore,
		onRecord: func() {
			published, err := ca.certStore.GetCertificate(cn)
			require.NoError(t, err)
			wg.Add(1)
			go func() {
				defer wg.Done()
				revokeErr = ca.RevokeCert(context.Background(), published, RevokeOptions{DeleteKeys: true})
			}()
			// Give the revocation the window; a correct CA holds its
			// record read off until the record is written.
			time.Sleep(200 * time.Millisecond)
		},
	}

	_, attrs := issueServerKeyedCert(t, ca, cn)
	wg.Wait()
	require.NoError(t, revokeErr)

	_, err := ca.keyStore.Signer(context.Background(), attrs)
	assert.ErrorIs(t, err, backendpkg.ErrKeyNotFound, "the revoked certificate's key must be deleted")
}
