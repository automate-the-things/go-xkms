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
	"errors"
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
	s.once.Do(func() { _ = s.DeleteKey(ctx, attrs) })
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

// issuedKeyRecordWindowStore runs onRecord at the first issued-key record
// write, before it lands.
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

// TestIssuance_RecordsTheKeyBeforePublishing: issuance writes the issued-key
// record before it publishes the certificate, so a revoker on another node
// that can read the certificate always finds the record, and its cleanup
// deletes the key (#3323).
func TestIssuance_RecordsTheKeyBeforePublishing(t *testing.T) {
	ca := setupTestCA(t)
	const cn = "record-window.example.com"
	var (
		fired       bool
		publishedAt error
	)
	ca.revocationStore = &issuedKeyRecordWindowStore{
		Backend: ca.revocationStore,
		onRecord: func() {
			fired = true
			_, publishedAt = ca.certStore.GetCertificate(cn)
		},
	}

	cert, attrs := issueServerKeyedCert(t, ca, cn)
	require.True(t, fired, "issuance must write an issued-key record")
	require.Error(t, publishedAt, "the certificate must not be readable before its issued-key record is written")

	require.NoError(t, ca.RevokeCert(context.Background(), cert, RevokeOptions{DeleteKeys: true}))
	_, err := ca.keyStore.Signer(context.Background(), attrs)
	assert.ErrorIs(t, err, backendpkg.ErrKeyNotFound, "the revoked certificate's key must be deleted")
}

// TestIssuance_FailedPublicationRemovesTheKeyRecord: a certificate the store
// refuses is never published, and its issued-key record is removed so no
// record names a key for a serial nobody holds.
func TestIssuance_FailedPublicationRemovesTheKeyRecord(t *testing.T) {
	ca := setupTestCA(t)
	storeErr := errors.New("injected certstore StoreCertificate failure")
	ca.certStore = &failingCertStore{CertStore: ca.certStore, failStore: storeErr}

	recorded := false
	ca.revocationStore = &issuedKeyRecordWindowStore{Backend: ca.revocationStore, onRecord: func() { recorded = true }}

	const cn = "record-rollback.example.com"
	_, err := ca.IssueCertificate(context.Background(), &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: cn},
		Valid:    365,
		KeyAttributes: &types.KeyAttributes{
			CN:            cn,
			StoreType:     types.StoreSoftware,
			KeyType:       types.KeyTypeTLS,
			KeyAlgorithm:  x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		},
	})
	require.ErrorIs(t, err, storeErr)
	require.True(t, recorded, "issuance must have written the record before the failed publication")

	var left []string
	require.NoError(t, ca.revocationStore.Scan(context.Background(), issuedKeyPrefix, func(k string, _ []byte) error {
		left = append(left, k)
		return nil
	}))
	assert.Empty(t, left, "a failed publication must remove its issued-key record")
}

// otherNodeReplacesCertStore stands in for a second node sharing the
// certificate store: right after the cleanup reads the revoked certificate,
// the other node stores a replacement under the same name, outside every
// lock this process holds.
type otherNodeReplacesCertStore struct {
	certstore.CertStore
	replacement *x509.Certificate
	once        sync.Once
}

func (s *otherNodeReplacesCertStore) GetCertificate(cn string) (*x509.Certificate, error) {
	cert, err := s.CertStore.GetCertificate(cn)
	s.once.Do(func() {
		if storeErr := s.StoreCertificate(s.replacement); storeErr != nil {
			panic(storeErr)
		}
	})
	return cert, err
}

func (s *otherNodeReplacesCertStore) DeleteCertificateIfMatch(cert *x509.Certificate) (bool, error) {
	return s.CertStore.(conditionalCertDeleter).DeleteCertificateIfMatch(cert)
}

// TestRevokeCert_KeepsAReplacementAnotherNodeStores is #3367 finding 1: the
// certificate delete is conditional on the stored entry still being the
// revoked certificate, so a replacement another node stores between the
// cleanup's read and its delete survives.
func TestRevokeCert_KeepsAReplacementAnotherNodeStores(t *testing.T) {
	ca := setupTestCA(t)
	const cn = "other-node.example.com"
	cert, _ := issueServerKeyedCert(t, ca, cn)

	replacement := foreignCertWithSerial(t, cn, big.NewInt(0).Add(cert.SerialNumber, big.NewInt(1)))
	inner := ca.certStore
	ca.certStore = &otherNodeReplacesCertStore{CertStore: inner, replacement: replacement}

	require.NoError(t, ca.RevokeCert(context.Background(), cert, RevokeOptions{DeleteKeys: true}))

	stored, err := inner.GetCertificate(cn)
	require.NoError(t, err, "the other node's replacement must survive the cleanup")
	assert.True(t, stored.Equal(replacement))
}
