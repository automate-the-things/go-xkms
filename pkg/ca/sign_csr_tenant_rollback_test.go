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
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// errStoreFailed is the failure failingStoreCertStore reports.
var errStoreFailed = errors.New("certificate store write failed")

// failingStoreCertStore fails every StoreCertificate.
type failingStoreCertStore struct {
	*cleanupCertStore
}

func (f *failingStoreCertStore) StoreCertificate(*x509.Certificate) error {
	return errStoreFailed
}

// certTenantRecords counts the certificate-tenant records in ca's store.
func certTenantRecords(t *testing.T, ca *CA) int {
	t.Helper()
	n := 0
	require.NoError(t, ca.revocationStore.Scan(context.Background(), certTenantPrefix, func(string, []byte) error {
		n++
		return nil
	}))
	return n
}

// TestSignCSR_FailedPublicationLeavesNoTenantRecord: an issuance whose
// key record or certificate cannot be written hands no certificate to the
// caller, and leaves no record naming a tenant as its owner.
func TestSignCSR_FailedPublicationLeavesNoTenantRecord(t *testing.T) {
	t.Run("key record", func(t *testing.T) {
		ca := setupTestCA(t)
		_, attrs := issueServerKeyedCert(t, ca, "rollback-key-owner.example.com")
		csrPEM := boundKeyCSR(t, ca, attrs, "rollback-key-user.example.com")
		before := certTenantRecords(t, ca)
		ca.revocationStore = &failingPrefixStore{Backend: ca.revocationStore, prefix: issuedKeyPrefix}

		_, err := ca.SignCSR(context.Background(), csrPEM, &SignOptions{TenantID: testTenant, BoundKey: attrs})
		require.ErrorIs(t, err, errInjectedWrite)
		require.Equal(t, before, certTenantRecords(t, ca), "no tenant record is left")
	})
	t.Run("certificate", func(t *testing.T) {
		ca := setupTestCA(t)
		_, attrs := issueServerKeyedCert(t, ca, "rollback-store-owner.example.com")
		csrPEM := boundKeyCSR(t, ca, attrs, "rollback-store-user.example.com")
		before := certTenantRecords(t, ca)
		ca.certStore = &failingStoreCertStore{&cleanupCertStore{CertStore: ca.certStore}}

		_, err := ca.SignCSR(context.Background(), csrPEM, &SignOptions{TenantID: testTenant, BoundKey: attrs})
		require.ErrorIs(t, err, errStoreFailed)
		require.Equal(t, before, certTenantRecords(t, ca), "no tenant record is left")
	})
}

// committedStoreCertStore stores every certificate and then reports the
// write failed, as a store whose commit succeeds but whose reply is lost.
type committedStoreCertStore struct {
	*cleanupCertStore
}

func (f *committedStoreCertStore) StoreCertificate(cert *x509.Certificate) error {
	if err := f.cleanupCertStore.StoreCertificate(cert); err != nil {
		return err
	}
	return errStoreFailed
}

// TestSignCSR_CommittedPublicationKeepsRecords: a certificate store error
// after the certificate was stored leaves it published, so the records
// naming its tenant and key are kept and the certificate is handed out.
func TestSignCSR_CommittedPublicationKeepsRecords(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	_, attrs := issueServerKeyedCert(t, ca, "committed-store-owner.example.com")
	csrPEM := boundKeyCSR(t, ca, attrs, "committed-store-user.example.com")
	before := certTenantRecords(t, ca)
	ca.certStore = &committedStoreCertStore{&cleanupCertStore{CertStore: ca.certStore}}

	cert, err := ca.SignCSR(ctx, csrPEM, &SignOptions{TenantID: testTenant, BoundKey: attrs})
	require.NoError(t, err, "the published certificate is handed out")
	require.Equal(t, before+1, certTenantRecords(t, ca), "its tenant record is kept")
	rec, err := ca.readIssuedKeyRecord(ctx, cert.SerialNumber)
	require.NoError(t, err)
	require.NotNil(t, rec, "its key record is kept")
}
