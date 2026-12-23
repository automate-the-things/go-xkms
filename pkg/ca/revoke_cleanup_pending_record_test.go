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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// committingFailStore commits every write under prefix and then reports
// it failed.
type committingFailStore struct {
	storage.Backend
	prefix string
}

func (f *committingFailStore) Put(ctx context.Context, key string, value []byte) error {
	if err := f.Backend.Put(ctx, key, value); err != nil {
		return err
	}
	if strings.HasPrefix(key, f.prefix) {
		return errInjectedWrite
	}
	return nil
}

// TestRevokeCert_InterruptedPublicationIsNoKeyUser: a publication whose
// issued-key record committed but whose certificate was never stored hands
// nobody a certificate, so its record does not keep the key from a
// DeleteKeys revocation of the key's certificate.
func TestRevokeCert_InterruptedPublicationIsNoKeyUser(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	owner, attrs := issueServerKeyedCert(t, ca, "interrupted-owner.example.com")
	const cn = "interrupted-user.example.com"
	csrPEM := boundKeyCSR(t, ca, attrs, cn)

	store := ca.revocationStore
	ca.revocationStore = &committingFailStore{Backend: store, prefix: issuedKeyPrefix}
	_, err := ca.SignCSR(ctx, csrPEM, &SignOptions{TenantID: testTenant, BoundKey: attrs})
	require.ErrorIs(t, err, errInjectedWrite)
	ca.revocationStore = store
	_, err = ca.certStore.GetCertificate(cn)
	require.Error(t, err, "no certificate is published")

	require.NoError(t, ca.RevokeCert(ctx, owner, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	_, err = ca.keyStore.Signer(ctx, attrs)
	require.Error(t, err, "the key of the revoked certificate is deleted")
}

// TestKeyUsedByLiveCertificate_PendingRecordOfStoredCertificate: a pending
// record whose certificate reached the store, though the flag was never
// cleared, is a user of the key; one whose certificate is not stored is
// not. A published certificate's record is not left pending.
func TestKeyUsedByLiveCertificate_PendingRecordOfStoredCertificate(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	revoked, _ := issueServerKeyedCert(t, ca, "pending-version-new.example.com")
	other, _ := issueServerKeyedCert(t, ca, "pending-version-old.example.com")

	rec, err := ca.readIssuedKeyRecord(ctx, other.SerialNumber)
	require.NoError(t, err)
	require.NotNil(t, rec)
	require.False(t, rec.Pending, "a published certificate's record is not pending")

	// Another version of a cloud key: only the record ties the stored
	// certificate of the other public key to this key.
	attrs := sharedKeyAttrs("pending-cloud-key")
	attrs.StoreType = types.StoreGCPKMS
	require.NoError(t, ca.writeIssuedKeyRecord(ctx, revoked.SerialNumber, attrs, false, false, revoked.RawSubjectPublicKeyInfo))
	require.NoError(t, ca.writeIssuedKeyRecord(ctx, other.SerialNumber, attrs, false, true, other.RawSubjectPublicKeyInfo))
	used, err := ca.keyUsedByLiveCertificate(ctx, attrs, revoked)
	require.NoError(t, err)
	require.True(t, used, "a pending record of a stored certificate keeps the key")

	require.NoError(t, ca.certStore.DeleteCertificate(other.Subject.CommonName))
	used, err = ca.keyUsedByLiveCertificate(ctx, attrs, revoked)
	require.NoError(t, err)
	require.False(t, used, "a pending record of an unstored certificate is no user")
}
