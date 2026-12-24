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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestKeyUsedByLiveCertificate_OtherVersionOfCloudKey: a backend other than
// the software store deletes a logical key with every version, so an
// unrevoked certificate recorded for another version of the key (another
// public key under the same key) keeps it.
func TestKeyUsedByLiveCertificate_OtherVersionOfCloudKey(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	revoked, _ := issueServerKeyedCert(t, ca, "cloud-version-new.example.com")
	other, _ := issueServerKeyedCert(t, ca, "cloud-version-old.example.com")

	attrs := sharedKeyAttrs("cloud-shared-key")
	attrs.StoreType = types.StoreGCPKMS
	require.NoError(t, ca.writeIssuedKeyRecord(ctx, revoked.SerialNumber, attrs, false, false, revoked.RawSubjectPublicKeyInfo))
	require.NoError(t, ca.writeIssuedKeyRecord(ctx, other.SerialNumber, attrs, false, false, other.RawSubjectPublicKeyInfo))

	used, err := ca.keyUsedByLiveCertificate(ctx, attrs, revoked)
	require.NoError(t, err)
	require.True(t, used, "a live certificate of another version of the cloud key keeps it")

	// A software key is one generation: a record of another public key
	// certifies a key rotated since.
	softAttrs := sharedKeyAttrs("soft-shared-key")
	require.NoError(t, ca.writeIssuedKeyRecord(ctx, revoked.SerialNumber, softAttrs, false, false, revoked.RawSubjectPublicKeyInfo))
	require.NoError(t, ca.writeIssuedKeyRecord(ctx, other.SerialNumber, softAttrs, false, false, other.RawSubjectPublicKeyInfo))
	used, err = ca.keyUsedByLiveCertificate(ctx, softAttrs, revoked)
	require.NoError(t, err)
	require.False(t, used, "a certificate of a rotated software key is no user of this one")
}

// TestRevokeCert_KeepsKeyOfCertificateWithoutRecord: a certificate signed
// from a CSR whose public key is a keystore key has no issued-key record;
// while it is unrevoked, a DeleteKeys revocation of another certificate of
// that key keeps the key.
func TestRevokeCert_KeepsKeyOfCertificateWithoutRecord(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	owner, attrs := issueServerKeyedCert(t, ca, "unrecorded-owner.example.com")

	csrPEM := boundKeyCSR(t, ca, attrs, "unrecorded-user.example.com")
	user, err := ca.SignCSR(ctx, csrPEM, &SignOptions{TenantID: testTenant})
	require.NoError(t, err)
	rec, err := ca.readIssuedKeyRecord(ctx, user.SerialNumber)
	require.NoError(t, err)
	require.Nil(t, rec, "the CSR-signed certificate has no issued-key record")

	require.NoError(t, ca.RevokeCert(ctx, owner, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	_, err = ca.keyStore.Signer(ctx, attrs)
	require.NoError(t, err, "the key of the unrevoked CSR-signed certificate is kept")
}
