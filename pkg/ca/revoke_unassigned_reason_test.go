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
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestRevokeCert_UnassignedReasonWritesNothing pins that a reason RFC 5280
// §5.3.1 does not assign (7) is refused before the revocation is written,
// so a corrected retry can still revoke.
func TestRevokeCert_UnassignedReasonWritesNothing(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	cert, _ := issueServerKeyedCert(t, ca, "unassigned-reason.example.com")
	writes := &countingWriteStore{Backend: ca.revocationStore}
	ca.revocationStore = writes

	for _, reason := range []int{7, -1, 11} {
		err := ca.RevokeCert(ctx, cert, RevokeOptions{Reason: reason, DeleteKeys: true})
		require.ErrorIs(t, err, ErrInvalidRequest, "reason %d", reason)
		require.Zero(t, writes.n.Load(), "nothing is written to the revocation store for reason %d", reason)
		revoked, err := ca.IsRevoked(cert.SerialNumber)
		require.NoError(t, err)
		require.False(t, revoked, "no revocation is recorded for reason %d", reason)
		record, err := ca.lookupRevocation(ctx, cert.SerialNumber)
		require.NoError(t, err)
		require.Nil(t, record, "no revocation record is stored for reason %d", reason)
		_, err = ca.certStore.GetCertificate(cert.Subject.CommonName)
		require.NoError(t, err, "the refused revocation deletes nothing")
	}

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise}))
	revoked, err := ca.IsRevoked(cert.SerialNumber)
	require.NoError(t, err)
	require.True(t, revoked, "a corrected retry revokes")
}

// requireReplacementIntact asserts that certificate b is still the one
// stored under its common name and that the key stored under attrs is
// still b's and still signs.
func requireReplacementIntact(t *testing.T, ca *CA, b *x509.Certificate, attrs *types.KeyAttributes) {
	t.Helper()
	stored, err := ca.certStore.GetCertificate(b.Subject.CommonName)
	require.NoError(t, err, "the replacement certificate is still stored")
	require.Zero(t, stored.SerialNumber.Cmp(b.SerialNumber), "the stored certificate is the replacement")

	signer, err := ca.keyStore.Signer(context.Background(), attrs)
	require.NoError(t, err, "the replacement key is still stored")
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	require.True(t, ok)
	require.True(t, pub.Equal(b.PublicKey), "the stored key is the replacement certificate's key")
	digest := sha256.Sum256([]byte("replacement"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "the replacement key still signs")
}

// TestRevokeCert_KeepsReplacementCertificate: certificate B, issued under
// the same CN after A was deleted from the store, must survive revoking A
// with DeleteKeys: the stored certificate is deleted only while its serial
// is A's, and a key B also uses is kept.
func TestRevokeCert_KeepsReplacementCertificate(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "replacement-cert.example.com"
	certA, _ := issueServerKeyedCert(t, ca, cn)
	require.NoError(t, ca.certStore.DeleteCertificate(cn))
	certB, attrs := issueServerKeyedCert(t, ca, cn)
	require.NotZero(t, certA.SerialNumber.Cmp(certB.SerialNumber))

	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	revoked, err := ca.IsRevoked(certA.SerialNumber)
	require.NoError(t, err)
	require.True(t, revoked)
	requireReplacementIntact(t, ca, certB, attrs)
}

// TestRevokeCert_KeepsReplacementKey: when the revoked certificate's key
// was deleted and a new key generated since under the same attributes, the
// cleanup keeps the new key: it deletes a key only while it is still the
// revoked certificate's, and reports the kept key with its record in place.
func TestRevokeCert_KeepsReplacementKey(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "replacement-key.example.com"
	certA, attrsA := issueServerKeyedCert(t, ca, cn)
	require.NoError(t, ca.keyStore.DeleteKey(ctx, attrsA))
	require.NoError(t, ca.certStore.DeleteCertificate(cn))
	certB, attrs := issueServerKeyedCert(t, ca, cn)
	pubA, ok := certA.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	require.True(t, ok)
	require.False(t, pubA.Equal(certB.PublicKey), "the replacement has a new key")

	err := ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true})
	require.ErrorIs(t, err, ErrKeyCertMismatch, "the key under the revoked certificate's attributes is another key: it is kept and reported")
	rec, err := ca.readIssuedKeyRecord(ctx, certA.SerialNumber)
	require.NoError(t, err)
	require.NotNil(t, rec, "the record of the kept key stays")

	revoked, err := ca.IsRevoked(certA.SerialNumber)
	require.NoError(t, err)
	require.True(t, revoked)
	requireReplacementIntact(t, ca, certB, attrs)
}

// countingWriteStore counts the writes made to the revocation store.
type countingWriteStore struct {
	storage.Backend
	n atomic.Int64
}

func (c *countingWriteStore) Put(ctx context.Context, key string, value []byte) error {
	c.n.Add(1)
	return c.Backend.Put(ctx, key, value)
}

func (c *countingWriteStore) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	c.n.Add(1)
	return c.Backend.PutIfAbsent(ctx, key, value)
}

func (c *countingWriteStore) Delete(ctx context.Context, key string) error {
	c.n.Add(1)
	return c.Backend.Delete(ctx, key)
}
