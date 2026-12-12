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

//go:build qrdb_vlog

package ca

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// pendingAppendFaultStore fails reads or removals of pending-append records
// while armed.
type pendingAppendFaultStore struct {
	storage.Backend
	failGet    atomic.Bool
	failDelete atomic.Bool
	// failIssuedKeyDelete fails deleting an issued-key record.
	failIssuedKeyDelete atomic.Bool
}

var errPendingAppendFault = errors.New("injected pending-append fault")

func (s *pendingAppendFaultStore) Get(ctx context.Context, key string) ([]byte, error) {
	if s.failGet.Load() && strings.HasPrefix(key, revocationPendingAppendPrefix) {
		return nil, errPendingAppendFault
	}
	return s.Backend.Get(ctx, key)
}

func (s *pendingAppendFaultStore) Delete(ctx context.Context, key string) error {
	if s.failDelete.Load() && strings.HasPrefix(key, revocationPendingAppendPrefix) {
		return errPendingAppendFault
	}
	if s.failIssuedKeyDelete.Load() && strings.HasPrefix(key, issuedKeyPrefix) {
		return errPendingAppendFault
	}
	return s.Backend.Delete(ctx, key)
}

// A pending-append fault after the revocation is recorded still deletes the
// CA-held key and certificate, and a retry reconciles the append.
func TestRevokeCert_DeleteKeysAfterPendingAppendFault(t *testing.T) {
	for _, mode := range []string{"read", "delete"} {
		t.Run(mode, func(t *testing.T) {
			f := newTLogFixture(t)
			cn := "pending-fault-" + mode + ".example.com"
			attrs := &types.KeyAttributes{
				CN:            cn,
				StoreType:     types.StoreSoftware,
				KeyType:       types.KeyTypeTLS,
				KeyAlgorithm:  x509.ECDSA,
				ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
			}
			issued, err := f.ca.IssueCertificate(f.ctx, &CertificateRequest{
				TenantID: testTenant, Subject: Subject{CommonName: cn}, Valid: 30, KeyAttributes: attrs,
			})
			require.NoError(t, err)
			cert := issued.Certificate
			_, err = f.ca.keyStore.Signer(f.ctx, attrs)
			require.NoError(t, err)

			faults := &pendingAppendFaultStore{Backend: f.ca.revocationStore}
			f.ca.revocationStore = faults
			if mode == "read" {
				faults.failGet.Store(true)
			} else {
				faults.failDelete.Store(true)
			}

			err = f.ca.RevokeCert(f.ctx, cert, RevokeOptions{Reason: 1, DeleteKeys: true})
			require.ErrorIs(t, err, ErrStorageError)
			revoked, err := f.ca.IsRevoked(cert.SerialNumber)
			require.NoError(t, err)
			require.True(t, revoked)

			faults.failGet.Store(false)
			faults.failDelete.Store(false)
			err = f.ca.RevokeCert(f.ctx, cert, RevokeOptions{Reason: 1, DeleteKeys: true})
			require.ErrorIs(t, err, ErrAlreadyRevoked)
			_, err = faults.Get(f.ctx, revocationPendingAppendKey(cert.SerialNumber))
			require.ErrorIs(t, err, storage.ErrNotFound, "the retry reconciles the pending append")

			_, err = f.ca.keyStore.Signer(f.ctx, attrs)
			require.Error(t, err, "the CA-held key is deleted")
			_, err = f.ca.certStore.GetCertificate(cn)
			require.ErrorIs(t, err, certstore.ErrCertNotFound, "the certificate is deleted")
		})
	}
}

// TestRevokeCert_UnassignedReasonWritesNothing pins that a reason RFC 5280
// §5.3.1 does not assign (7) is refused before either the revocation or its
// pending log append is written, so a corrected retry can still revoke.
func TestRevokeCert_UnassignedReasonWritesNothing(t *testing.T) {
	f := newTLogFixture(t)
	cn := "unassigned-reason.example.com"
	issued, err := f.ca.IssueCertificate(f.ctx, &CertificateRequest{
		TenantID: testTenant, Subject: Subject{CommonName: cn}, Valid: 30,
		KeyAttributes: &types.KeyAttributes{
			CN:            cn,
			StoreType:     types.StoreSoftware,
			KeyType:       types.KeyTypeTLS,
			KeyAlgorithm:  x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		},
	})
	require.NoError(t, err)
	cert := issued.Certificate

	err = f.ca.RevokeCert(f.ctx, cert, RevokeOptions{Reason: 7})
	require.ErrorIs(t, err, ErrInvalidRevocationReason)
	revoked, err := f.ca.IsRevoked(cert.SerialNumber)
	require.NoError(t, err)
	require.False(t, revoked, "no revocation is recorded for an unassigned reason")
	_, err = f.ca.revocationStore.Get(f.ctx, revocationPendingAppendKey(cert.SerialNumber))
	require.ErrorIs(t, err, storage.ErrNotFound, "no pending append is recorded")

	require.NoError(t, f.ca.RevokeCert(f.ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise}))
	revoked, err = f.ca.IsRevoked(cert.SerialNumber)
	require.NoError(t, err)
	require.True(t, revoked, "a corrected retry revokes")
}

// TestRevokeCert_FaultedRetryKeepsReplacementCertificate covers Codex round 8
// P1 1: with the pending-marker deletion fault still active, a retried
// RevokeCert of certificate A reports the fault without ErrAlreadyRevoked.
// Certificate B, issued afterwards under the same CN, must survive that
// retry: the certificate is deleted only when the stored serial is A's.
func TestRevokeCert_FaultedRetryKeepsReplacementCertificate(t *testing.T) {
	f := newTLogFixture(t)
	cn := "pending-fault-replacement.example.com"
	attrs := &types.KeyAttributes{
		CN:            cn,
		StoreType:     types.StoreSoftware,
		KeyType:       types.KeyTypeTLS,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	issue := func() *x509.Certificate {
		issued, err := f.ca.IssueCertificate(f.ctx, &CertificateRequest{
			TenantID: testTenant, Subject: Subject{CommonName: cn}, Valid: 30, KeyAttributes: attrs,
		})
		require.NoError(t, err)
		return issued.Certificate
	}
	certA := issue()

	faults := &pendingAppendFaultStore{Backend: f.ca.revocationStore}
	f.ca.revocationStore = faults
	faults.failDelete.Store(true)

	err := f.ca.RevokeCert(f.ctx, certA, RevokeOptions{Reason: 1, DeleteKeys: true})
	require.ErrorIs(t, err, ErrStorageError)
	_, err = f.ca.certStore.GetCertificate(cn)
	require.ErrorIs(t, err, certstore.ErrCertNotFound, "certificate A is deleted")

	certB := issue()
	require.NotZero(t, certB.SerialNumber.Cmp(certA.SerialNumber))

	// The fault stays active: the retry's error does not carry ErrAlreadyRevoked.
	err = f.ca.RevokeCert(f.ctx, certA, RevokeOptions{Reason: 1, DeleteKeys: true})
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrAlreadyRevoked)

	stored, err := f.ca.certStore.GetCertificate(cn)
	require.NoError(t, err, "certificate B survives the retry of A")
	require.Zero(t, stored.SerialNumber.Cmp(certB.SerialNumber))
	revoked, err := f.ca.IsRevoked(certB.SerialNumber)
	require.NoError(t, err)
	require.False(t, revoked)
}

// A retry of a revocation whose issued-key record outlived its key (the
// record delete failed) never deletes a replacement key issued since under
// the same CN and attributes: the replacement certificate can still sign.
func TestRevokeCert_FaultedRetryKeepsReplacementKey(t *testing.T) {
	f := newTLogFixture(t)
	cn := "issued-key-fault-replacement.example.com"
	attrs := &types.KeyAttributes{
		CN:            cn,
		StoreType:     types.StoreSoftware,
		KeyType:       types.KeyTypeTLS,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	issue := func() *x509.Certificate {
		issued, err := f.ca.IssueCertificate(f.ctx, &CertificateRequest{
			TenantID: testTenant, Subject: Subject{CommonName: cn}, Valid: 30, KeyAttributes: attrs,
		})
		require.NoError(t, err)
		return issued.Certificate
	}
	certA := issue()

	faults := &pendingAppendFaultStore{Backend: f.ca.revocationStore}
	f.ca.revocationStore = faults
	faults.failIssuedKeyDelete.Store(true)

	err := f.ca.RevokeCert(f.ctx, certA, RevokeOptions{Reason: 1, DeleteKeys: true})
	require.ErrorIs(t, err, errPendingAppendFault, "the issued-key record outlives the key")
	_, err = f.ca.keyStore.Signer(f.ctx, attrs)
	require.Error(t, err, "key A is deleted")

	certB := issue()
	require.NotZero(t, certB.SerialNumber.Cmp(certA.SerialNumber))

	faults.failIssuedKeyDelete.Store(false)
	err = f.ca.RevokeCert(f.ctx, certA, RevokeOptions{Reason: 1, DeleteKeys: true})
	require.ErrorIs(t, err, ErrAlreadyRevoked)

	signer, err := f.ca.keyStore.Signer(f.ctx, attrs)
	require.NoError(t, err, "key B survives the retry of A")
	require.True(t, sameRevokedPublicKey(signer.Public(), certB.PublicKey))
	digest := sha256.Sum256([]byte("still signs"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "certificate B's key can still sign")

	attrsA, err := f.ca.resolveIssuedKeyAttributes(f.ctx, certA.SerialNumber)
	require.NoError(t, err)
	require.Nil(t, attrsA, "the retry removes A's stale issued-key record")
	stored, err := f.ca.certStore.GetCertificate(cn)
	require.NoError(t, err)
	require.Zero(t, stored.SerialNumber.Cmp(certB.SerialNumber))
}

// A retry of an already-revoked certificate with DeleteKeys runs the cleanup
// a failed earlier attempt skipped.
func TestRevokeCert_AlreadyRevokedRetryRunsCleanup(t *testing.T) {
	f := newTLogFixture(t)
	cn := "pending-retry.example.com"
	attrs := &types.KeyAttributes{
		CN:            cn,
		StoreType:     types.StoreSoftware,
		KeyType:       types.KeyTypeTLS,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	issued, err := f.ca.IssueCertificate(f.ctx, &CertificateRequest{
		TenantID: testTenant, Subject: Subject{CommonName: cn}, Valid: 30, KeyAttributes: attrs,
	})
	require.NoError(t, err)
	cert := issued.Certificate

	require.NoError(t, f.ca.Revoke(f.ctx, cert.SerialNumber, 1))
	err = f.ca.RevokeCert(f.ctx, cert, RevokeOptions{Reason: 1, DeleteKeys: true})
	require.ErrorIs(t, err, ErrAlreadyRevoked)
	_, err = f.ca.keyStore.Signer(f.ctx, attrs)
	require.Error(t, err, "the CA-held key is deleted")
	_, err = f.ca.certStore.GetCertificate(cn)
	require.ErrorIs(t, err, certstore.ErrCertNotFound)
}
