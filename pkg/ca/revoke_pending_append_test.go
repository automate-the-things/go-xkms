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
	"crypto/elliptic"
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
