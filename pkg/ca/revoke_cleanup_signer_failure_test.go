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
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// errSignerUnavailable is the failure cleanupSignerKeyStore reports.
var errSignerUnavailable = errors.New("key service unavailable")

// cleanupSignerKeyStore fails Signer while fail is set.
type cleanupSignerKeyStore struct {
	xkms.Backend
	fail atomic.Bool
}

func (f *cleanupSignerKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if f.fail.Load() {
		return nil, errSignerUnavailable
	}
	return f.Backend.Signer(ctx, attrs)
}

// TestRevokeCert_SignerFailureLeavesCleanupPending: when the stored key
// cannot be looked up for a reason other than its absence or its password,
// the cleanup returns that error and stays pending, so a retry once the key
// service is back deletes the key.
func TestRevokeCert_SignerFailureLeavesCleanupPending(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	cert, attrs := issueServerKeyedCert(t, ca, "signer-failure.example.com")
	keys := &cleanupSignerKeyStore{Backend: ca.keyStore}
	ca.keyStore = keys
	keys.fail.Store(true)

	opts := RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}
	require.ErrorIs(t, ca.RevokeCert(ctx, cert, opts), errSignerUnavailable)

	keys.fail.Store(false)
	_, err := ca.keyStore.Signer(ctx, attrs)
	require.NoError(t, err, "the key is kept while it cannot be looked up")
	require.NoError(t, ca.RevokeCert(ctx, cert, opts), "the retry finishes the pending cleanup")
	_, err = ca.keyStore.Signer(ctx, attrs)
	require.Error(t, err, "the retry deletes the key")
}

// destroyedKeyStore reports every key confirmed destroyed, as the GCP KMS
// backend does for a retained CryptoKey whose versions are all destroyed or
// scheduled for destruction.
type destroyedKeyStore struct {
	xkms.Backend
}

func (f *destroyedKeyStore) Signer(context.Context, *types.KeyAttributes) (crypto.Signer, error) {
	return nil, fmt.Errorf("retained: %w", backenderr.ErrKeyDestroyed)
}

// TestRevokeCert_ConfirmedDestroyedKeyFinishesCleanup: a key its backend
// confirms destroyed is cleaned up, so a retry after the key was destroyed
// but its record was not removed finishes rather than staying pending.
func TestRevokeCert_ConfirmedDestroyedKeyFinishesCleanup(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	cert, _ := issueServerKeyedCert(t, ca, "destroyed-key.example.com")
	ca.keyStore = &destroyedKeyStore{Backend: ca.keyStore}

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}))
	rec, err := ca.readIssuedKeyRecord(ctx, cert.SerialNumber)
	require.NoError(t, err)
	require.Nil(t, rec, "the record of the destroyed key is removed")
	revocation, err := ca.readRevocationRecord(ctx, cert.SerialNumber)
	require.NoError(t, err)
	require.False(t, revocation.CleanupPending, "the cleanup is finished")
}
