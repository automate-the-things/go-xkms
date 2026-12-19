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
	"github.com/jeremyhahn/go-xkms/pkg/backend"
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

// TestRevokeCert_SignerFailureKeepsKey: when the stored key cannot be
// looked up for a reason other than its absence or its password, the
// cleanup returns that error and keeps the key; a repeated revocation is
// refused as already revoked and deletes nothing.
func TestRevokeCert_SignerFailureKeepsKey(t *testing.T) {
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
	require.ErrorIs(t, ca.RevokeCert(ctx, cert, opts), ErrAlreadyRevoked, "a repeated revocation is refused")
	_, err = ca.keyStore.Signer(ctx, attrs)
	require.NoError(t, err, "a repeated revocation deletes nothing")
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
// confirms destroyed is cleaned up: its record is removed.
func TestRevokeCert_ConfirmedDestroyedKeyFinishesCleanup(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	cert, _ := issueServerKeyedCert(t, ca, "destroyed-key.example.com")
	ca.keyStore = &destroyedKeyStore{Backend: ca.keyStore}

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}))
	rec, err := ca.readIssuedKeyRecord(ctx, cert.SerialNumber)
	require.NoError(t, err)
	require.Nil(t, rec, "the record of the destroyed key is removed")
}

// notFoundKeyStore reports every key not found, as the Vault backend does
// when only its local metadata record is missing.
type notFoundKeyStore struct {
	xkms.Backend
}

func (f *notFoundKeyStore) Signer(context.Context, *types.KeyAttributes) (crypto.Signer, error) {
	return nil, fmt.Errorf("metadata: %w", backend.ErrKeyNotFound)
}

// TestDeleteRevokedKey_VaultNotFoundIsNoProof: Vault reports a key not
// found when its local metadata record is missing, before Transit is asked,
// so the cleanup reports an error and keeps the key's record instead of
// taking the remote key as gone. Another backend's not found is.
func TestDeleteRevokedKey_VaultNotFoundIsNoProof(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	cert, attrs := issueServerKeyedCert(t, ca, "vault-metadata.example.com")
	ca.keyStore = &notFoundKeyStore{Backend: ca.keyStore}

	vault := *attrs
	vault.StoreType = types.StoreVault
	require.Error(t, ca.deleteRevokedKey(ctx, cert, &vault, nil), "a missing Vault metadata record does not finish the cleanup")
	require.NoError(t, ca.deleteRevokedKey(ctx, cert, attrs, nil), "a software key not found is gone")
}
