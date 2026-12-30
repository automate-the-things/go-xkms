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
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// vanishingRecordStore serves key for its first `after` reads and then
// reports it missing, as when another node's cleanup removed it.
type vanishingRecordStore struct {
	storage.Backend
	key   string
	after int32
	reads atomic.Int32
}

func (s *vanishingRecordStore) Get(ctx context.Context, key string) ([]byte, error) {
	if key == s.key && s.reads.Add(1) > s.after {
		return nil, storage.ErrNotFound
	}
	return s.Backend.Get(ctx, key)
}

// TestRevokeCert_CallerManagedRecordRemovedConcurrently: whether the
// revoked certificate's key is caller-managed is read from the same record
// as the key it names. When another cleanup removes that record after it
// was read, the cleanup never takes the missing record for a CA-held key:
// the caller-managed bound key stays.
func TestRevokeCert_CallerManagedRecordRemovedConcurrently(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	owner, attrs := issueServerKeyedCert(t, ca, "vanish-owner.example.com")
	require.NoError(t, ca.RevokeCert(ctx, owner, RevokeOptions{Reason: ReasonSuperseded}))

	csrPEM := boundKeyCSR(t, ca, attrs, "vanish-bound.example.com")
	bound, err := ca.SignCSR(ctx, csrPEM, &SignOptions{TenantID: testTenant, BoundKey: attrs})
	require.NoError(t, err)

	// The record is read once before the locks and once under them; any
	// later read finds it gone.
	ca.revocationStore = &vanishingRecordStore{Backend: ca.revocationStore, key: issuedKeyStorageKey(bound.SerialNumber), after: 2}

	_ = ca.RevokeCert(ctx, bound, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true})

	_, err = ca.keyStore.Signer(ctx, attrs)
	require.NoError(t, err, "the caller-managed bound key is kept")
}
