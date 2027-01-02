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
	"crypto/x509"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/qrdb"
)

var errNoLeader = errors.New("revoked_at_lag_test: no leader")

// laggingFollower is the qrdb client of a follower that has applied none of
// the writes committed in leader: a follower read misses each of them, and a
// linearizable read reaches the leader through confirm.
type laggingFollower struct {
	transport.KVClient
	leader  storage.Backend
	confirm func(ctx context.Context) error
}

func (f *laggingFollower) Get(ctx context.Context, key string, opts ...transport.ReadOption) ([]byte, error) {
	if transport.ResolveReadOptions(opts...).Consistency == transport.ConsistencyFollower {
		return nil, &transport.KeyNotFoundError{Key: key}
	}
	if f.confirm != nil {
		if err := f.confirm(ctx); err != nil {
			return nil, err
		}
	}
	value, err := f.leader.Get(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, &transport.KeyNotFoundError{Key: key}
	}
	return value, err
}

// newLaggingPeer returns a node over a follower that lags behind the
// revocation store of node, with the prefixed view of the qrdb backend a
// server gives its CA, and a certificate node has revoked.
func newLaggingPeer(t *testing.T) (*CA, *laggingFollower, *CA, *x509.Certificate) {
	t.Helper()
	const prefix = "ca-revocations/"
	leader := storage.NewMemory()
	node := setupTestCA(t)
	view, err := storage.NewPrefixBackend(leader, prefix)
	require.NoError(t, err)
	node.revocationStore = view

	follower := &laggingFollower{leader: leader}
	lagging, err := storage.NewPrefixBackend(qrdb.NewBackend(follower), prefix)
	require.NoError(t, err)
	peer := newUnloadedPeer(node, lagging)
	peer.initialized.Store(true)

	cert := issueTestCert(t, node, "lag.example.com")
	require.NoError(t, node.Revoke(t.Context(), cert.SerialNumber, ReasonKeyCompromise))
	return peer, follower, node, cert
}

// TestCA_RevokedAt_LaggingFollower: a node whose replica has not applied a
// committed revocation still reports it, with its time.
func TestCA_RevokedAt_LaggingFollower(t *testing.T) {
	peer, follower, node, cert := newLaggingPeer(t)
	want, revoked, err := node.RevokedAt(t.Context(), cert)
	require.NoError(t, err)
	require.True(t, revoked)

	got, revoked, err := peer.RevokedAt(t.Context(), cert)
	require.NoError(t, err)
	require.True(t, revoked, "a stale miss must not clear a revoked certificate")
	assert.True(t, want.Equal(got), "recorded %s, reported %s", want, got)

	_, revoked, err = peer.RevokedAt(t.Context(), issueTestCert(t, node, "not-revoked.example.com"))
	require.NoError(t, err)
	assert.False(t, revoked)

	follower.confirm = func(context.Context) error { return errNoLeader }
	_, revoked, err = peer.RevokedAt(t.Context(), cert)
	require.NoError(t, err, "a known revocation needs no leader")
	assert.True(t, revoked)
}

// TestCA_RevokedAt_UnconfirmedMissIsAnError: a miss that the leader does not
// confirm is an error, never "not revoked".
func TestCA_RevokedAt_UnconfirmedMissIsAnError(t *testing.T) {
	stalled := func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}

	t.Run("read fails", func(t *testing.T) {
		peer, follower, _, cert := newLaggingPeer(t)
		follower.confirm = func(context.Context) error { return errNoLeader }
		_, revoked, err := peer.RevokedAt(t.Context(), cert)
		require.ErrorIs(t, err, ErrStorageError)
		require.ErrorIs(t, err, errNoLeader)
		assert.False(t, revoked)
	})

	t.Run("caller stops waiting", func(t *testing.T) {
		peer, follower, _, cert := newLaggingPeer(t)
		ctx, cancel := context.WithCancel(t.Context())
		follower.confirm = func(ctx context.Context) error {
			cancel()
			return stalled(ctx)
		}
		_, revoked, err := peer.RevokedAt(ctx, cert)
		require.ErrorIs(t, err, ErrStorageError)
		require.ErrorIs(t, err, context.Canceled)
		assert.False(t, revoked)
	})

	t.Run("time limit", func(t *testing.T) {
		peer, follower, _, cert := newLaggingPeer(t)
		follower.confirm = stalled
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			_, revoked, err := peer.RevokedAt(context.Background(), cert)
			require.ErrorIs(t, err, ErrStorageError)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.False(t, revoked)
			assert.Equal(t, revokedAtTimeout, time.Since(start))
		})
	})

	t.Run("record is corrupt", func(t *testing.T) {
		peer, _, node, cert := newLaggingPeer(t)
		require.NoError(t, node.revocationStore.Put(t.Context(), revocationKey(cert.SerialNumber)+".json", []byte("not-json")))
		_, revoked, err := peer.RevokedAt(t.Context(), cert)
		require.ErrorIs(t, err, ErrRevocationRecordCorrupt)
		assert.False(t, revoked)
	})
}
