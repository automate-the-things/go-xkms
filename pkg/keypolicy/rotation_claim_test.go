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

package keypolicy

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// TestClaimRotation_OneWinnerAcrossStores proves two stores sharing one
// datastore, as two nodes do, grant a rotation claim to exactly one caller.
func TestClaimRotation_OneWinnerAcrossStores(t *testing.T) {
	daos := testutil.NewMemoryDAOFactory()
	nodes := make([]*Store, 2)
	for i := range nodes {
		s, err := NewStore(daos)
		require.NoError(t, err)
		nodes[i] = s
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(s *Store, owner string) {
			defer wg.Done()
			ok, err := s.ClaimRotation(context.Background(), "acme", "software", "k", owner, time.Unix(1_900_000_000, 0), 15*time.Minute)
			assert.NoError(t, err)
			if ok {
				wins.Add(1)
			}
		}(nodes[i%2], "node-"+strconv.Itoa(i))
	}
	wg.Wait()
	assert.Equal(t, int32(1), wins.Load())
}

// TestClaimRotation_ReleaseAndEpochs proves a released claim, a later lease
// epoch and another deadline can each be claimed again.
func TestClaimRotation_LeaseSpansEpochBoundaryAndRelease(t *testing.T) {
	ctx := context.Background()
	daos := testutil.NewMemoryDAOFactory()
	a, err := NewStore(daos)
	require.NoError(t, err)
	b, err := NewStore(daos)
	require.NoError(t, err)
	boundary := time.Unix(1_900_000_800, 0)
	lease := 15 * time.Minute

	ok, err := a.ClaimRotation(ctx, "", "software", "k", "node-a", boundary.Add(-time.Second), lease)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = b.ClaimRotation(ctx, "", "software", "k", "node-b", boundary.Add(time.Second), lease)
	require.NoError(t, err)
	assert.False(t, ok, "a live lease is not granted to another node across a clock boundary")
	ok, err = b.ClaimRotation(ctx, "acme", "software", "k", "node-b", boundary, lease)
	require.NoError(t, err)
	assert.True(t, ok, "another tenant's key has its own lease")

	expired := boundary.Add(-time.Second).Add(lease)
	ok, err = b.ClaimRotation(ctx, "", "software", "k", "node-b", expired, lease)
	require.NoError(t, err)
	require.True(t, ok, "an expired lease is taken over")
	held, err := a.HoldsRotation(ctx, "", "software", "k", "node-a", expired)
	require.NoError(t, err)
	assert.False(t, held, "the former owner is fenced out")
	require.NoError(t, a.ReleaseRotation(ctx, "", "software", "k", "node-a"))
	held, err = b.HoldsRotation(ctx, "", "software", "k", "node-b", expired)
	require.NoError(t, err)
	assert.True(t, held, "a stale owner's release leaves the new lease alone")

	require.NoError(t, b.ReleaseRotation(ctx, "", "software", "k", "node-b"))
	require.NoError(t, b.ReleaseRotation(ctx, "", "software", "k", "node-b"), "releasing twice is a no-op")
	ok, err = a.ClaimRotation(ctx, "", "software", "k", "node-a", expired, lease)
	require.NoError(t, err)
	assert.True(t, ok, "a released lease can be claimed again")
}

// TestClaimRotation_OneTakeoverOfAnExpiredLease checks that racing nodes take an expired lease over once.
func TestClaimRotation_OneTakeoverOfAnExpiredLease(t *testing.T) {
	ctx := context.Background()
	daos := testutil.NewMemoryDAOFactory()
	nodes := make([]*Store, 2)
	for i := range nodes {
		s, err := NewStore(daos)
		require.NoError(t, err)
		nodes[i] = s
	}
	start := time.Unix(1_900_000_000, 0)
	ok, err := nodes[0].ClaimRotation(ctx, "", "software", "k", "crashed", start, time.Minute)
	require.NoError(t, err)
	require.True(t, ok)

	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(s *Store, owner string) {
			defer wg.Done()
			ok, err := s.ClaimRotation(ctx, "", "software", "k", owner, start.Add(time.Hour), time.Minute)
			assert.NoError(t, err)
			if ok {
				wins.Add(1)
			}
		}(nodes[i%2], "node-"+strconv.Itoa(i))
	}
	wg.Wait()
	assert.Equal(t, int32(1), wins.Load())
}
