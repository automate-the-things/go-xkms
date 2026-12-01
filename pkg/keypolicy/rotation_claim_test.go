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
	"sync"
	"sync/atomic"
	"testing"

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
		go func(s *Store) {
			defer wg.Done()
			ok, err := s.ClaimRotation(context.Background(), "acme", "software", "k", 100, 7)
			assert.NoError(t, err)
			if ok {
				wins.Add(1)
			}
		}(nodes[i%2])
	}
	wg.Wait()
	assert.Equal(t, int32(1), wins.Load())
}

// TestClaimRotation_ReleaseAndEpochs proves a released claim, a later lease
// epoch and another deadline can each be claimed again.
func TestClaimRotation_ReleaseAndEpochs(t *testing.T) {
	ctx := context.Background()
	s, err := NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)

	ok, err := s.ClaimRotation(ctx, "", "software", "k", 100, 7)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = s.ClaimRotation(ctx, "", "software", "k", 100, 7)
	require.NoError(t, err)
	assert.False(t, ok, "a held claim is not granted twice")

	ok, err = s.ClaimRotation(ctx, "", "software", "k", 100, 8)
	require.NoError(t, err)
	assert.True(t, ok, "a later lease epoch is a new claim")
	ok, err = s.ClaimRotation(ctx, "", "software", "k", 200, 7)
	require.NoError(t, err)
	assert.True(t, ok, "another deadline is a new claim")
	ok, err = s.ClaimRotation(ctx, "acme", "software", "k", 100, 7)
	require.NoError(t, err)
	assert.True(t, ok, "another tenant's key is a new claim")

	require.NoError(t, s.ReleaseRotation(ctx, "", "software", "k", 100, 7))
	require.NoError(t, s.ReleaseRotation(ctx, "", "software", "k", 100, 7), "releasing twice is a no-op")
	ok, err = s.ClaimRotation(ctx, "", "software", "k", 100, 7)
	require.NoError(t, err)
	assert.True(t, ok, "a released claim can be claimed again")
}
