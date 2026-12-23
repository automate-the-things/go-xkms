// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// crlWriteRecorder wraps a shared revocation store and records the CRL
// number of every CRL artifact write that lands, in the order the store
// applied them (#2579). Every write verb is forwarded, CompareAndSwap
// included, so the CA sees the same guarded-write capability the go-qrdb
// backed store underneath offers.
//
// gate, when set, holds the first gateReads reads of a CRL artifact until
// that many have arrived: the CA instances then all read the same previous
// number before any of them writes, the interleaving that collides.
type crlWriteRecorder struct {
	storage.Backend

	mu      sync.Mutex
	numbers []string

	gateMu    sync.Mutex
	gateReads int
	gate      chan struct{}
}

func newCRLWriteRecorder(inner storage.Backend, gateReads int) *crlWriteRecorder {
	return &crlWriteRecorder{Backend: inner, gateReads: gateReads, gate: make(chan struct{})}
}

func (r *crlWriteRecorder) Get(ctx context.Context, key string) ([]byte, error) {
	if strings.HasPrefix(key, crlKeyPrefix) {
		r.gateMu.Lock()
		wait := r.gateReads > 0
		if wait {
			r.gateReads--
			if r.gateReads == 0 {
				close(r.gate)
			}
		}
		r.gateMu.Unlock()
		if wait {
			<-r.gate
		}
	}
	return r.Backend.Get(ctx, key)
}

func (r *crlWriteRecorder) record(key string, value []byte) {
	if !strings.HasPrefix(key, crlKeyPrefix) {
		return
	}
	var rec persistedCRL
	if err := json.Unmarshal(value, &rec); err != nil {
		r.numbers = append(r.numbers, "unreadable")
		return
	}
	r.numbers = append(r.numbers, rec.Number)
}

func (r *crlWriteRecorder) Put(ctx context.Context, key string, value []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.Backend.Put(ctx, key, value); err != nil {
		return err
	}
	r.record(key, value)
	return nil
}

func (r *crlWriteRecorder) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	stored, err := r.Backend.PutIfAbsent(ctx, key, value)
	if err == nil && stored {
		r.record(key, value)
	}
	return stored, err
}

func (r *crlWriteRecorder) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, []byte, error) {
	cas, ok := r.Backend.(storage.CompareAndSwapper)
	if !ok {
		return false, nil, storage.ErrCompareAndSwapUnsupported
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	swapped, current, err := cas.CompareAndSwap(ctx, key, expected, next)
	if err == nil && swapped {
		r.record(key, next)
	}
	return swapped, current, err
}

func (r *crlWriteRecorder) persistedNumbers() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.numbers...)
}

// TestCluster_ConcurrentCRLGeneration_NumbersDistinctAndIncreasing is the
// #2579 guard (RFC 5280 section 5.2.3): two CA instances over one shared
// store generate CRLs concurrently, and every CRL number persisted is
// distinct and strictly increasing in the order the store applied it.
//
// The first round is forced to collide: both instances read "no CRL yet"
// before either writes. A plain Put lets both persist number 1; the guarded
// write makes the loser re-read and sign number 2.
func TestCluster_ConcurrentCRLGeneration_NumbersDistinctAndIncreasing(t *testing.T) {
	ctx := context.Background()
	nodeA := setupTestCA(t)
	recorder := newCRLWriteRecorder(nodeA.revocationStore, 2)
	nodeA.revocationStore = recorder
	nodeB := newClusterPeer(t, nodeA)

	const perNode = 8
	var wg sync.WaitGroup
	errCh := make(chan error, 2*perNode)
	for _, node := range []*CA{nodeA, nodeB} {
		wg.Add(1)
		go func(node *CA) {
			defer wg.Done()
			for i := 0; i < perNode; i++ {
				if _, err := node.GenerateCRL(ctx); err != nil {
					errCh <- err
				}
			}
		}(node)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}

	numbers := recorder.persistedNumbers()
	require.Len(t, numbers, 2*perNode, "every GenerateCRL call publishes exactly one CRL")
	prev := big.NewInt(0)
	for i, s := range numbers {
		n, ok := new(big.Int).SetString(s, 10)
		require.True(t, ok, "write %d persisted an unreadable CRL number %q", i, s)
		require.Equal(t, 1, n.Cmp(prev), "write %d persisted CRL number %s after %s: numbers must be distinct and increasing (%v)", i, n, prev, numbers)
		prev = n
	}

	// The artifact every node serves carries the last number, and the DER
	// says the same as the record.
	issuing, err := nodeA.CACertificate()
	require.NoError(t, err)
	rec, err := nodeB.getCRLBlob(ctx, issuing.SubjectKeyId)
	require.NoError(t, err)
	assert.Equal(t, numbers[len(numbers)-1], rec.Number)
	crl, err := x509.ParseRevocationList(rec.DER)
	require.NoError(t, err)
	assert.Equal(t, rec.Number, crl.Number.String())
}

// crlSwapLoser is a store whose CRL artifact writes always lose: PutIfAbsent
// reports the key taken and CompareAndSwap reports a stale guard. It models
// a peer that wins every round, so a generator that retried forever would
// never return.
type crlSwapLoser struct {
	storage.Backend
	swaps int
}

func (l *crlSwapLoser) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if strings.HasPrefix(key, crlKeyPrefix) {
		return false, nil
	}
	return l.Backend.PutIfAbsent(ctx, key, value)
}

func (l *crlSwapLoser) CompareAndSwap(_ context.Context, _ string, _, _ []byte) (bool, []byte, error) {
	l.swaps++
	return false, nil, nil
}

// TestGenerateCRL_LosesEveryRace_FailsClosed proves a generator that keeps
// losing the guarded write gives up with ErrCRLGenerationFailed after a
// bounded number of attempts and never falls back to an unguarded Put.
func TestGenerateCRL_LosesEveryRace_FailsClosed(t *testing.T) {
	ca := setupTestCA(t)
	loser := &crlSwapLoser{Backend: ca.revocationStore}
	ca.revocationStore = loser

	_, err := ca.GenerateCRL(context.Background())
	require.ErrorIs(t, err, ErrCRLGenerationFailed)
	assert.ErrorIs(t, err, errCRLNumberContended)

	issuing, err := ca.CACertificate()
	require.NoError(t, err)
	_, err = ca.getCRLBlob(context.Background(), issuing.SubjectKeyId)
	assert.ErrorIs(t, err, ErrCRLNotFound, "a lost race must never publish")
}

// crlNoSwapStore hides the inner backend's CompareAndSwap: only the
// storage.Backend method set is promoted.
type crlNoSwapStore struct {
	storage.Backend
}

// TestGenerateCRL_StoreWithoutCompareAndSwap_FailsClosed proves a store that
// cannot guard the replacement refuses the second CRL instead of
// overwriting the first with an unguarded Put.
func TestGenerateCRL_StoreWithoutCompareAndSwap_FailsClosed(t *testing.T) {
	ctx := context.Background()
	ca := setupTestCA(t)
	ca.revocationStore = &crlNoSwapStore{Backend: ca.revocationStore}

	firstDER, err := ca.GenerateCRL(ctx)
	require.NoError(t, err, "the first CRL is a create: PutIfAbsent guards it")
	firstCRL, err := x509.ParseRevocationList(firstDER)
	require.NoError(t, err)

	_, err = ca.GenerateCRL(ctx)
	require.ErrorIs(t, err, ErrCRLGenerationFailed)
	assert.ErrorIs(t, err, storage.ErrCompareAndSwapUnsupported)

	issuing, err := ca.CACertificate()
	require.NoError(t, err)
	rec, err := ca.getCRLBlob(ctx, issuing.SubjectKeyId)
	require.NoError(t, err)
	assert.Equal(t, firstCRL.Number.String(), rec.Number, "the refused replacement must leave the first CRL in place")
}

// crlSwapFault fails every CRL artifact CompareAndSwap with a store error.
type crlSwapFault struct {
	storage.Backend
}

var errCRLSwapFault = errors.New("crl_number_cluster_test: swap failed")

func (f *crlSwapFault) CompareAndSwap(_ context.Context, _ string, _, _ []byte) (bool, []byte, error) {
	return false, nil, errCRLSwapFault
}

// TestGenerateCRL_SwapError_FailsClosed proves a CompareAndSwap error is an
// error carrying its cause, not a lost race to retry or a success.
func TestGenerateCRL_SwapError_FailsClosed(t *testing.T) {
	ctx := context.Background()
	ca := setupTestCA(t)
	ca.revocationStore = &crlSwapFault{Backend: ca.revocationStore}

	_, err := ca.GenerateCRL(ctx)
	require.NoError(t, err)

	_, err = ca.GenerateCRL(ctx)
	require.ErrorIs(t, err, ErrCRLGenerationFailed)
	assert.ErrorIs(t, err, ErrStorageError)
	assert.ErrorIs(t, err, errCRLSwapFault)
}
