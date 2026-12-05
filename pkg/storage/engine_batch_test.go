package storage

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"

	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
	"github.com/stretchr/testify/require"
)

var errInjectedWrite = errors.New("injected write failure")

// failingEngine refuses every write of failKey, directly or through a batch.
type failingEngine struct {
	qrdbstorage.Storage
	failKey string
}

func (e *failingEngine) Set(key, value []byte) error {
	if string(key) == e.failKey {
		return errInjectedWrite
	}
	return e.Storage.Set(key, value)
}

func (e *failingEngine) Batch() qrdbstorage.StorageBatch {
	return &failingBatch{StorageBatch: e.Storage.Batch(), failKey: e.failKey}
}

type failingBatch struct {
	qrdbstorage.StorageBatch
	failKey string
}

func (b *failingBatch) Set(key, value []byte) error {
	if string(key) == b.failKey {
		return errInjectedWrite
	}
	return b.StorageBatch.Set(key, value)
}

func TestEngineBackend_GuardedBatchWriteFailureLeavesNoPartialWrite(t *testing.T) {
	ctx := context.Background()
	backend := NewEngineBackend(&failingEngine{Storage: qrdbstorage.NewMemoryStorage(), failKey: "b"})
	gb, ok := backend.(GuardedBatcher)
	require.True(t, ok)
	require.NoError(t, backend.Put(ctx, "old", []byte("x")))

	applied, err := gb.PutAllIfAllUnchanged(ctx, nil, []BatchWrite{
		{Key: "a", Value: []byte("1")},
		{Key: "b", Value: []byte("2")},
		{Key: "old", Delete: true},
	})
	require.ErrorIs(t, err, errInjectedWrite)
	require.False(t, applied)

	exists, err := backend.Exists(ctx, "a")
	require.NoError(t, err)
	require.False(t, exists, "a write before the failed one must not be applied")
	exists, err = backend.Exists(ctx, "old")
	require.NoError(t, err)
	require.True(t, exists, "a delete after the failed write must not be applied")
}

func TestEngineBackend_GuardedBatchIsNotObservedHalfApplied(t *testing.T) {
	ctx := context.Background()
	backend := NewEngineBackend(qrdbstorage.NewMemoryStorage())
	gb, ok := backend.(GuardedBatcher)
	require.True(t, ok)
	require.NoError(t, backend.Put(ctx, "a", []byte("0")))
	require.NoError(t, backend.Put(ctx, "b", []byte("0")))

	const rounds = 2000
	var torn bool
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			// a is read first, so with atomic batches b can only be equal or newer.
			av, errA := backend.Get(ctx, "a")
			bv, errB := backend.Get(ctx, "b")
			if errA != nil || errB != nil {
				continue
			}
			ai, _ := strconv.Atoi(string(av))
			bi, _ := strconv.Atoi(string(bv))
			if bi < ai {
				torn = true
				return
			}
		}
	}()

	for i := 1; i <= rounds; i++ {
		v := []byte(strconv.Itoa(i))
		applied, err := gb.PutAllIfAllUnchanged(ctx, nil, []BatchWrite{{Key: "a", Value: v}, {Key: "b", Value: v}})
		require.NoError(t, err)
		require.True(t, applied)
	}
	close(stop)
	wg.Wait()
	require.False(t, torn, "a reader saw a guarded batch half applied")
}
