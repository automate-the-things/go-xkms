package kvadapter

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

func TestNew_MemoryBackendOffersGuardedMultiKeyBatch(t *testing.T) {
	ctx := context.Background()
	backend := storage.NewMemory()
	t.Cleanup(func() { _ = backend.Close() })

	kv, err := New(backend)
	require.NoError(t, err)

	batcher, ok := kv.(qrdbsdk.MultiGuardedBatchKVStore)
	require.True(t, ok, "adapter over a GuardedBatcher backend must offer the guarded multi-key batch")

	applied, err := batcher.PutAllIfAllUnchanged(ctx, nil, []qrdbsdk.KVWrite{
		{Key: "entry", Value: []byte("v1")},
		{Key: "index", Value: []byte("entry")},
	})
	require.NoError(t, err)
	require.True(t, applied)

	applied, err = batcher.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "entry", Value: []byte("stale")}},
		[]qrdbsdk.KVWrite{{Key: "entry", Value: []byte("v2")}})
	require.NoError(t, err)
	require.False(t, applied, "a guard that does not hold must refuse the batch")

	applied, err = batcher.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "entry", Value: []byte("v1")}},
		[]qrdbsdk.KVWrite{{Key: "entry", Value: []byte("v2")}})
	require.NoError(t, err)
	require.True(t, applied)

	got, err := kv.Get(ctx, "entry")
	require.NoError(t, err)
	require.Equal(t, []byte("v2"), got)
}
