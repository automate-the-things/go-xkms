package xkms

import (
	"context"
	"maps"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// contendedKV stands for a datastore another instance writes to: before each
// of the next `losses` compare-and-swaps of this instance, the other
// instance charges a use of the key, so this instance's swap loses.
type contendedKV struct {
	*qrdbsdk.MemoryKVStore
	losses  atomic.Int64
	compete func()
}

func (s *contendedKV) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	if s.losses.Add(-1) >= 0 {
		s.compete()
	}
	return s.MemoryKVStore.CompareAndSwap(ctx, key, expected, next)
}

// TestKeyUse_BusyKeyAdmitsEveryPermittedCall proves a permitted use of a key
// another instance keeps charging is admitted however many of its writes
// lose the race: each call is charged exactly once, the final count equals
// the calls made by both instances, and a call past the safety limit is
// still refused.
func TestKeyUse_BusyKeyAdmitsEveryPermittedCall(t *testing.T) {
	ctx := context.Background()
	shared := qrdbsdk.NewMemoryKVStore()
	kv := &contendedKV{MemoryKVStore: shared}
	storeA, err := keypolicy.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	storeB, err := keypolicy.NewStore(dao.NewStoreFactory(shared))
	require.NoError(t, err)

	svc := setupDeriveService(t)
	svc.SetKeyPolicyStore(storeA)
	genKey(t, svc, "", "aead", "aes-256-gcm", 0)

	const calls = 12
	_, err = svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: calls})
	require.NoError(t, err)
	before, found, err := storeB.Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	require.True(t, found)

	// The other instance's uses are not AEAD invocations, so they leave the
	// safety limit to this instance's encryptions.
	var competed atomic.Int64
	kv.compete = func() {
		rec, found, err := storeB.Load(ctx, "", "software", "aead")
		if err != nil || !found {
			return
		}
		expected := *rec
		expected.OperationCounts = maps.Clone(rec.OperationCounts)
		rec.UseMetered(keypolicy.OpDeriveKey, false, 0, time.Now())
		if swapped, err := storeB.CompareAndPut(ctx, "", &expected, rec); err == nil && swapped {
			competed.Add(1)
		}
	}
	// More lost writes than the claim bound (maxPolicyChargeAttempts) a
	// single call could absorb, within the use bound (maxPolicyUseAttempts).
	kv.losses.Store(3 * calls)

	encrypt := func() error {
		_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("x")})
		return err
	}
	errs := make([]error, calls)
	var wg sync.WaitGroup
	for i := range calls {
		wg.Go(func() { errs[i] = encrypt() })
	}
	wg.Wait()
	for i, err := range errs {
		require.NoError(t, err, "call %d", i)
	}

	rec, found, err := storeB.Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, before.Usage.Operations+calls, rec.Usage.Operations)
	assert.Equal(t, before.Usage.Uses+calls+uint64(competed.Load()), rec.Usage.Uses)
	assert.Positive(t, competed.Load())

	var limit *keypolicy.SafetyLimitError
	require.ErrorAs(t, encrypt(), &limit)
}
