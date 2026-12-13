package endorsement

import (
	"context"
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// newTestApprovalStore returns an ApprovalStore over an in-memory KV store.
func newTestApprovalStore(t *testing.T) *ApprovalStore {
	t.Helper()
	s, err := NewApprovalStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	return s
}

// testApproval approves a request whose EK, MAC and nonce are generated at
// test time. ApprovedAt carries nanoseconds and is UTC, so a round trip that
// keeps the instant exactly compares equal field by field.
func testApproval(t *testing.T, admin Endorser) Approval {
	t.Helper()
	now := time.Unix(1_800_000_000, 123_456_789).UTC()
	a, err := Approve(testRequest(t), admin, now)
	require.NoError(t, err)
	return a
}

func TestApprovalStore_PutThenApprovalFor(t *testing.T) {
	ctx := context.Background()
	s := newTestApprovalStore(t)
	a := testApproval(t, testAdmin())

	require.NoError(t, s.Put(ctx, a))

	got, err := s.ApprovalFor(ctx, a.Tenant, a.EKSHA256)
	require.NoError(t, err)
	require.NotNil(t, got)
	// The store keeps ApprovedAt exactly (to the nanosecond, in UTC).
	assert.Equal(t, a, *got)
}

func TestApprovalStore_ScopedToTenantAndEK(t *testing.T) {
	ctx := context.Background()
	s := newTestApprovalStore(t)
	a := testApproval(t, testAdmin())
	require.NoError(t, s.Put(ctx, a))

	_, err := s.ApprovalFor(ctx, "tenant-b", a.EKSHA256)
	require.ErrorIs(t, err, ErrNoApproval)

	other := a.EKSHA256
	other[0] ^= 0xff
	_, err = s.ApprovalFor(ctx, a.Tenant, other)
	require.ErrorIs(t, err, ErrNoApproval)
}

func TestApprovalStore_PutRefusesDuplicate(t *testing.T) {
	ctx := context.Background()
	s := newTestApprovalStore(t)
	first := testApproval(t, testAdmin())
	require.NoError(t, s.Put(ctx, first))

	second := first
	second.Principal = "admin-2"
	second.ApprovedAt = first.ApprovedAt.Add(time.Hour)
	require.ErrorIs(t, s.Put(ctx, second), ErrApprovalExists)

	got, err := s.ApprovalFor(ctx, first.Tenant, first.EKSHA256)
	require.NoError(t, err)
	assert.Equal(t, first, *got)

	elsewhere := first
	elsewhere.Tenant = "tenant-b"
	require.NoError(t, s.Put(ctx, elsewhere))
	got, err = s.ApprovalFor(ctx, "tenant-b", first.EKSHA256)
	require.NoError(t, err)
	assert.Equal(t, elsewhere, *got)
	got, err = s.ApprovalFor(ctx, first.Tenant, first.EKSHA256)
	require.NoError(t, err)
	assert.Equal(t, first, *got)
}

func TestApprovalStore_PutRefusesInvalid(t *testing.T) {
	ctx := context.Background()
	valid := testApproval(t, testAdmin())

	cases := map[string]func(a *Approval){
		"empty tenant":    func(a *Approval) { a.Tenant = "" },
		"empty principal": func(a *Approval) { a.Principal = "" },
		"zero EK digest":  func(a *Approval) { a.EKSHA256 = [sha256.Size]byte{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := newTestApprovalStore(t)
			a := valid
			mutate(&a)
			require.Error(t, s.Put(ctx, a))

			_, err := s.ApprovalFor(ctx, a.Tenant, a.EKSHA256)
			require.ErrorIs(t, err, ErrNoApproval)
			_, err = s.ApprovalFor(ctx, valid.Tenant, valid.EKSHA256)
			require.ErrorIs(t, err, ErrNoApproval)
		})
	}
}

func TestApprovalStore_TakeConsumesOnce(t *testing.T) {
	ctx := context.Background()
	s := newTestApprovalStore(t)
	a := testApproval(t, testAdmin())
	require.NoError(t, s.Put(ctx, a))

	got, err := s.Take(ctx, a.Tenant, a.EKSHA256)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, a, *got)

	_, err = s.Take(ctx, a.Tenant, a.EKSHA256)
	require.ErrorIs(t, err, ErrNoApproval)
	_, err = s.ApprovalFor(ctx, a.Tenant, a.EKSHA256)
	require.ErrorIs(t, err, ErrNoApproval)
}

func TestApprovalStore_ConcurrentTakeHasOneWinner(t *testing.T) {
	ctx := context.Background()
	s := newTestApprovalStore(t)
	a := testApproval(t, testAdmin())
	require.NoError(t, s.Put(ctx, a))

	const n = 16
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		winners int
		others  []error
	)
	start := make(chan struct{})
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			got, err := s.Take(ctx, a.Tenant, a.EKSHA256)
			mu.Lock()
			defer mu.Unlock()
			if err == nil && got != nil {
				winners++
				return
			}
			others = append(others, err)
		}()
	}
	close(start)
	wg.Wait()

	assert.Equal(t, 1, winners)
	require.Len(t, others, n-1)
	for _, err := range others {
		assert.ErrorIs(t, err, ErrNoApproval)
	}
}
