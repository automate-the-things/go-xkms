//go:build awskms

package awskms

import (
	"context"
	"crypto/x509"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/internal/leaselock/leaselocktest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// testLifecycleTTL is the lifecycle lease TTL of a test node.
const testLifecycleTTL = 150 * time.Millisecond

// newNodeBackend builds a Backend that stands in for a separate process: it
// shares the KMS account, key store and lease service with its peers but has
// its own Locker, so only the shared lease can serialize it with them.
func newNodeBackend(t *testing.T, keys storage.Backend, leases *leaselocktest.Leases, client KMSClient) *Backend {
	t.Helper()
	b, err := NewBackendWithClient(&Config{Region: "us-east-1", KeyStorage: keys, CertStorage: storage.New(), Leases: leases}, client)
	if err != nil {
		t.Fatalf("NewBackendWithClient: %v", err)
	}
	b.locks = leaselock.New(leases, lifecycleLockPrefix, testLifecycleTTL)
	return b
}

func leaseAttrs(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{CN: cn, KeyType: backend.KEY_TYPE_SIGNING, KeyAlgorithm: x509.ECDSA, StoreType: backend.STORE_AWSKMS}
}

func assertReplacementKept(t *testing.T, fake *aliasKMS, keys storage.Backend, b *Backend, attrs *types.KeyAttributes, newID string) {
	t.Helper()
	fake.mu.Lock()
	target, ok := fake.aliases["alias/"+attrs.CN]
	fake.mu.Unlock()
	if !ok || target != newID {
		t.Fatalf("alias/%s -> %q (present=%v), want the replacement key %q kept", attrs.CN, target, ok, newID)
	}
	if _, err := storage.GetKey(context.Background(), keys, attrs.CN); err != nil {
		t.Fatalf("replacement metadata: %v, want it kept", err)
	}
	signer, err := b.Signer(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Signer() for the replacement key: %v", err)
	}
	if got := signer.(*kmsSigner).keyID; got != newID {
		t.Fatalf("Signer() resolved %q, want the replacement key %q", got, newID)
	}
}

// waitExpired waits until key's lease is no longer held.
func waitExpired(t *testing.T, leases *leaselocktest.Leases, key string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for leases.Held(key) {
		if time.Now().After(deadline) {
			t.Fatalf("lease %q still held", key)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestBackend_PausedDeleteOnAnotherNodeKeepsReplacement pauses node A's
// Delete after its final alias check; node B, which shares no process lock
// with A, must wait for A's lifecycle lease before deleting the CN and
// creating a replacement, so A cannot remove the replacement's alias or
// metadata.
func TestBackend_PausedDeleteOnAnotherNodeKeepsReplacement(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	client := &pausingAliasKMS{aliasKMS: fake, paused: make(chan struct{}), resume: make(chan struct{})}
	keys, leases := storage.New(), leaselocktest.New()
	a := newNodeBackend(t, keys, leases, client)
	b := newNodeBackend(t, keys, leases, client)
	attrs := leaseAttrs("qrdb-login-ca-tenant-node-race")
	if _, err := a.CreateKey(attrs); err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	firstDone := make(chan error, 1)
	go func() { firstDone <- a.DeleteKey(ctx, attrs) }()
	<-client.paused

	type result struct {
		delErr error
		newID  string
		newErr error
	}
	secondDone := make(chan result, 1)
	go func() {
		var r result
		r.delErr = b.DeleteKey(ctx, attrs)
		r.newID, r.newErr = b.CreateKey(attrs)
		secondDone <- r
	}()

	select {
	case <-secondDone:
		t.Fatal("node B changed the CN while node A held its lifecycle lease")
	case <-time.After(3 * testLifecycleTTL):
	}
	close(client.resume)
	if err := <-firstDone; err != nil {
		t.Fatalf("paused DeleteKey: %v", err)
	}
	second := <-secondDone
	if second.delErr != nil && !errors.Is(second.delErr, backend.ErrKeyNotFound) {
		t.Fatalf("second DeleteKey: %v", second.delErr)
	}
	if second.newErr != nil {
		t.Fatalf("replacement CreateKey: %v", second.newErr)
	}
	assertReplacementKept(t, fake, keys, b, attrs, second.newID)
}

// TestBackend_LostLeaseHolderKeepsReplacement pauses node A's Delete while its
// lease is lost (its renewals stop, as for a partitioned node); node B takes
// the lease, deletes the CN and creates a replacement. A must then refuse
// with leaselock.ErrLost and leave the replacement's alias and metadata.
func TestBackend_LostLeaseHolderKeepsReplacement(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	keys, leases := storage.New(), leaselocktest.New()
	a := newNodeBackend(t, keys, leases, fake)
	b := newNodeBackend(t, keys, leases, fake)
	attrs := leaseAttrs("qrdb-login-ca-tenant-expired-lease")
	if _, err := a.CreateKey(attrs); err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	paused, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	schedule := fake.ScheduleKeyDeletionFunc
	fake.ScheduleKeyDeletionFunc = func(ctx context.Context, params *kms.ScheduleKeyDeletionInput, optFns ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
		first := false
		once.Do(func() { first = true })
		if first {
			close(paused)
			<-resume
		}
		return schedule(ctx, params, optFns...)
	}

	firstDone := make(chan error, 1)
	go func() { firstDone <- a.DeleteKey(ctx, attrs) }()
	<-paused
	key := a.locks.Key(attrs.CN)
	leases.Kill(key)
	waitExpired(t, leases, key)

	if err := b.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("node B DeleteKey: %v", err)
	}
	newID, err := b.CreateKey(attrs)
	if err != nil {
		t.Fatalf("node B replacement CreateKey: %v", err)
	}
	close(resume)
	if err := <-firstDone; !errors.Is(err, leaselock.ErrLost) {
		t.Fatalf("lost holder's DeleteKey = %v, want leaselock.ErrLost", err)
	}
	assertReplacementKept(t, fake, keys, b, attrs, newID)
}

// TestBackend_LiveLeaseOnAnotherNodeBlocksDelete holds a live lease for the
// CN as another node would; Delete waits for it, then fails with
// errLifecycleBusy without scheduling the key's deletion.
func TestBackend_LiveLeaseOnAnotherNodeBlocksDelete(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	keys, leases := storage.New(), leaselocktest.New()
	b := newNodeBackend(t, keys, leases, fake)
	b.leaseWait = 50 * time.Millisecond
	attrs := leaseAttrs("qrdb-login-ca-tenant-busy")
	keyID, err := b.CreateKey(attrs)
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	key := b.locks.Key(attrs.CN)
	if leases.Held(key) {
		t.Fatal("CreateKey left its lifecycle lease held")
	}
	if _, err := leases.AcquireLease(ctx, key, time.Hour); err != nil {
		t.Fatalf("other node's AcquireLease: %v", err)
	}
	if err := b.DeleteKey(ctx, attrs); !errors.Is(err, errLifecycleBusy) {
		t.Fatalf("DeleteKey = %v, want errLifecycleBusy", err)
	}
	fake.mu.Lock()
	pending := fake.pending[keyID]
	fake.mu.Unlock()
	if pending {
		t.Fatal("DeleteKey scheduled the key while another node held its lease")
	}
	if !leases.Held(key) {
		t.Fatal("other node's lease was released")
	}
}

// TestBackend_WithClientLocksThroughLeases builds the Backend through
// NewBackendWithClient alone: its lifecycle lock must be the lease in
// Config.Leases, so a lease another process holds blocks DeleteKey.
func TestBackend_WithClientLocksThroughLeases(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	keys, leases := storage.New(), leaselocktest.New()
	b, err := NewBackendWithClient(&Config{Region: "us-east-1", KeyStorage: keys, CertStorage: storage.New(), Leases: leases}, fake)
	if err != nil {
		t.Fatalf("NewBackendWithClient: %v", err)
	}
	b.leaseWait = 50 * time.Millisecond
	attrs := leaseAttrs("qrdb-login-ca-tenant-with-client")
	keyID, err := b.CreateKey(attrs)
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	key := leaselock.New(leases, lifecycleLockPrefix, 0).Key(attrs.CN)
	if _, err := leases.AcquireLease(ctx, key, time.Hour); err != nil {
		t.Fatalf("other process's AcquireLease: %v", err)
	}
	if err := b.DeleteKey(ctx, attrs); !errors.Is(err, errLifecycleBusy) {
		t.Fatalf("DeleteKey = %v, want errLifecycleBusy while another process holds the lease", err)
	}
	fake.mu.Lock()
	pending := fake.pending[keyID]
	fake.mu.Unlock()
	if pending {
		t.Fatal("DeleteKey scheduled the key while another process held its lease")
	}
}

// TestBackend_DeadHolderLeaseIsTakenOver leaves the lease of a node that
// stopped mid-change; the next change takes it over once it has expired.
func TestBackend_DeadHolderLeaseIsTakenOver(t *testing.T) {
	ctx := context.Background()
	keys, leases := storage.New(), leaselocktest.New()
	b := newNodeBackend(t, keys, leases, newAliasKMS(t))
	attrs := leaseAttrs("qrdb-login-ca-tenant-stale")
	key := b.locks.Key(attrs.CN)
	if _, err := leases.AcquireLease(ctx, key, testLifecycleTTL); err != nil {
		t.Fatalf("stopped node's AcquireLease: %v", err)
	}
	if _, err := b.CreateKey(attrs); err != nil {
		t.Fatalf("CreateKey over a dead holder's lease: %v", err)
	}
	if err := b.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if leases.Held(key) {
		t.Fatal("lifecycle lease left held")
	}
	if got := leases.Acquired(key); got != 3 {
		t.Fatalf("lease granted %d times, want 3 (dead holder, CreateKey, DeleteKey)", got)
	}
}

// TestBackend_StalledAliasReleaseKeepsReplacement checks that a node stalled
// inside DeleteAlias past its lease TTL keeps the lease renewed, so another
// node never replaces the key under it.
func TestBackend_StalledAliasReleaseKeepsReplacement(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	keys, leases := storage.New(), leaselocktest.New()
	pausing := &pausingAliasKMS{aliasKMS: fake, paused: make(chan struct{}), resume: make(chan struct{})}
	a := newNodeBackend(t, keys, leases, pausing)
	b := newNodeBackend(t, keys, leases, fake)
	b.leaseWait = 10 * time.Second
	attrs := leaseAttrs("qrdb-login-ca-tenant-stalled-alias")
	if _, err := a.CreateKey(attrs); err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	firstDone := make(chan error, 1)
	go func() { firstDone <- a.DeleteKey(ctx, attrs) }()
	<-pausing.paused

	type result struct {
		id  string
		err error
	}
	secondDone := make(chan result, 1)
	go func() {
		// Node B may find the key already gone once A finishes; only the
		// replacement it creates matters.
		_ = b.DeleteKey(ctx, attrs)
		id, err := b.CreateKey(attrs)
		secondDone <- result{id, err}
	}()

	select {
	case <-secondDone:
		t.Fatal("node B replaced the key while node A's renewed lease was live")
	case <-time.After(4 * testLifecycleTTL):
	}
	close(pausing.resume)
	if err := <-firstDone; err != nil {
		t.Fatalf("stalled holder's DeleteKey = %v, want nil (its lease is kept alive)", err)
	}
	second := <-secondDone
	if second.err != nil {
		t.Fatalf("node B replacement CreateKey: %v", second.err)
	}
	assertReplacementKept(t, fake, keys, b, attrs, second.id)
}
