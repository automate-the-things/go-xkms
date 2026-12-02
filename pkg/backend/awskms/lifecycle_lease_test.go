//go:build awskms

package awskms

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// newNodeBackend builds a Backend that stands in for a separate process: it
// shares the KMS account and key store with its peers but has its own CN lock
// table, so only the shared lifecycle lease can serialize it with them.
func newNodeBackend(t *testing.T, keys storage.Backend, client KMSClient) *Backend {
	t.Helper()
	b, err := NewBackendWithClient(&Config{Region: "us-east-1", KeyStorage: keys, CertStorage: storage.New()}, client)
	if err != nil {
		t.Fatalf("NewBackendWithClient: %v", err)
	}
	b.localLocks = newCNLockTable()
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

// TestBackend_PausedDeleteOnAnotherNodeKeepsReplacement pauses node A's
// Delete after its final alias check; node B, which shares no process lock
// with A, must wait for A's lifecycle lease before deleting the CN and
// creating a replacement, so A cannot remove the replacement's alias or
// metadata.
func TestBackend_PausedDeleteOnAnotherNodeKeepsReplacement(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	client := &pausingAliasKMS{aliasKMS: fake, paused: make(chan struct{}), resume: make(chan struct{})}
	keys := storage.New()
	a := newNodeBackend(t, keys, client)
	b := newNodeBackend(t, keys, client)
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
	case <-time.After(200 * time.Millisecond):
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

// TestBackend_ExpiredLeaseHolderKeepsReplacement pauses node A's Delete past
// its lease's expiry; node B takes the expired lease, deletes the CN and
// creates a replacement. A must then refuse with ErrLifecycleLeaseLost and
// leave the replacement's alias and metadata in place.
func TestBackend_ExpiredLeaseHolderKeepsReplacement(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	keys := storage.New()
	a := newNodeBackend(t, keys, fake)
	a.leaseTTL = 50 * time.Millisecond
	b := newNodeBackend(t, keys, fake)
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
	time.Sleep(100 * time.Millisecond)

	if err := b.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("node B DeleteKey: %v", err)
	}
	newID, err := b.CreateKey(attrs)
	if err != nil {
		t.Fatalf("node B replacement CreateKey: %v", err)
	}
	close(resume)
	if err := <-firstDone; !errors.Is(err, ErrLifecycleLeaseLost) {
		t.Fatalf("expired holder's DeleteKey = %v, want ErrLifecycleLeaseLost", err)
	}
	assertReplacementKept(t, fake, keys, b, attrs, newID)
}

// TestBackend_LiveLeaseOnAnotherNodeBlocksDelete holds a live lease for the
// CN as another node would; Delete waits for it, then fails with
// ErrLifecycleBusy without scheduling the key's deletion.
func TestBackend_LiveLeaseOnAnotherNodeBlocksDelete(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	keys := storage.New()
	b := newNodeBackend(t, keys, fake)
	b.leaseWait = 50 * time.Millisecond
	attrs := leaseAttrs("qrdb-login-ca-tenant-busy")
	keyID, err := b.CreateKey(attrs)
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	if ok, _ := keys.Exists(ctx, lifecycleLeasePrefix+attrs.CN); ok {
		t.Fatal("CreateKey left its lifecycle lease behind")
	}
	live, _ := json.Marshal(lifecycleLeaseRecord{Holder: "other-node", Expires: time.Now().Add(time.Hour).UnixNano()})
	if err := keys.Put(ctx, lifecycleLeasePrefix+attrs.CN, live); err != nil {
		t.Fatalf("Put lease: %v", err)
	}
	if err := b.DeleteKey(ctx, attrs); !errors.Is(err, ErrLifecycleBusy) {
		t.Fatalf("DeleteKey = %v, want ErrLifecycleBusy", err)
	}
	fake.mu.Lock()
	pending := fake.pending[keyID]
	fake.mu.Unlock()
	if pending {
		t.Fatal("DeleteKey scheduled the key while another node held its lease")
	}
	if held, err := keys.Get(ctx, lifecycleLeasePrefix+attrs.CN); err != nil || string(held) != string(live) {
		t.Fatalf("other node's lease = %q, %v; want it untouched", held, err)
	}
}

// TestBackend_ExpiredLeaseIsReclaimed leaves the lease of a node that stopped
// mid-change; the next change takes it over once it has expired.
func TestBackend_ExpiredLeaseIsReclaimed(t *testing.T) {
	ctx := context.Background()
	keys := storage.New()
	b := newNodeBackend(t, keys, newAliasKMS(t))
	attrs := leaseAttrs("qrdb-login-ca-tenant-stale")
	stale, _ := json.Marshal(lifecycleLeaseRecord{Holder: "stopped-node", Expires: time.Now().Add(-time.Second).UnixNano()})
	if err := keys.Put(ctx, lifecycleLeasePrefix+attrs.CN, stale); err != nil {
		t.Fatalf("Put lease: %v", err)
	}
	if _, err := b.CreateKey(attrs); err != nil {
		t.Fatalf("CreateKey over an expired lease: %v", err)
	}
	if err := b.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if ok, _ := keys.Exists(ctx, lifecycleLeasePrefix+attrs.CN); ok {
		t.Fatal("lifecycle lease left behind")
	}
}
