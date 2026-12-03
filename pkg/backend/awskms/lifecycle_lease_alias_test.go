//go:build awskms

package awskms

import (
	"context"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// TestBackend_StalledAliasReleaseKeepsReplacement checks that a node stalled
// inside DeleteAlias past its lease TTL never removes the alias of a
// replacement another node created under the same CN.
func TestBackend_StalledAliasReleaseKeepsReplacement(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	keys := storage.New()
	pausing := &pausingAliasKMS{aliasKMS: fake, paused: make(chan struct{}), resume: make(chan struct{})}
	a := newNodeBackend(t, keys, pausing)
	a.leaseTTL = 150 * time.Millisecond
	b := newNodeBackend(t, keys, fake)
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

	// Stall A well past its TTL while B tries to replace the key.
	var second *result
	select {
	case r := <-secondDone:
		second = &r
	case <-time.After(500 * time.Millisecond):
	}
	close(pausing.resume)
	firstErr := <-firstDone
	if second == nil {
		r := <-secondDone
		second = &r
	}
	if second.err != nil {
		t.Fatalf("node B replacement CreateKey: %v", second.err)
	}
	assertReplacementKept(t, fake, keys, b, attrs, second.id)
	if firstErr != nil {
		t.Fatalf("stalled holder's DeleteKey = %v, want nil (its lease is kept alive)", firstErr)
	}
}
