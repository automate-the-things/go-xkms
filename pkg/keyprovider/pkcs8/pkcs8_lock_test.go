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

package pkcs8

import (
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// lockTestGuard bounds how long a test waits on an operation that must not
// block. It only turns a regression (a deadlock) into a failure instead of a
// hung test; no assertion depends on how fast anything runs.
const lockTestGuard = 60 * time.Second

// holdGeneration makes be.GenerateKey for the key named cn stop after it has
// generated and encoded the key, before it takes the lock to store it. held
// is closed once that generation is parked; closing the returned release
// channel lets it go on.
func holdGeneration(be *PKCS8Backend, cn string) (held <-chan struct{}, release chan<- struct{}) {
	heldCh := make(chan struct{})
	releaseCh := make(chan struct{})
	be.afterGenerate = func(attrs *types.KeyAttributes) {
		if attrs.CN != cn {
			return
		}
		close(heldCh)
		<-releaseCh
	}
	return heldCh, releaseCh
}

// TestGenerateKey_ConcurrentSlowGenerationDoesNotBlock parks an RSA-4096
// GenerateKey between its key generation and its store, then requires an
// Ed25519 GenerateKey, a GetKey and a Sign on an existing key to complete
// while it is parked. Before #2948 GenerateKey held the exclusive lock across
// the generation, so all three waited behind it.
func TestGenerateKey_ConcurrentSlowGenerationDoesNotBlock(t *testing.T) {
	be, _ := createTestBackend(t)
	defer func() { _ = be.Close() }()
	ctx := context.Background()

	existing := createEd25519Attrs("existing.example")
	if _, err := be.GenerateKey(ctx, existing); err != nil {
		t.Fatalf("GenerateKey(existing): %v", err)
	}

	held, release := holdGeneration(be, "slow.example")
	slowDone := make(chan error, 1)
	go func() {
		_, err := be.GenerateKey(ctx, createRSAAttrs("slow.example", 4096))
		slowDone <- err
	}()

	select {
	case <-held:
	case err := <-slowDone:
		t.Fatalf("slow GenerateKey returned before it was held: %v", err)
	case <-time.After(lockTestGuard):
		t.Fatal("slow GenerateKey never reached the hold")
	}

	fastDone := make(chan error, 1)
	go func() {
		if _, err := be.GenerateKey(ctx, createEd25519Attrs("fast.example")); err != nil {
			fastDone <- err
			return
		}
		if _, err := be.GetKey(ctx, existing); err != nil {
			fastDone <- err
			return
		}
		_, err := be.Sign(ctx, existing, rand.Reader, []byte("message"), crypto.Hash(0))
		fastDone <- err
	}()

	select {
	case err := <-fastDone:
		if err != nil {
			t.Fatalf("fast operations: %v", err)
		}
	case <-time.After(lockTestGuard):
		close(release)
		t.Fatal("fast operations waited for the held RSA generation")
	}

	close(release)
	if err := <-slowDone; err != nil {
		t.Fatalf("slow GenerateKey: %v", err)
	}
	if _, err := be.GetKey(ctx, createRSAAttrs("slow.example", 4096)); err != nil {
		t.Fatalf("GetKey(slow) after release: %v", err)
	}
}

// countingStorage counts every write that reaches the wrapped storage.
type countingStorage struct {
	storage.Backend
	writes atomic.Int32
}

func (c *countingStorage) Put(ctx context.Context, key string, value []byte) error {
	c.writes.Add(1)
	return c.Backend.Put(ctx, key, value)
}

func (c *countingStorage) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	c.writes.Add(1)
	return c.Backend.PutIfAbsent(ctx, key, value)
}

// TestGenerateKey_CloseDuringGeneration closes the backend while a
// GenerateKey is parked after its key generation: the generate must return
// ErrStorageClosed and write nothing to storage.
func TestGenerateKey_CloseDuringGeneration(t *testing.T) {
	counting := &countingStorage{Backend: storage.New()}
	kp, err := NewBackend(&Config{KeyStorage: counting, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	be := kp.(*PKCS8Backend)
	ctx := context.Background()

	held, release := holdGeneration(be, "closing.example")
	done := make(chan error, 1)
	go func() {
		_, err := be.GenerateKey(ctx, createEd25519Attrs("closing.example"))
		done <- err
	}()

	select {
	case <-held:
	case err := <-done:
		t.Fatalf("GenerateKey returned before it was held: %v", err)
	case <-time.After(lockTestGuard):
		t.Fatal("GenerateKey never reached the hold")
	}

	if err := be.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	close(release)

	if err := <-done; !errors.Is(err, ErrStorageClosed) {
		t.Fatalf("GenerateKey after Close = %v, want ErrStorageClosed", err)
	}
	if n := counting.writes.Load(); n != 0 {
		t.Fatalf("storage saw %d writes, want none", n)
	}
}
