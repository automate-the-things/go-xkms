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
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// firstTouchStorage runs hook once, before the first read or write of a path
// under prefix: the moment another process acts in these tests. It passes
// the store's guarded writes through.
type firstTouchStorage struct {
	storage.Backend
	prefix string
	once   sync.Once
	hook   func()
}

func (s *firstTouchStorage) touch(key string) {
	if strings.HasPrefix(key, s.prefix) && s.hook != nil {
		s.once.Do(s.hook)
	}
}

func (s *firstTouchStorage) Get(ctx context.Context, key string) ([]byte, error) {
	s.touch(key)
	return s.Backend.Get(ctx, key)
}

func (s *firstTouchStorage) Put(ctx context.Context, key string, value []byte) error {
	s.touch(key)
	return s.Backend.Put(ctx, key, value)
}

func (s *firstTouchStorage) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	s.touch(key)
	return s.Backend.PutIfAbsent(ctx, key, value)
}

func (s *firstTouchStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func (s *firstTouchStorage) CompareAndSwap(ctx context.Context, key string, expected, newValue []byte) (bool, []byte, error) {
	return s.Backend.(storage.CompareAndSwapper).CompareAndSwap(ctx, key, expected, newValue)
}

// A delete that read an earlier generation's record and key blob leaves the
// delete-intent marker of a newer generation in place: that generation's own
// delete stopped after it removed the record, and the marker is all that
// still names the key's tenant.
func TestDeleteKey_StaleDeleteKeepsNewerGenerationMarker(t *testing.T) {
	ctx := context.Background()
	keyStorage := storage.New()
	hooked := &firstTouchStorage{Backend: keyStorage, prefix: "deleting/"}
	stale := newPKCS8Over(t, hooked)
	other := newPKCS8Over(t, keyStorage)

	attrs := tenantRSAAttrs("tenant-a", "stale-delete.com")
	if _, err := other.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	var newer []byte
	hooked.hook = func() {
		// Another process deletes the first generation, creates the next
		// one, and stops its delete of that one after the record is gone.
		if err := other.DeleteKey(ctx, attrs); err != nil {
			t.Errorf("deleting the first generation: %v", err)
		}
		if _, err := other.GenerateKey(ctx, attrs); err != nil {
			t.Errorf("creating the next generation: %v", err)
		}
		var err error
		if newer, err = keyStorage.Get(ctx, metadataPath(attrs.ID())); err != nil {
			t.Errorf("reading the next generation's record: %v", err)
		}
		if err := keyStorage.Put(ctx, deleteIntentPath(attrs.ID()), newer); err != nil {
			t.Errorf("writing the next generation's marker: %v", err)
		}
		if err := keyStorage.Delete(ctx, metadataPath(attrs.ID())); err != nil {
			t.Errorf("removing the next generation's record: %v", err)
		}
	}
	_ = stale.DeleteKey(ctx, attrs)
	if newer == nil {
		t.Fatal("the other process did not create the next generation")
	}

	blob, _ := keyRecords(t, keyStorage, attrs)
	if !blob {
		return
	}
	marker, err := keyStorage.Get(ctx, deleteIntentPath(attrs.ID()))
	if err != nil || !bytes.Equal(marker, newer) {
		t.Fatalf("the next generation's key blob is left without its marker (err = %v)", err)
	}
}

// A generation whose key blob another process removed and replaced before
// the record was written publishes no record over the replacement's: the
// surviving key keeps its own record.
func TestGenerateKey_ReplacedKeyKeepsItsRecord(t *testing.T) {
	ctx := context.Background()
	keyStorage := storage.New()
	hooked := &firstTouchStorage{Backend: keyStorage, prefix: "meta/"}
	slow := newPKCS8Over(t, hooked)
	other := newPKCS8Over(t, keyStorage)

	attrs := tenantRSAAttrs("tenant-a", "replaced.com")
	var replacement []byte
	hooked.hook = func() {
		// Another process deletes the key, whose record is not written yet,
		// and creates the identifier again.
		if err := other.DeleteKey(ctx, attrs); err != nil {
			t.Errorf("deleting the first generation: %v", err)
		}
		if _, err := other.GenerateKey(ctx, attrs); err != nil {
			t.Errorf("creating the replacement: %v", err)
		}
		var err error
		if replacement, err = keyStorage.Get(ctx, metadataPath(attrs.ID())); err != nil {
			t.Errorf("reading the replacement's record: %v", err)
		}
	}
	_, genErr := slow.GenerateKey(ctx, attrs)
	if replacement == nil {
		t.Fatal("the other process did not replace the key")
	}

	record, err := keyStorage.Get(ctx, metadataPath(attrs.ID()))
	if err != nil || !bytes.Equal(record, replacement) {
		t.Fatalf("the replacement's record is not its own (err = %v)", err)
	}
	if blob, _ := keyRecords(t, keyStorage, attrs); !blob {
		t.Fatal("the replacement's key blob was removed")
	}
	// The key the slow call generated is not the stored one, so the call
	// reports no key a caller could certify or sign with.
	if !errors.Is(genErr, backend.ErrKeyNotFound) {
		t.Fatalf("GenerateKey of the replaced key: err = %v, want backend.ErrKeyNotFound", genErr)
	}
}

// writeTouchStorage is a firstTouchStorage whose reads run no hook: the hook
// runs before the first write under prefix.
type writeTouchStorage struct{ firstTouchStorage }

func (s *writeTouchStorage) Get(ctx context.Context, key string) ([]byte, error) {
	return s.Backend.Get(ctx, key)
}

// A generation whose guarded record write loses to another writer reports
// the failure and removes its own key blob: it returns no key whose record
// is not its own.
func TestGenerateKey_LostRecordWriteFails(t *testing.T) {
	ctx := context.Background()
	keyStorage := storage.New()
	hooked := &writeTouchStorage{firstTouchStorage{Backend: keyStorage, prefix: "meta/"}}
	be := newPKCS8Over(t, hooked)
	attrs := tenantRSAAttrs("tenant-a", "lost-write.com")
	other := []byte(`{"schema_version":2,"nonce":"another writer"}`)
	hooked.hook = func() {
		// Runs just before the guarded create, which then loses.
		if err := keyStorage.Put(ctx, metadataPath(attrs.ID()), other); err != nil {
			t.Errorf("writing the other record: %v", err)
		}
	}

	if _, err := be.GenerateKey(ctx, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GenerateKey whose record write lost: err = %v, want backend.ErrKeyNotFound", err)
	}
	if blob, _ := keyRecords(t, keyStorage, attrs); blob {
		t.Fatal("the key blob of the failed generation was left")
	}
	if record, err := keyStorage.Get(ctx, metadataPath(attrs.ID())); err != nil || !bytes.Equal(record, other) {
		t.Fatalf("the other writer's record was not kept (err = %v)", err)
	}
}

// listHookStorage runs hook before the n-th List of prefix: the moment
// another process acts in these tests. It passes the store's guarded writes
// through.
type listHookStorage struct {
	storage.Backend
	prefix string
	n      int
	calls  int
	hook   func()
}

func (s *listHookStorage) List(ctx context.Context, prefix string) ([]string, error) {
	if prefix == s.prefix {
		s.calls++
		if s.calls == s.n && s.hook != nil {
			s.hook()
		}
	}
	return s.Backend.List(ctx, prefix)
}

func (s *listHookStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func (s *listHookStorage) CompareAndSwap(ctx context.Context, key string, expected, newValue []byte) (bool, []byte, error) {
	return s.Backend.(storage.CompareAndSwapper).CompareAndSwap(ctx, key, expected, newValue)
}

// A key another process creates while a listing sweeps deletion remnants is
// no remnant: the sweep leaves its key blob and record whole.
func TestListKeys_KeyCreatedDuringTheSweepIsKept(t *testing.T) {
	ctx := context.Background()
	keyStorage := storage.New()
	// The second listing of records is the one the sweep takes under its
	// locks, after it found the remnant below in the first.
	hooked := &listHookStorage{Backend: keyStorage, prefix: "meta/", n: 2}
	lister := newPKCS8Over(t, hooked)
	creator := newPKCS8Over(t, keyStorage)

	remnant := tenantRSAAttrs("tenant-a", "remnant.com")
	if _, err := creator.GenerateKey(ctx, remnant); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	if err := storage.DeleteKey(ctx, keyStorage, remnant.ID()); err != nil {
		t.Fatalf("removing the remnant's key blob: %v", err)
	}

	created := tenantRSAAttrs("tenant-a", "created.com")
	hooked.hook = func() {
		if _, err := creator.GenerateKey(ctx, created); err != nil {
			t.Errorf("creating the key: %v", err)
		}
	}
	if _, err := lister.ListKeys(ctx); err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if hooked.calls < 2 {
		t.Fatal("the sweep did not list the records again under its locks")
	}
	if blob, record := keyRecords(t, keyStorage, created); !blob || !record {
		t.Fatalf("the sweep removed a key created meanwhile: blob %v, record %v", blob, record)
	}
	if _, record := keyRecords(t, keyStorage, remnant); record {
		t.Fatal("the sweep left the remnant")
	}
}

// Finishing a remnant removes no key blob: an identifier that has one is a
// key, created since the remnant was listed, and is left whole.
func TestDeleteKey_RemnantOnlyLeavesKeyWithBlob(t *testing.T) {
	ctx := context.Background()
	keyStorage := storage.New()
	be := newPKCS8Over(t, keyStorage)
	attrs := tenantRSAAttrs("tenant-a", "has-blob.com")
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	if err := be.deleteKey(ctx, attrs.ID(), true); err != nil {
		t.Fatalf("finishing a remnant: %v", err)
	}
	if blob, record := keyRecords(t, keyStorage, attrs); !blob || !record {
		t.Fatalf("a key with its blob was removed as a remnant: blob %v, record %v", blob, record)
	}
	if paths, _ := keyStorage.List(ctx, "deleting/"); len(paths) != 0 {
		t.Fatalf("a marker was written for a key with its blob: %v", paths)
	}
}

// A guarded removal of a key blob none was read for removes none: the store
// compares the nil guard as an empty value, and a key blob is never empty.
func TestRemoveKeyBlob_NilGuardRemovesNothing(t *testing.T) {
	ctx := context.Background()
	keyStorage := storage.New()
	if _, ok := keyStorage.(storage.CompareAndDeleter); !ok {
		t.Fatal("the in-memory store has no guarded removal")
	}
	be := newPKCS8Over(t, keyStorage)
	attrs := tenantRSAAttrs("tenant-a", "nil-guard.com")
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	if err := be.removeKeyBlob(ctx, attrs.ID(), nil); err != nil {
		t.Fatalf("removeKeyBlob: %v", err)
	}
	if blob, _ := keyRecords(t, keyStorage, attrs); !blob {
		t.Fatal("a nil guard removed a key blob created after the read")
	}
}

// Entries under the metadata prefix that this package did not write -- an
// identifier it never produces, or a record of another schema -- are no
// remnants of its keys: a listing leaves them.
func TestListKeys_LeavesForeignRecords(t *testing.T) {
	ctx := context.Background()
	keyStorage := storage.New()
	be := newPKCS8Over(t, keyStorage)
	foreign := map[string][]byte{
		"meta/not-a-key-id":     []byte("x"),
		"meta/a:b:c:d":          []byte(`{"other":"schema"}`),
		"meta/t:p:s:tls::rsa":   []byte(`{"schema_version":2}`),
		"deleting/not-a-key-id": []byte("x"),
	}
	for path, value := range foreign {
		if err := keyStorage.Put(ctx, path, value); err != nil {
			t.Fatalf("writing %s: %v", path, err)
		}
	}
	if _, err := be.ListKeys(ctx); err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	for path, value := range foreign {
		got, err := keyStorage.Get(ctx, path)
		if err != nil || !bytes.Equal(got, value) {
			t.Fatalf("ListKeys removed or changed %s (err = %v)", path, err)
		}
	}
}

// A remnant whose removal fails is logged and left for the next listing; the
// listing itself goes on and lists the keys there are, so one bad entry, or
// a store this backend may only read, fails no listing.
func TestListKeys_RemnantThatCannotBeRemovedFailsNoListing(t *testing.T) {
	ctx := context.Background()
	keyStorage := storage.New()
	be := newPKCS8Over(t, keyStorage)
	live := tenantRSAAttrs("tenant-a", "live.com")
	gone := tenantRSAAttrs("tenant-a", "gone.com")
	for _, attrs := range []*types.KeyAttributes{live, gone} {
		if _, err := be.GenerateKey(ctx, attrs); err != nil {
			t.Fatalf("GenerateKey failed: %v", err)
		}
	}
	be.storage = &pathFaultStorage{Backend: keyStorage, prefix: "deleting/"}
	if err := be.DeleteKey(ctx, gone); err == nil {
		t.Fatal("DeleteKey must report the failed marker removal")
	}

	keys, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("a remnant that cannot be removed failed the listing: %v", err)
	}
	if len(keys) != 1 || keys[0].ID() != live.ID() {
		t.Fatalf("ListKeys = %v, want only %s", keys, live.ID())
	}
	if paths, _ := keyStorage.List(ctx, "deleting/"); len(paths) != 1 {
		t.Fatalf("the remnant must be left for the next listing: %v", paths)
	}
}
