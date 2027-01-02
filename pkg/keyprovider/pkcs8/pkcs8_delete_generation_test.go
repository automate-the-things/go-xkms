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
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// beforeBlobReadStorage runs hook once, just before the first read of a key
// blob. guarded says whether it offers the guarded removal.
type beforeBlobReadStorage struct {
	storage.Backend
	guarded bool
	hook    func()
}

// Get runs the hook before the first key blob read, then delegates.
func (s *beforeBlobReadStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if strings.HasPrefix(key, "keys/") && s.hook != nil {
		hook := s.hook
		s.hook = nil
		hook()
	}
	return s.Backend.Get(ctx, key)
}

// CompareAndDelete forwards when guarded.
func (s *beforeBlobReadStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if !s.guarded {
		return false, storage.ErrCompareAndDeleteUnsupported
	}
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// pathFaultStorage fails reads (failReads) or removals of paths under prefix.
type pathFaultStorage struct {
	storage.Backend
	prefix    string
	failReads bool
}

var errInjectedPathFault = errors.New("injected store failure")

// Get fails reads under the prefix when failReads is set.
func (s *pathFaultStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if s.failReads && strings.HasPrefix(key, s.prefix) {
		return nil, errInjectedPathFault
	}
	return s.Backend.Get(ctx, key)
}

// Scan fails at the first record Get would fail to read.
func (s *pathFaultStorage) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
	return s.Backend.Scan(ctx, prefix, func(key string, value []byte) error {
		if s.failReads && strings.HasPrefix(key, s.prefix) {
			return errInjectedPathFault
		}
		return fn(key, value)
	})
}

// Delete fails removals under the prefix unless failReads is set.
func (s *pathFaultStorage) Delete(ctx context.Context, key string) error {
	if !s.failReads && strings.HasPrefix(key, s.prefix) {
		return errInjectedPathFault
	}
	return s.Backend.Delete(ctx, key)
}

// CompareAndDelete fails guarded removals under the prefix unless failReads
// is set.
func (s *pathFaultStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if !s.failReads && strings.HasPrefix(key, s.prefix) {
		return false, errInjectedPathFault
	}
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// newPKCS8Over is a backend instance over keyStorage.
func newPKCS8Over(t *testing.T, keyStorage storage.Backend) *PKCS8Backend {
	t.Helper()
	real, err := NewBackend(&Config{KeyStorage: keyStorage, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend failed: %v", err)
	}
	be := real.(*PKCS8Backend)
	t.Cleanup(func() { _ = be.Close() })
	return be
}

// keyRecords reports whether the key blob and the metadata record of attrs
// are stored.
func keyRecords(t *testing.T, keyStorage storage.Backend, attrs *types.KeyAttributes) (blob, record bool) {
	t.Helper()
	ctx := context.Background()
	_, blobErr := storage.GetKey(ctx, keyStorage, attrs.ID())
	_, recErr := keyStorage.Get(ctx, metadataPath(attrs.ID()))
	return blobErr == nil, recErr == nil
}

// guardedModes runs fn with and without the guarded removal.
func guardedModes(t *testing.T, fn func(t *testing.T, guarded bool)) {
	for _, guarded := range []bool{true, false} {
		name := "store without guarded removal"
		if guarded {
			name = "store with guarded removal"
		}
		t.Run(name, func(t *testing.T) { fn(t, guarded) })
	}
}

// TestDeleteKey_KeyCreatedBetweenRecordAndBlobReads (round 2): DeleteKey
// reads the record and then the key blob. A key another process creates
// between the two reads -- over a missing key, or over one it deletes first
// -- is a different generation from the record read: the delete must leave
// no record without its key blob, nor a key blob stripped of its record.
// The creator writes through its own store handle, as a process apart would.
func TestDeleteKey_KeyCreatedBetweenRecordAndBlobReads(t *testing.T) {
	for _, tc := range []struct {
		name    string
		present bool
	}{
		{name: "missing key", present: false},
		{name: "existing key", present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			guardedModes(t, func(t *testing.T, guarded bool) {
				keyStorage := storage.New()
				hooked := &beforeBlobReadStorage{Backend: keyStorage, guarded: guarded}
				deleter := newPKCS8Over(t, hooked)
				creator := newPKCS8Over(t, keyStorage)

				ctx := context.Background()
				attrs := tenantRSAAttrs("tenant-a", "generation.com")
				if tc.present {
					if _, err := creator.GenerateKey(ctx, attrs); err != nil {
						t.Fatalf("GenerateKey failed: %v", err)
					}
				}
				created := false
				hooked.hook = func() {
					if tc.present {
						if err := creator.DeleteKey(ctx, attrs); err != nil {
							t.Errorf("deleting the first generation: %v", err)
						}
					}
					_, err := creator.GenerateKey(ctx, attrs)
					created = err == nil
				}
				_ = deleter.DeleteKey(ctx, attrs)
				if !created {
					t.Fatal("the other process did not create the key between the reads")
				}

				blob, rec := keyRecords(t, keyStorage, attrs)
				if blob != rec {
					t.Fatalf("key blob present = %v but metadata record present = %v", blob, rec)
				}
				remnants, err := creator.deletionRemnants(ctx)
				if err != nil {
					t.Fatalf("listing the remnants failed: %v", err)
				}
				if len(remnants) != 0 {
					t.Fatalf("the delete left %d remnants of a key with no material", len(remnants))
				}
			})
		})
	}
}

// TestDeleteKey_InstancesOverOneStoreSerialize (round 2): on a store without
// the guarded removal, a GenerateKey of one backend instance that starts
// while another instance over the same store is inside DeleteKey of the
// identifier waits until that delete is done, so the delete's compare and
// remove cannot interleave with the create's writes; the key the create
// writes afterwards is whole.
func TestDeleteKey_InstancesOverOneStoreSerialize(t *testing.T) {
	for _, present := range []bool{false, true} {
		keyStorage := storage.New()
		shared := &beforeBlobReadStorage{Backend: keyStorage}
		deleter := newPKCS8Over(t, shared)
		creator := newPKCS8Over(t, shared)

		ctx := context.Background()
		attrs := tenantRSAAttrs("tenant-a", "serialized.com")
		if present {
			if _, err := creator.GenerateKey(ctx, attrs); err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
		}
		done := make(chan error, 1)
		finishedDuringDelete := false
		shared.hook = func() {
			go func() {
				_, err := creator.GenerateKey(ctx, attrs)
				done <- err
			}()
			select {
			case err := <-done:
				finishedDuringDelete = true
				done <- err
			case <-time.After(200 * time.Millisecond):
			}
		}
		_ = deleter.DeleteKey(ctx, attrs)
		if err := <-done; err != nil {
			t.Fatalf("present=%v: GenerateKey after the delete failed: %v", present, err)
		}
		if finishedDuringDelete {
			t.Fatalf("present=%v: GenerateKey on another instance over the store completed inside DeleteKey", present)
		}
		if blob, rec := keyRecords(t, keyStorage, attrs); !blob || !rec {
			t.Fatalf("present=%v: the key created after the delete: blob = %v, record = %v, want both", present, blob, rec)
		}
	}
}

// TestListKeys_RemnantsAreNotKeys (round 2): what an interrupted delete
// leaves of a key whose material is gone -- its delete-intent marker, or a
// record an older version left without its key blob -- is no key: ListKeys
// omits it, so nothing that enumerates keys can restore it, and the
// listing finishes the delete it was left by.
func TestListKeys_RemnantsAreNotKeys(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		leave func(t *testing.T, be *PKCS8Backend, keyStorage storage.Backend, attrs *types.KeyAttributes)
	}{
		{name: "marker", leave: func(t *testing.T, be *PKCS8Backend, keyStorage storage.Backend, attrs *types.KeyAttributes) {
			be.storage = &pathFaultStorage{Backend: keyStorage, prefix: "deleting/"}
			if err := be.DeleteKey(ctx, attrs); err == nil {
				t.Fatal("DeleteKey must report the failed marker removal")
			}
			be.storage = keyStorage
		}},
		{name: "record of an older version", leave: func(t *testing.T, _ *PKCS8Backend, keyStorage storage.Backend, attrs *types.KeyAttributes) {
			if err := storage.DeleteKey(ctx, keyStorage, attrs.ID()); err != nil {
				t.Fatalf("removing the key blob: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyStorage := storage.New()
			be := newPKCS8Over(t, keyStorage)
			attrs := tenantRSAAttrs("tenant-a", "remnant.com")
			if _, err := be.GenerateKey(ctx, attrs); err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			tc.leave(t, be, keyStorage, attrs)

			if remnants, err := be.deletionRemnants(ctx); err != nil || len(remnants) != 1 || remnants[0] != attrs.ID() {
				t.Fatalf("remnants = %v, err = %v; want the key's", remnants, err)
			}

			listed, err := be.ListKeys(ctx)
			if err != nil {
				t.Fatalf("ListKeys failed: %v", err)
			}
			if len(listed) != 0 {
				t.Fatalf("ListKeys lists %d keys, want none: the material is gone", len(listed))
			}
			if paths, _ := keyStorage.List(ctx, ""); len(paths) != 0 {
				t.Fatalf("ListKeys left the interrupted delete unfinished: the store still holds %v", paths)
			}
		})
	}
}

// TestListKeys_UnreadableRecordFails (round 2): a record that the store fails
// to read fails the listing instead of being taken for an absent one, which
// would list the key under no tenant. The marker of a key reduced to it is no
// key: one that cannot be read is left for the next listing (round 4).
func TestListKeys_UnreadableRecordFails(t *testing.T) {
	ctx := context.Background()
	keyStorage := storage.New()
	be := newPKCS8Over(t, keyStorage)
	attrs := tenantRSAAttrs("tenant-a", "unreadable.com")
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	be.storage = &pathFaultStorage{Backend: keyStorage, prefix: "meta/", failReads: true}
	if _, err := be.ListKeys(ctx); !errors.Is(err, errInjectedPathFault) {
		t.Fatalf("ListKeys with an unreadable record: err = %v, want the read failure", err)
	}

	be.storage = &pathFaultStorage{Backend: keyStorage, prefix: "deleting/"}
	if err := be.DeleteKey(ctx, attrs); err == nil {
		t.Fatal("DeleteKey must report the failed marker removal")
	}
	// The key blob is gone, so the marker is a remnant, not a key: one that
	// cannot be read is left for the next listing and fails none.
	be.storage = &pathFaultStorage{Backend: keyStorage, prefix: "deleting/", failReads: true}
	keys, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys with an unreadable remnant marker: %v", err)
	}
	if len(keys) != 0 {
		t.Fatalf("ListKeys listed a remnant as a key: %v", keys)
	}
	if paths, _ := keyStorage.List(ctx, "deleting/"); len(paths) != 1 {
		t.Fatalf("the unreadable marker must be left for the next listing: %v", paths)
	}
	be.storage = keyStorage
	if _, err := be.ListKeys(ctx); err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if paths, _ := keyStorage.List(ctx, ""); len(paths) != 0 {
		t.Fatalf("the next listing must finish the delete: the store still holds %v", paths)
	}
}
