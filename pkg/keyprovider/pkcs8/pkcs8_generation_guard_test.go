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
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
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
	_, _ = slow.GenerateKey(ctx, attrs)
	if replacement == nil {
		t.Fatal("the other process did not replace the key")
	}

	record, err := keyStorage.Get(ctx, metadataPath(attrs.ID()))
	if err != nil || !bytes.Equal(record, replacement) {
		t.Fatalf("the replacement's record is not its own (err = %v)", err)
	}
}
